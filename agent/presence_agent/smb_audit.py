import os
import re
import shutil
import socket
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from .errors import humanize_exception
from .retry import TransientError


class SmbAuthenticationError(Exception):
    """Deterministic SMB authentication failure — retrying won't help."""


def _split_smb_username(username: str) -> tuple[str | None, str]:
    if "\\" in username:
        domain, user = username.split("\\", 1)
        return domain.strip() or None, user.strip()
    return None, username.strip()


def _sanitize_arg(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ")


def _check_tcp_port(host: str, port: int, timeout: int) -> None:
    try:
        with socket.create_connection((host, port), timeout=min(timeout, 5)):
            return
    except (OSError, TimeoutError) as exc:
        raise TransientError(humanize_exception(exc)) from exc


def _extract_scripts(xml_text: str) -> dict[str, str]:
    scripts: dict[str, str] = {}
    root = ET.fromstring(xml_text)
    for script in root.findall(".//script"):
        sid = script.get("id")
        output = script.get("output") or ""
        if sid:
            scripts[sid] = output
    return scripts


def audit_host(
    nmap_binary: str,
    host: str,
    username: str,
    secret: str,
    port: int | None,
    timeout: int,
) -> list[dict]:
    """Runs an authenticated Windows/SMB audit using nmap's SMB NSE scripts.
    Checks SMBv1 exposure, SMB signing requirements, OS/domain info, and
    share access using the provided SMB credential."""
    smb_port = port or 445
    _check_tcp_port(host, smb_port, timeout)

    exe = shutil.which(nmap_binary) or nmap_binary
    domain, user = _split_smb_username(username)

    args_lines = [
        f"smbuser = {_sanitize_arg(user)}",
        f"smbpass = {_sanitize_arg(secret)}",
    ]
    if domain:
        args_lines.append(f"smbdomain = {_sanitize_arg(domain)}")

    fd, args_path = tempfile.mkstemp(prefix="vascanner-smb-", suffix=".args")
    try:
        os.chmod(args_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(args_lines) + "\n")

        cmd = [
            exe,
            "-Pn",
            "-p",
            str(smb_port),
            "--script",
            "smb-protocols,smb-security-mode,smb2-security-mode,smb-os-discovery,smb-enum-shares",
            "--script-args-file",
            args_path,
            "-oX",
            "-",
            host,
        ]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError as exc:
            raise Exception(f"nmap binary '{exe}' not found on PATH.") from exc
        except subprocess.TimeoutExpired as exc:
            raise TransientError(f"SMB audit timed out after {timeout}s.") from exc
    finally:
        try:
            os.unlink(args_path)
        except OSError:
            pass

    if result.returncode != 0:
        raise Exception(f"nmap SMB audit exited {result.returncode}: {result.stderr[:500]}")

    scripts = _extract_scripts(result.stdout)
    combined_output = "\n".join(scripts.values())
    lowered = combined_output.lower()

    if "nt_status_logon_failure" in lowered or "status_logon_failure" in lowered:
        raise SmbAuthenticationError(
            "The SMB credential was rejected — check the Windows username, domain, and password."
        )

    findings: list[dict] = []

    protocols_out = scripts.get("smb-protocols", "")
    if re.search(r"nt lm 0\.12|smbv1", protocols_out, re.IGNORECASE):
        findings.append(
            {
                "severity": "high",
                "cve": None,
                "description": (
                    "SMBv1 protocol is enabled on the target (NT LM 0.12 / SMBv1). "
                    "SMBv1 is deprecated and exposed to severe remote code execution vulnerabilities."
                ),
                "recommendation": (
                    "Disable SMBv1 on Windows (Set-SmbServerConfiguration -EnableSMB1Protocol $false) "
                    "and require SMBv2/SMBv3."
                ),
            }
        )

    signing_out = "\n".join(
        s for s in (scripts.get("smb2-security-mode", ""), scripts.get("smb-security-mode", "")) if s
    )
    if re.search(r"message_signing:\s*disabled|enabled but not required", signing_out, re.IGNORECASE):
        findings.append(
            {
                "severity": "medium",
                "cve": None,
                "description": (
                    "SMB message signing is not required on the target, allowing NTLM relay "
                    "and man-in-the-middle tampering attacks."
                ),
                "recommendation": (
                    "Require SMB signing via Group Policy ('Microsoft network server: Digitally sign "
                    "communications (always)') or Set-SmbServerConfiguration -RequireSecuritySignature $true."
                ),
            }
        )

    shares_out = scripts.get("smb-enum-shares", "")
    if shares_out:
        if re.search(r"anonymous access:\s*[^\n]*(read|write)", shares_out, re.IGNORECASE):
            findings.append(
                {
                    "severity": "medium",
                    "cve": None,
                    "description": "SMB shares allow anonymous/guest read or write access.",
                    "recommendation": "Restrict anonymous/guest access on SMB shares and enforce authenticated ACLs.",
                }
            )
        share_names = re.findall(r"\\\\[^\\]+\\([^\s:]+)", shares_out)
        if share_names:
            unique_shares = sorted(set(share_names))
            findings.append(
                {
                    "severity": "informational",
                    "cve": None,
                    "description": f"Authenticated SMB share enumeration succeeded. Shares visible: {', '.join(unique_shares)}.",
                    "recommendation": None,
                }
            )

    os_out = scripts.get("smb-os-discovery", "")
    if os_out:
        summary = " | ".join(line.strip() for line in os_out.splitlines() if line.strip())
        if summary:
            findings.append(
                {
                    "severity": "informational",
                    "cve": None,
                    "description": f"Authenticated SMB audit connected successfully. System: {summary}",
                    "recommendation": None,
                }
            )
    elif not findings:
        findings.append(
            {
                "severity": "informational",
                "cve": None,
                "description": f"SMB service reachable on port {smb_port} and audited.",
                "recommendation": None,
            }
        )

    return findings
