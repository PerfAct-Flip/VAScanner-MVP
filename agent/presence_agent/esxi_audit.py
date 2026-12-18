import socket
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

import requests
import urllib3

from .errors import humanize_exception
from .retry import TransientError


class EsxiAuthenticationError(Exception):
    """Deterministic ESXi authentication failure — retrying won't help."""


_RETRIEVE_SERVICE_CONTENT_SOAP = """<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:RetrieveServiceContent>
      <vim25:_this type="ServiceInstance">ServiceInstance</vim25:_this>
    </vim25:RetrieveServiceContent>
  </soapenv:Body>
</soapenv:Envelope>"""


def _login_soap(session_manager: str, username: str, password: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:Login>
      <vim25:_this type="SessionManager">{escape(session_manager)}</vim25:_this>
      <vim25:userName>{escape(username)}</vim25:userName>
      <vim25:password>{escape(password)}</vim25:password>
    </vim25:Login>
  </soapenv:Body>
</soapenv:Envelope>"""


def _logout_soap(session_manager: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:Logout>
      <vim25:_this type="SessionManager">{escape(session_manager)}</vim25:_this>
    </vim25:Logout>
  </soapenv:Body>
</soapenv:Envelope>"""


def _check_tcp_port(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, TimeoutError):
        return False


def _find_text(root: ET.Element, local_name: str) -> str | None:
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] == local_name and el.text:
            return el.text.strip()
    return None


def audit_host(
    host: str,
    username: str,
    secret: str,
    port: int | None,
    timeout: int,
) -> list[dict]:
    """Authenticates against a VMware ESXi / vSphere host via the /sdk SOAP
    endpoint and checks version/EOL status, TLS trust, and SSH exposure."""
    esxi_port = port or 443
    try:
        with socket.create_connection((host, esxi_port), timeout=min(timeout, 5)):
            pass
    except (OSError, TimeoutError) as exc:
        raise TransientError(humanize_exception(exc)) from exc

    sdk_url = f"https://{host}:{esxi_port}/sdk"
    headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '"urn:vim25/4.1"'}

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    session = requests.Session()
    session.verify = False

    try:
        try:
            sc_resp = session.post(sdk_url, data=_RETRIEVE_SERVICE_CONTENT_SOAP, headers=headers, timeout=timeout)
        except requests.RequestException as exc:
            raise TransientError(f"ESXi /sdk request failed: {exc}") from exc

        if sc_resp.status_code != 200:
            raise ValueError(f"Target did not return an ESXi /sdk service response (HTTP {sc_resp.status_code}).")

        try:
            sc_xml = ET.fromstring(sc_resp.text)
        except ET.ParseError as exc:
            raise ValueError("Target /sdk endpoint did not return valid XML.") from exc

        session_manager = _find_text(sc_xml, "sessionManager") or "SessionManager"
        full_name = _find_text(sc_xml, "fullName") or "VMware ESXi"
        version = _find_text(sc_xml, "version") or ""
        build = _find_text(sc_xml, "build") or "unknown"

        try:
            login_resp = session.post(
                sdk_url,
                data=_login_soap(session_manager, username, secret),
                headers=headers,
                timeout=timeout,
            )
        except requests.RequestException as exc:
            raise TransientError(f"ESXi Login request failed: {exc}") from exc

        body_lower = login_resp.text.lower()
        if login_resp.status_code != 200 or "invalidlogin" in body_lower or "fault" in body_lower:
            if "invalidlogin" in body_lower or "incorrect user name or password" in body_lower:
                raise EsxiAuthenticationError(
                    "The ESXi credential was rejected — check the username and password."
                )
            raise ValueError(f"ESXi Login failed (HTTP {login_resp.status_code}).")

        try:
            findings: list[dict] = []

            # Check whether TLS certificate is trusted by the system CA store.
            try:
                requests.post(sdk_url, data=_RETRIEVE_SERVICE_CONTENT_SOAP, headers=headers, timeout=min(timeout, 5))
            except requests.exceptions.SSLError:
                findings.append(
                    {
                        "severity": "low",
                        "cve": None,
                        "description": f"ESXi management endpoint ({host}:{esxi_port}) uses a self-signed or untrusted TLS certificate.",
                        "recommendation": "Install a CA-signed TLS certificate on the ESXi host.",
                    }
                )
            except requests.RequestException:
                pass

            if version:
                parts = version.split(".")
                if parts[0].isdigit() and int(parts[0]) < 7:
                    findings.append(
                        {
                            "severity": "high",
                            "cve": None,
                            "description": f"ESXi version {version} (build {build}) is End-of-Life / unsupported.",
                            "recommendation": "Upgrade to a currently supported VMware ESXi release (7.x or 8.x).",
                        }
                    )

            if _check_tcp_port(host, 22, timeout=2):
                findings.append(
                    {
                        "severity": "medium",
                        "cve": None,
                        "description": "SSH (port 22) is enabled on the ESXi host.",
                        "recommendation": "Disable the ESXi SSH service when not actively troubleshooting.",
                    }
                )

            findings.append(
                {
                    "severity": "informational",
                    "cve": None,
                    "description": f"Authenticated ESXi audit connected successfully. System: {full_name} (build {build}).",
                    "recommendation": None,
                }
            )
            return findings
        finally:
            try:
                session.post(sdk_url, data=_logout_soap(session_manager), headers=headers, timeout=5)
            except requests.RequestException:
                pass
    finally:
        session.close()
