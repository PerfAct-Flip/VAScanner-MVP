import hashlib
import hmac
import os
import socket
import struct

from .errors import humanize_exception
from .retry import TransientError


class SnmpAuthenticationError(Exception):
    """Deterministic SNMPv3 authentication or privacy failure."""


_WEAK_COMMUNITIES = {"public", "private", "community", "snmp", "admin", "read", "write"}

_SYS_OIDS = (
    ("sysDescr", "1.3.6.1.2.1.1.1.0"),
    ("sysName", "1.3.6.1.2.1.1.5.0"),
    ("sysLocation", "1.3.6.1.2.1.1.6.0"),
)

_USM_REPORT_ERRORS = {
    "1.3.6.1.6.3.15.1.1.1.0": "Target rejected the SNMPv3 security level (check auth/privacy settings).",
    "1.3.6.1.6.3.15.1.1.3.0": "Unknown SNMPv3 username.",
    "1.3.6.1.6.3.15.1.1.5.0": "SNMPv3 authentication passphrase or algorithm was rejected.",
    "1.3.6.1.6.3.15.1.1.6.0": "SNMPv3 privacy passphrase or algorithm could not be decrypted.",
}


def _ber_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _ber_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(value)) + value


def _ber_int(value: int) -> bytes:
    if value == 0:
        return _ber_tlv(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big", signed=True)
    return _ber_tlv(0x02, raw)


def _ber_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for arc in parts[2:]:
        if arc == 0:
            out.append(0)
            continue
        chunks = []
        while arc:
            chunks.append(arc & 0x7F)
            arc >>= 7
        for i in range(len(chunks) - 1, -1, -1):
            out.append(chunks[i] | (0x80 if i > 0 else 0))
    return _ber_tlv(0x06, bytes(out))


def _read_len(buf: bytes, idx: int) -> tuple[int, int]:
    first = buf[idx]
    idx += 1
    if first < 0x80:
        return first, idx
    num_bytes = first & 0x7F
    if num_bytes == 0 or idx + num_bytes > len(buf):
        raise ValueError("Invalid BER length")
    return int.from_bytes(buf[idx : idx + num_bytes], "big"), idx + num_bytes


def _read_tlv(buf: bytes, idx: int) -> tuple[int, bytes, int]:
    if idx >= len(buf):
        raise ValueError("Truncated BER TLV")
    tag = buf[idx]
    length, pos = _read_len(buf, idx + 1)
    end = pos + length
    if end > len(buf):
        raise ValueError("Truncated BER value")
    return tag, buf[pos:end], end


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    arcs = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def _build_get_pdu(request_id: int, oids: tuple[str, ...]) -> bytes:
    varbinds = b"".join(_ber_tlv(0x30, _ber_oid(oid) + _ber_tlv(0x05, b"")) for oid in oids)
    return _ber_tlv(
        0xA0,
        _ber_int(request_id) + _ber_int(0) + _ber_int(0) + _ber_tlv(0x30, varbinds),
    )


def _parse_varbinds(pdu_bytes: bytes) -> list[tuple[str, int, bytes]]:
    _, _, idx = _read_tlv(pdu_bytes, 0)  # request-id
    _, _, idx = _read_tlv(pdu_bytes, idx)  # error-status
    _, _, idx = _read_tlv(pdu_bytes, idx)  # error-index
    tag, vbl_bytes, _ = _read_tlv(pdu_bytes, idx)
    if tag != 0x30:
        return []
    pos = 0
    out: list[tuple[str, int, bytes]] = []
    while pos < len(vbl_bytes):
        vb_tag, vb_val, pos = _read_tlv(vbl_bytes, pos)
        if vb_tag != 0x30:
            continue
        oid_tag, oid_raw, vpos = _read_tlv(vb_val, 0)
        if oid_tag != 0x06:
            continue
        val_tag, val_raw, _ = _read_tlv(vb_val, vpos)
        out.append((_decode_oid(oid_raw), val_tag, val_raw))
    return out


def _password_to_key(algo: str, password: str, engine_id: bytes) -> bytes:
    hash_fn = hashlib.md5 if algo == "md5" else hashlib.sha1
    pw_bytes = password.encode("utf-8")
    h = hash_fn()
    count = 0
    pw_len = len(pw_bytes)
    while count < 1048576:
        take = min(1048576 - count, pw_len)
        # Repeat password efficiently up to 1 MiB.
        if count + 64 * pw_len <= 1048576:
            h.update(pw_bytes * 64)
            count += 64 * pw_len
        else:
            h.update(pw_bytes[:take])
            count += take
    ku = h.digest()
    return hash_fn(ku + engine_id + ku).digest()


def _usm_encode(
    engine_id: bytes,
    boots: int,
    time_sec: int,
    username: str,
    auth_params: bytes,
    priv_params: bytes,
) -> bytes:
    seq = (
        _ber_tlv(0x04, engine_id)
        + _ber_int(boots)
        + _ber_int(time_sec)
        + _ber_tlv(0x04, username.encode("utf-8"))
        + _ber_tlv(0x04, auth_params)
        + _ber_tlv(0x04, priv_params)
    )
    return _ber_tlv(0x04, _ber_tlv(0x30, seq))


def _usm_decode(sec_params_octet: bytes) -> tuple[bytes, int, int, str, bytes, bytes]:
    tag, seq_bytes, _ = _read_tlv(sec_params_octet, 0)
    if tag != 0x30:
        raise ValueError("Invalid USM security parameters")
    _, eng_id, idx = _read_tlv(seq_bytes, 0)
    _, boots_raw, idx = _read_tlv(seq_bytes, idx)
    _, time_raw, idx = _read_tlv(seq_bytes, idx)
    _, user_raw, idx = _read_tlv(seq_bytes, idx)
    _, auth_raw, idx = _read_tlv(seq_bytes, idx)
    _, priv_raw, _ = _read_tlv(seq_bytes, idx)
    return (
        eng_id,
        int.from_bytes(boots_raw, "big", signed=True),
        int.from_bytes(time_raw, "big", signed=True),
        user_raw.decode("utf-8", errors="replace"),
        auth_raw,
        priv_raw,
    )


def _encrypt_scoped_pdu(
    privacy_algorithm: str,
    priv_key: bytes,
    boots: int,
    time_sec: int,
    scoped_pdu: bytes,
) -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    salt = os.urandom(8)
    if privacy_algorithm == "aes":
        iv = struct.pack(">II", boots & 0xFFFFFFFF, time_sec & 0xFFFFFFFF) + salt
        cipher = Cipher(algorithms.AES(priv_key[:16]), modes.CFB(iv))
        enc = cipher.encryptor()
        return _ber_tlv(0x04, enc.update(scoped_pdu) + enc.finalize()), salt

    from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algos

    iv = bytes(a ^ b for a, b in zip(priv_key[8:16], salt))
    padded = scoped_pdu + b"\x00" * ((8 - len(scoped_pdu) % 8) % 8)
    cipher = Cipher(decrepit_algos.TripleDES(priv_key[:8] * 3), modes.CBC(iv))
    enc = cipher.encryptor()
    return _ber_tlv(0x04, enc.update(padded) + enc.finalize()), salt


def _decrypt_scoped_pdu(
    privacy_algorithm: str,
    priv_key: bytes,
    boots: int,
    time_sec: int,
    priv_params: bytes,
    encrypted_octet: bytes,
) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if len(priv_params) != 8:
        raise SnmpAuthenticationError("Invalid SNMPv3 privacy parameters from target.")
    if privacy_algorithm == "aes":
        iv = struct.pack(">II", boots & 0xFFFFFFFF, time_sec & 0xFFFFFFFF) + priv_params
        cipher = Cipher(algorithms.AES(priv_key[:16]), modes.CFB(iv))
        dec = cipher.decryptor()
        return dec.update(encrypted_octet) + dec.finalize()

    from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algos

    iv = bytes(a ^ b for a, b in zip(priv_key[8:16], priv_params))
    cipher = Cipher(decrepit_algos.TripleDES(priv_key[:8] * 3), modes.CBC(iv))
    dec = cipher.decryptor()
    return dec.update(encrypted_octet) + dec.finalize()


def _udp_exchange(host: str, port: int, packet: bytes, timeout: int) -> bytes:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(min(timeout, 5))
        sock.sendto(packet, (host, port))
        data, _ = sock.recvfrom(65535)
        return data
    except TimeoutError as exc:
        raise TransientError(
            f"SNMP request timed out on {host}:{port}/udp — check UDP port {port} reachability and credentials."
        ) from exc
    except OSError as exc:
        raise TransientError(humanize_exception(exc)) from exc
    finally:
        sock.close()


def _query_snmp_v1_v2c(host: str, port: int, version: str, community: str, timeout: int) -> dict[str, str]:
    ver_num = 0 if version == "v1" else 1
    pdu = _build_get_pdu(1, tuple(oid for _, oid in _SYS_OIDS))
    packet = _ber_tlv(0x30, _ber_int(ver_num) + _ber_tlv(0x04, community.encode("utf-8")) + pdu)
    resp = _udp_exchange(host, port, packet, timeout)

    tag, msg_body, _ = _read_tlv(resp, 0)
    if tag != 0x30:
        raise ValueError("Malformed SNMP response.")
    _, _, idx = _read_tlv(msg_body, 0)  # version
    _, _, idx = _read_tlv(msg_body, idx)  # community
    _, pdu_bytes, _ = _read_tlv(msg_body, idx)

    oid_labels = {oid: label for label, oid in _SYS_OIDS}
    info: dict[str, str] = {}
    for oid, val_tag, val_raw in _parse_varbinds(pdu_bytes):
        label = oid_labels.get(oid)
        if label and val_tag == 0x04:
            info[label] = val_raw.decode("utf-8", errors="replace").strip()
    return info


def _build_v3_packet(
    msg_id: int,
    flags: int,
    engine_id: bytes,
    boots: int,
    time_sec: int,
    username: str,
    auth_algo: str | None,
    auth_key: bytes | None,
    priv_algo: str | None,
    priv_key: bytes | None,
    scoped_pdu: bytes,
) -> bytes:
    global_data = _ber_tlv(0x30, _ber_int(msg_id) + _ber_int(65507) + _ber_tlv(0x04, bytes([flags])) + _ber_int(3))

    if priv_algo and priv_key:
        scoped_field, priv_params = _encrypt_scoped_pdu(priv_algo, priv_key, boots, time_sec, scoped_pdu)
    else:
        scoped_field, priv_params = scoped_pdu, b""

    placeholder = b"\x00" * 12 if (auth_algo and auth_key) else b""
    sec_params = _usm_encode(engine_id, boots, time_sec, username, placeholder, priv_params)
    packet = _ber_tlv(0x30, _ber_int(3) + global_data + sec_params + scoped_field)

    if auth_algo and auth_key:
        hash_fn = hashlib.md5 if auth_algo == "md5" else hashlib.sha1
        digest = hmac.new(auth_key, packet, hash_fn).digest()[:12]
        sec_params_signed = _usm_encode(engine_id, boots, time_sec, username, digest, priv_params)
        packet = _ber_tlv(0x30, _ber_int(3) + global_data + sec_params_signed + scoped_field)

    return packet


def _query_snmp_v3(
    host: str,
    port: int,
    username: str,
    auth_algo: str,
    auth_password: str,
    priv_algo: str | None,
    priv_password: str | None,
    timeout: int,
) -> dict[str, str]:
    discovery_scoped = _ber_tlv(0x30, _ber_tlv(0x04, b"") + _ber_tlv(0x04, b"") + _build_get_pdu(1, ()))
    discovery_pkt = _build_v3_packet(1, 0x04, b"", 0, 0, "", None, None, None, None, discovery_scoped)
    disc_resp = _udp_exchange(host, port, discovery_pkt, timeout)

    _, msg_body, _ = _read_tlv(disc_resp, 0)
    _, _, idx = _read_tlv(msg_body, 0)  # version
    _, _, idx = _read_tlv(msg_body, idx)  # globalData
    _, sec_raw, _ = _read_tlv(msg_body, idx)
    engine_id, boots, time_sec, _, _, _ = _usm_decode(sec_raw)
    if not engine_id:
        raise ValueError("SNMPv3 discovery returned empty authoritativeEngineID.")

    auth_key = _password_to_key(auth_algo, auth_password, engine_id)
    priv_key = _password_to_key(auth_algo, priv_password, engine_id) if (priv_algo and priv_password) else None

    flags = 0x05 | (0x02 if priv_key else 0x00)
    scoped_pdu = _ber_tlv(
        0x30,
        _ber_tlv(0x04, engine_id) + _ber_tlv(0x04, b"") + _build_get_pdu(2, tuple(oid for _, oid in _SYS_OIDS)),
    )
    req_pkt = _build_v3_packet(
        2, flags, engine_id, boots, time_sec, username, auth_algo, auth_key, priv_algo, priv_key, scoped_pdu
    )
    resp = _udp_exchange(host, port, req_pkt, timeout)

    _, r_body, _ = _read_tlv(resp, 0)
    _, _, idx = _read_tlv(r_body, 0)  # version
    _, r_global, idx = _read_tlv(r_body, idx)
    _, r_sec, idx = _read_tlv(r_body, idx)
    scoped_tag, scoped_val, _ = _read_tlv(r_body, idx)

    # Check flags byte from globalData to see if response is encrypted
    _, _, gidx = _read_tlv(r_global, 0)  # msgID
    _, _, gidx = _read_tlv(r_global, gidx)  # maxSize
    _, r_flags_raw, _ = _read_tlv(r_global, gidx)
    r_flags = r_flags_raw[0] if r_flags_raw else 0

    _, r_boots, r_time, _, _, r_priv_params = _usm_decode(r_sec)
    if (r_flags & 0x02) and scoped_tag == 0x04:
        if not (priv_algo and priv_key):
            raise SnmpAuthenticationError("Target sent encrypted SNMPv3 response but no privacy key was configured.")
        decrypted = _decrypt_scoped_pdu(priv_algo, priv_key, r_boots, r_time, r_priv_params, scoped_val)
        _, scoped_val, _ = _read_tlv(decrypted, 0)
    elif scoped_tag != 0x30:
        raise ValueError("Unexpected SNMPv3 scopedPDU encoding.")

    _, _, sidx = _read_tlv(scoped_val, 0)  # contextEngineID
    _, _, sidx = _read_tlv(scoped_val, sidx)  # contextName
    pdu_tag, pdu_bytes, _ = _read_tlv(scoped_val, sidx)

    varbinds = _parse_varbinds(pdu_bytes)
    if pdu_tag == 0xA8:  # Report-PDU
        for oid, _, _ in varbinds:
            if oid in _USM_REPORT_ERRORS:
                raise SnmpAuthenticationError(_USM_REPORT_ERRORS[oid])
        raise SnmpAuthenticationError("SNMPv3 authentication failed (target returned a Report PDU).")

    oid_labels = {oid: label for label, oid in _SYS_OIDS}
    info: dict[str, str] = {}
    for oid, val_tag, val_raw in varbinds:
        label = oid_labels.get(oid)
        if label and val_tag == 0x04:
            info[label] = val_raw.decode("utf-8", errors="replace").strip()
    return info


def audit_host(
    host: str,
    username: str | None,
    secret: str,
    port: int | None,
    timeout: int,
    version: str = "v2c",
    auth_algorithm: str | None = None,
    privacy_algorithm: str | None = None,
    privacy_password: str | None = None,
) -> list[dict]:
    """Queries SNMP system information using SNMPv1/v2c or SNMPv3 and flags
    cleartext community strings, weak community names, or weak SNMPv3 ciphers."""
    snmp_port = port or 161
    findings: list[dict] = []

    if version in ("v1", "v2c"):
        info = _query_snmp_v1_v2c(host, snmp_port, version, secret, timeout)
        findings.append(
            {
                "severity": "medium",
                "cve": None,
                "description": (
                    f"Target accepts SNMP{version}, which transmits community strings and responses in cleartext."
                ),
                "recommendation": "Disable SNMPv1/v2c and migrate to SNMPv3 with authentication and AES privacy (authPriv).",
            }
        )
        if secret.strip().lower() in _WEAK_COMMUNITIES:
            findings.append(
                {
                    "severity": "high",
                    "cve": None,
                    "description": f"Target accepts weak/default SNMP community string ('{secret}').",
                    "recommendation": "Remove default community strings ('public'/'private') and upgrade to SNMPv3.",
                }
            )
    else:
        if not username or not auth_algorithm:
            raise ValueError("SNMPv3 requires username and snmp_auth_algorithm.")
        info = _query_snmp_v3(
            host,
            snmp_port,
            username,
            auth_algorithm,
            secret,
            privacy_algorithm,
            privacy_password,
            timeout,
        )
        if not privacy_algorithm or not privacy_password:
            findings.append(
                {
                    "severity": "low",
                    "cve": None,
                    "description": "SNMPv3 is configured without privacy encryption (authNoPriv).",
                    "recommendation": "Enable SNMPv3 AES privacy encryption (authPriv).",
                }
            )
        if auth_algorithm == "md5":
            findings.append(
                {
                    "severity": "low",
                    "cve": None,
                    "description": "SNMPv3 uses MD5 authentication, which is cryptographically weak.",
                    "recommendation": "Switch SNMPv3 authentication to SHA-1 (or stronger where supported).",
                }
            )
        if privacy_algorithm == "des":
            findings.append(
                {
                    "severity": "medium",
                    "cve": None,
                    "description": "SNMPv3 uses DES privacy encryption, which is deprecated and weak.",
                    "recommendation": "Switch SNMPv3 privacy encryption from DES to AES.",
                }
            )

    summary_parts = [f"{k}={v}" for k, v in info.items() if v]
    summary = ", ".join(summary_parts) if summary_parts else "SNMP agent responded."
    findings.append(
        {
            "severity": "informational",
            "cve": None,
            "description": f"Authenticated SNMP ({version}) audit succeeded. {summary}",
            "recommendation": None,
        }
    )
    return findings
