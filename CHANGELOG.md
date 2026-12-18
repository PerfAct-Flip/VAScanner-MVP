# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Phase 3 — Servers & Network Infrastructure (`ESXi` & `SNMP`) Credential Support (2026-12-11)

#### Added
- **Alembic Migration** (`migrations/versions/f3a9c4d2e8b1_add_esxi_and_snmp_credential_fields.py`): Made `credential.username` nullable (for SNMP v1/v2c community strings) and added `snmp_version`, `snmp_auth_algorithm`, and `snmp_privacy_algorithm` columns (revises `e7c1b3a9f210`).
- **SNMPv3 Privacy Passphrase Encryption** (`app/scanning/crypto.py`): Extended `encode_credential_secret` with `privacy_password` and added `decode_credential_payload` returning `(secret, key_phrase, privacy_password)` while preserving `decode_credential_secret` for backward compatibility.
- **OpenVAS / GVM ESXi & SNMP Wiring** (`app/scanning/openvas.py`):
  - Added `_resolve_enum_member` and extended `_create_gvm_credential` to create `CredentialType.USERNAME_PASSWORD` for `esxi` and `CredentialType.SNMP` for SNMP v1/v2c (`community`) and SNMPv3 (`login`, `password`, `SnmpAuthAlgorithm`, `SnmpPrivacyAlgorithm`, `privacy_password`).
  - Attached `esxi_credential_id` and `snmp_credential_id` to `gmp.create_target(...)` and cleaned up all created GVM credentials in `finally`.
- **Presence Agent ESXi & SNMP Audits** (`agent/presence_agent/esxi_audit.py`, `agent/presence_agent/snmp_audit.py`, `agent/presence_agent/config.py`, `agent/.env.example`):
  - Added `esxi_audit.audit_host` using the VMware vSphere `/sdk` SOAP API (`RetrieveServiceContent`, `Login`, `Logout`) to verify credentials, check ESXi version/EOL status, detect untrusted/self-signed TLS certificates, and flag exposed SSH (`22/tcp`).
  - Added `snmp_audit.audit_host` with pure-Python ASN.1 BER SNMPv1/v2c (`GetRequest`) and SNMPv3 USM (`Discovery` + `HMAC-MD5-96`/`HMAC-SHA1-96` + `AES-128-CFB`/`DES-CBC`) queries, flagging cleartext SNMPv1/v2c, weak community strings, `authNoPriv`, and weak `MD5`/`DES` algorithms.
  - Added `esxi_audit_timeout_seconds` (`ESXI_AUDIT_TIMEOUT_SECONDS`, default `20`) and `snmp_audit_timeout_seconds` (`SNMP_AUDIT_TIMEOUT_SECONDS`, default `15`).
- **Frontend ESXi & SNMP UI** (`frontend/src/lib/types.ts`, `frontend/src/pages/scans-page.tsx`):
  - Added `"esxi"` and `"snmp"` (`SnmpVersion`, `SnmpAuthAlgorithm`, `SnmpPrivacyAlgorithm`) to `CredentialType` and `CredentialCreate`.
  - Enabled all 4 OpenVAS native credential types (`SSH`, `SMB`, `ESXi`, `SNMP`) on both internal and external scans, with conditional SNMP v1/v2c community vs SNMPv3 auth/privacy inputs.

#### Changed
- **Database Model & API Schemas** (`app/models.py`, `app/schemas.py`, `app/routers/scans.py`, `app/routers/agents.py`):
  - Updated `Credential`, `CredentialCreate`, and `JobCredentialOut` to support `esxi` and `snmp` (`v1`/`v2c`/`v3`).
  - Removed the `ssh`/`smb`-only restriction on external OpenVAS scans in `ScanCreate.validate_by_type` and updated duplicate-type warnings in `create_scan`.
  - Updated `_build_job_out` to decode and pass `snmp_version`, `snmp_auth_algorithm`, `snmp_privacy_algorithm`, and `snmp_privacy_password` to internal agents.
- **Presence Agent Multi-Protocol Runner** (`agent/presence_agent/main.py`):
  - Refactored `handle_openvas` into a unified `protocol_runners` loop covering `SSH`, `SMB`, `ESXi`, and `SNMP`.

### Phase 2 — Windows (`SMB`) Credential Support (2026-12-10)

#### Added
- **Alembic Migration** (`migrations/versions/e7c1b3a9f210_replace_winrm_credential_type_with_smb.py`): Migrates existing `credential` rows with `type = 'winrm'` to `type = 'smb'` (revises `d4f2a8b1c9e0`).
- **Windows / SMB Domain Support** (`app/schemas.py`): Added optional `domain` field on `CredentialCreate` (valid for `type == "smb"` only) and normalized it into `DOMAIN\username` when `username` does not already include `\` or `@`.
- **OpenVAS / GVM SMB Credential Wiring** (`app/scanning/openvas.py`): Refactored credential creation into `_create_gvm_credential` supporting both `ssh` and `smb` (`CredentialType.USERNAME_PASSWORD`), attached `smb_credential_id` to `gmp.create_target(...)`, and cleaned up all created GVM credential IDs in `finally`.
- **Presence Agent SMB Audit** (`agent/presence_agent/smb_audit.py`, `agent/presence_agent/config.py`, `agent/.env.example`):
  - Added `smb_audit.audit_host` using `nmap` SMB NSE scripts (`smb-protocols`, `smb-security-mode`, `smb2-security-mode`, `smb-os-discovery`, `smb-enum-shares`) with `--script-args-file` (`0600` temp file) to check SMBv1 exposure, SMB signing enforcement, share enumeration, OS/domain info, and SMB logon failures.
  - Added `smb_audit_timeout_seconds` (`SMB_AUDIT_TIMEOUT_SECONDS`, default `60`).
- **Frontend SMB UI** (`frontend/src/lib/types.ts`, `frontend/src/pages/scans-page.tsx`):
  - Replaced `WinRM` (`"winrm"`) with `SMB` (`"smb"`) in `CredentialType` and `NewScanDialog`.
  - Enabled optional `SMB` credentials on external OpenVAS scans alongside `SSH`, with an optional `Domain` field and `445` port placeholder.

#### Changed
- **Credential Type Replacement** (`app/models.py`, `app/config.py`, `.env.example`, `app/schemas.py`, `app/routers/scans.py`):
  - Replaced `"winrm"` with `"smb"` across `CredentialCreate`, model comments, and config docs.
  - Updated `ScanCreate.validate_by_type` and `create_scan` to accept both `ssh` and `smb` credentials on external OpenVAS scans (warning per type if more than one credential of that type is passed).
- **Presence Agent Multi-Protocol `openvas` Handler** (`agent/presence_agent/main.py`):
  - Updated `handle_openvas` to execute both `ssh` and `smb` credentials against scan targets (succeeding per target if either SSH or SMB authenticates, supporting mixed Linux + Windows scans).

### Phase 1 — Linux (`SSH`) Credential Support (2026-12-10)

#### Added
- **Alembic Migration** (`migrations/versions/d4f2a8b1c9e0_add_credential_auth_method.py`): Added nullable `auth_method` (`String(20)`) column to the `credential` table (revises `ae519564e0d8`).
- **Encrypted Credential Envelope** (`app/scanning/crypto.py`): Added `encode_credential_secret` and `decode_credential_secret` to store optional SSH private-key passphrases (`key_phrase`) encrypted alongside `secret` while remaining backward-compatible with plain encrypted password strings.
- **OpenVAS / GVM SSH Credential Creation** (`app/scanning/openvas.py`): Added `_create_ssh_credential` to create scan-scoped `CredentialType.USERNAME_PASSWORD` or `CredentialType.USERNAME_SSH_KEY` credentials in `gvmd`, attach `ssh_credential_id` (and `ssh_credential_port` when `port` is set) via `gmp.create_target(...)`, and attempt cleanup via `gmp.delete_credential(...)` in a `finally` block.
- **Presence Agent SSH Key Auth** (`agent/presence_agent/ssh_audit.py`): Added `_load_private_key` (supporting `Ed25519Key`, `ECDSAKey`, `RSAKey`, and `DSSKey` when available in `paramiko`, with optional `key_phrase`).
- **Frontend SSH Key UI & External Scan Credentials** (`frontend/src/lib/types.ts`, `frontend/src/pages/scans-page.tsx`):
  - Added `CredentialAuthMethod` (`"password" | "key"`) and optional `auth_method` / `key_phrase` fields to `CredentialCreate`.
  - Exposed optional SSH credentials on `external` scans when the OpenVAS engine is selected.
  - Added a `Password` / `SSH Key` selector per SSH credential row with a private-key `<Textarea>` and optional passphrase input.

#### Changed
- **Database Model** (`app/models.py`): Added `Credential.auth_method` (`"password" | "key"`).
- **API Validation & Scan Creation** (`app/schemas.py`, `app/routers/scans.py`):
  - Updated `CredentialCreate` to validate `username`, `port` (`1`–`65535`), `auth_method`, and `key_phrase`.
  - Updated `ScanCreate.validate_by_type` and `create_scan` (using `_persist_credentials`) to accept and store `ssh` credentials on `external` scans when `openvas` is enabled (warning if multiple SSH credentials are provided for an external scan).
  - Updated `JobCredentialOut` to include `auth_method` and `key_phrase`.
- **Agent Job Dispatch & Execution** (`app/routers/agents.py`, `agent/presence_agent/main.py`, `agent/presence_agent/ssh_audit.py`, `agent/presence_agent/errors.py`):
  - Decoded and included `auth_method` and `key_phrase` in `_build_job_out`.
  - Updated `handle_openvas` and `audit_host` to pass `auth_method` and `key_phrase` through to `paramiko`, and updated `humanize_exception` messages for private-key authentication errors.
- **Config Docs** (`.env.example`): Documented setting `OPENVAS_SCAN_CONFIG_NAME=Full and fast` when running authenticated OpenVAS checks.
