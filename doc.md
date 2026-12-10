# Phased Implementation Plan: OpenVAS Credential Types (`SSH`, `SMB`, `ESXi`, `SNMP`)

OpenVAS / GVM natively supports four authenticated scan credential types: **SSH** (Linux/Unix), **SMB** (Windows), **ESXi** (VMware hypervisors), and **SNMP** (servers/network devices).

## Current State

- **Database & Schemas** (`app/models.py`, `app/schemas.py`): `Credential` supports `ssh | winrm | snmp` with `(username, secret, port)`, and `ScanCreate` rejects credentials on `external` scans.
- **OpenVAS / GVM Runner** (`app/scanning/openvas.py`): Connects to `gvmd` over `UnixSocketConnection` via `python-gvm`, but does not call `gmp.create_credential(...)` or attach credential IDs in `gmp.create_target(...)`.
- **Presence Agent** (`agent/presence_agent/main.py`, `agent/presence_agent/ssh_audit.py`): For internal scans, `handle_openvas` only uses `type == "ssh"` and runs password-only `paramiko` checks.
- **Frontend** (`frontend/src/lib/types.ts`, `frontend/src/pages/scans-page.tsx`): Only displays the Credentials builder for `internal` scans, lists `SSH`, `WinRM`, `SNMP`, and requires both `username` and `secret`.

---

## Phase 1 — Linux (`SSH`)

Goal: Complete end-to-end SSH credential support (both password and private-key auth) across OpenVAS/GVM, the Presence Agent, and the UI.

### 1.1 Backend Model & Schemas (`app/models.py`, `app/schemas.py`, `migrations/`)

- Keep `"ssh"` in `Credential.type`.
- Support both **password** and **SSH private key** (+ optional passphrase):
  - Store all secret material (`password`, `private_key`, `key_phrase`) encrypted via `app.scanning.crypto.encrypt_secret` inside `secret_encrypted` (encrypted JSON payload, backward-compatible with existing plaintext secrets).
  - Add non-secret `auth_method` column (`"password" | "key"`, default `"password"`) in a new Alembic migration if explicit filtering is needed.
- Update `CredentialCreate` and `JobCredentialOut` to accept:
  - `username`
  - `auth_method`: `"password"` (default) or `"key"`
  - `secret` (password when `auth_method == "password"`, or PEM/OpenSSH private key when `auth_method == "key"`)
  - `key_phrase` (optional passphrase for encrypted private keys)
  - `port` (optional, defaults to `22`)
- Allow optional `credentials` on `external` scans in `ScanCreate.validate_by_type` and `POST /api/v1/scans` when `openvas` is selected.

### 1.2 OpenVAS / GVM Integration (`app/scanning/openvas.py`, `app/config.py`)

In `_run_openvas_scan`:
1. Query `Credential` rows (`type == "ssh"`) for `scan_id` and decrypt them.
2. Create a temporary GVM credential via `gmp.create_credential(...)`:
   - Password auth: `CredentialType.USERNAME_PASSWORD` (`login`, `password`)
   - Key auth: `CredentialType.USERNAME_SSH_KEY` (`login`, `private_key`, optional `key_phrase`)
3. Pass `ssh_credential_id` (and `ssh_credential_port` if `port` is provided) to `gmp.create_target(...)`.
4. Delete the temporary GVM credential in a `finally` block (`gmp.delete_credential(...)`) so secrets do not linger in `gvmd`.
5. Ensure `OPENVAS_SCAN_CONFIG_NAME` supports authenticated Local Security Checks (e.g., `Full and fast` rather than `Base`).

### 1.3 Presence Agent (`agent/presence_agent/ssh_audit.py`, `agent/presence_agent/main.py`)

- Update `ssh_audit.audit_host` so `paramiko.SSHClient.connect(...)` supports private keys (`pkey` loaded via `paramiko.RSAKey` / `Ed25519Key` / `ECDSAKey` with optional `key_phrase`) in addition to `password`.

### 1.4 Frontend UI (`frontend/src/lib/types.ts`, `frontend/src/pages/scans-page.tsx`)

- Allow adding `SSH` credentials whenever `engines.openvas` is enabled (both internal and external scans).
- Add an auth-method selector per SSH credential row (`Password` vs `Private Key` + optional `Passphrase`) alongside `Username` and `Port`.

---

## Phase 2 — Windows (`SMB`)

Goal: Replace `winrm` with OpenVAS's native `smb` credential type for Windows hosts.

### 2.1 Backend Model, Schemas & Migration (`app/models.py`, `app/schemas.py`, `migrations/`)

- Replace `"winrm"` with `"smb"` in `CredentialCreate` (and migrate any existing `"winrm"` references/comments in `app/models.py`, `app/config.py`, `.env.example`).
- Support Windows credential format:
  - `username` (accepts `DOMAIN\username` or `username@domain`, or an optional `domain` field formatted as `DOMAIN\username` for GVM)
  - `secret` (password)
- Add an Alembic migration if any existing `winrm` rows need normalizing to `smb`.

### 2.2 OpenVAS / GVM Integration (`app/scanning/openvas.py`)

- For `type == "smb"`, call `gmp.create_credential(...)` with `CredentialType.USERNAME_PASSWORD` (`login`, `password`).
- Attach `smb_credential_id` in `gmp.create_target(...)`.
- Clean up the temporary GVM credential in the `finally` block.

### 2.3 Presence Agent (`agent/presence_agent/`)

- Decide and implement internal-scan handling for `smb`:
  - **Option A**: Add lightweight authenticated SMB checks (e.g. via `impacket`/`smbprotocol` for SMB signing, SMBv1 exposure, share enumeration, OS version).
  - **Option B**: Skip `smb` on the lightweight agent with a clear warning/message if SMB checks are intended for OpenVAS/GVM only.

### 2.4 Frontend UI (`frontend/src/lib/types.ts`, `frontend/src/pages/scans-page.tsx`)

- Replace `WinRM` (`"winrm"`) with `SMB (Windows)` (`"smb"`).
- Show `Username (e.g. DOMAIN\user)` and `Password` inputs (hide SSH-only `Port` / key fields for `smb` rows).

---

## Phase 3 — Servers & Network Infrastructure (`ESXi` & `SNMP`)

Goal: Add VMware ESXi hypervisor credentials and full SNMP v1/v2c/v3 credentials.

### 3.1 Backend Model, Schemas & Migration (`app/models.py`, `app/schemas.py`, `migrations/`)

- Add `"esxi"` to `Credential.type` and `CredentialCreate`:
  - `username` + `secret` (password).
- Expand `"snmp"` in `Credential.type` and `CredentialCreate`:
  - Make `Credential.username` nullable in DB (Alembic migration) because SNMP v1/v2c does not use a username.
  - **SNMP v1/v2c**: `snmp_version` (`"v1"` / `"v2c"`), `community` (stored encrypted in `secret_encrypted`).
  - **SNMP v3**: `snmp_version` (`"v3"`), `username`, `secret` (auth passphrase), `auth_algorithm` (`"md5" | "sha1" | "sha256" | "sha512"`), optional `privacy_algorithm` (`"aes" | "des" | "aes128" | "aes192" | "aes256"`), and `privacy_password` (stored encrypted in `secret_encrypted`).

### 3.2 OpenVAS / GVM Integration (`app/scanning/openvas.py`)

- **ESXi**: Create `CredentialType.USERNAME_PASSWORD` (`login`, `password`) and pass `esxi_credential_id` to `gmp.create_target(...)`.
- **SNMP**:
  - v1/v2c: Create `CredentialType.SNMP` (`community=...`).
  - v3: Create `CredentialType.SNMP` (`login=...`, `password=...`, `auth_algorithm=...`, `privacy_algorithm=...`, `privacy_password=...`).
  - Pass `snmp_credential_id` to `gmp.create_target(...)`.
- Clean up temporary GVM credentials in the `finally` block.
- Note: `gmp.create_target(...)` accepts one credential UUID per type (`ssh`, `smb`, `esxi`, `snmp`), so enforce or select at most one credential per type per scan/target.

### 3.3 Presence Agent (`agent/presence_agent/`)

- Decide and implement internal-scan handling for `esxi` and `snmp`:
  - Optional lightweight checks (e.g., `pysnmp` for SNMP v1/v2c default community / sysDescr checks, or ESXi API version check) or explicit OpenVAS-only handling.

### 3.4 Frontend UI (`frontend/src/lib/types.ts`, `frontend/src/pages/scans-page.tsx`)

- Add `ESXi` (`"esxi"`) and `SNMP` (`"snmp"`) to `CredentialType`.
- Render conditional inputs per type:
  - **ESXi**: `Username`, `Password`.
  - **SNMP**: Version selector (`v1/v2c` vs `v3`):
    - `v1/v2c`: `Community string`.
    - `v3`: `Username`, `Auth algorithm`, `Auth passphrase`, `Privacy algorithm`, `Privacy passphrase`.

---

## Summary by Phase

| Phase | Target | Credential Type(s) | Key Files |
|---|---|---|---|
| **Phase 1** | Linux / Unix | `ssh` (password & private key) | `app/models.py`, `app/schemas.py`, `app/routers/scans.py`, `app/scanning/openvas.py`, `agent/presence_agent/ssh_audit.py`, `frontend/src/pages/scans-page.tsx` |
| **Phase 2** | Windows | `smb` (replaces `winrm`) | `app/models.py`, `app/schemas.py`, `migrations/`, `app/scanning/openvas.py`, `agent/presence_agent/`, `frontend/src/lib/types.ts`, `frontend/src/pages/scans-page.tsx` |
| **Phase 3** | Servers & Network | `esxi`, `snmp` (v1/v2c & v3) | `app/models.py`, `app/schemas.py`, `migrations/`, `app/scanning/openvas.py`, `agent/presence_agent/`, `frontend/src/lib/types.ts`, `frontend/src/pages/scans-page.tsx` |

---

## Decisions to Confirm Before Starting Phase 1

1. **External OpenVAS credentials**: Enable `credentials` on `external` OpenVAS scans in Phase 1 (recommended, since `app/scanning/openvas.py` runs there)?
2. **Presence Agent scope for Phases 2 & 3**: Should the agent add lightweight checks for `smb` / `esxi` / `snmp`, or run `ssh` only on the agent while reserving `smb`/`esxi`/`snmp` for OpenVAS/GVM?
3. **`winrm` replacement**: Replace `"winrm"` completely with `"smb"` in Phase 2, or keep `"winrm"` as an alias?
