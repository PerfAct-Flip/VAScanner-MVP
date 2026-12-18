# Testing Guide: Linux (`SSH`), Windows (`SMB`), ESXi & SNMP Authenticated Scans

This guide walks through testing **Phase 1 (Linux / SSH)**, **Phase 2 (Windows / SMB)**, and **Phase 3 (ESXi & SNMP)** end-to-end against real targets.

---

## 1. Prerequisites & Stack Setup

### 1.1 Environment file (`.env`)

Copy `.env.example` to `.env` if you haven't already, and set `CREDENTIAL_ENCRYPTION_KEY`:

```bash
cp .env.example .env
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Put that generated key into `CREDENTIAL_ENCRYPTION_KEY=` in `.env`.

> **Note for real OpenVAS authenticated checks (external scans):**
> - In `.env`, set `OPENVAS_SCAN_CONFIG_NAME=Full and fast` (the `Base` config only performs basic host/port checks and skips authenticated Local Security Checks).
> - In `docker-compose.yml`, set `SKIPSYNC=false` on the `openvas` service so GVM downloads the vulnerability feeds (first boot takes 10–20 minutes; watch with `docker compose logs -f openvas`).

### 1.2 Start Backend + Frontend + OpenVAS

```bash
docker compose up -d --build
```

- Web UI & API: `http://localhost:8088`
- Swagger Docs: `http://localhost:8088/docs`
- Alembic migrations (including `d4f2a8b1c9e0` and `e7c1b3a9f210`) run automatically on container start.

### 1.3 Start the Presence Agent (required for `internal` scans)

If you want to test **internal scans** (SSH audit & SMB audit via the Presence Agent):

```bash
cd agent
docker build -t presence-agent:local .
docker run -d --name presence-agent \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  -e BACKEND_URL=http://localhost:8088 \
  -e AGENT_NAME=local-test-agent \
  -v presence_agent_data:/data \
  presence-agent:local
```

Verify the agent is `online` in the UI (**Agents** page) or via API:

```bash
curl -s http://localhost:8088/api/v1/agents
```

---

## 2. Testing a Linux Device (`SSH`)

### Target Preparation (Linux host)
- Ensure SSH is reachable on port `22` (or a custom port).
- For **password auth**: ensure `PasswordAuthentication yes` (or test account with password) works from the scanner/agent host.
- For **SSH key auth**: ensure the public key is in `~/.ssh/authorized_keys` for the target user, and keep the PEM/OpenSSH private key (and passphrase, if encrypted).

### Option A — Via Web UI (`http://localhost:8088`)

1. Go to **Assets** and add your Linux host (IP address or hostname).
2. Go to **Scans** → **New scan**.
3. Choose either:
   - **Internal**: select your Presence Agent, check **Nuclei** and **OpenVAS / Authenticated Audit** (uncheck **Discovery** if you want to scan only the selected asset).
   - **External**: select your Linux asset and check **OpenVAS / Authenticated Audit** (requires `gvmd` socket ready and feeds synced).
4. Under **Credentials**, click **Add credential**:
   - Type: **SSH**
   - Username: your Linux user (e.g. `ubuntu` or `scanuser`)
   - Port: `22` (or custom port)
   - Auth method:
     - **Password**: enter the password
     - **SSH Key**: paste the private key (`-----BEGIN OPENSSH PRIVATE KEY-----`) and optional passphrase
5. Click **Start scan**.

### Option B — Via `curl`

#### Internal scan (Presence Agent — password or key)
```bash
# Replace agent_id and asset_ids with your actual IDs
curl -s -X POST http://localhost:8088/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
    "type": "internal",
    "agent_id": 1,
    "asset_ids": [1],
    "engines": ["openvas"],
    "credentials": [
      {
        "type": "ssh",
        "auth_method": "password",
        "username": "ubuntu",
        "secret": "your-password",
        "port": 22
      }
    ]
  }'
```

#### External scan (OpenVAS / GVM — SSH private key)
```bash
curl -s -X POST http://localhost:8088/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
    "type": "external",
    "asset_ids": [1],
    "engines": ["openvas"],
    "credentials": [
      {
        "type": "ssh",
        "auth_method": "key",
        "username": "ubuntu",
        "secret": "-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----",
        "key_phrase": "optional-passphrase",
        "port": 22
      }
    ]
  }'
```

### Expected Linux Results
- **Internal scan (`openvas` tab on Scan Detail)**:
  - Informational banner confirming authenticated SSH login + `uname -a`.
  - Listening TCP ports (`ss -tln` / `netstat -tln`).
  - Misconfiguration findings if applicable: `PermitRootLogin yes`, `PasswordAuthentication yes`, weak SSH ciphers/MACs/KEX, pending OS package updates (`apt`/`dnf`/`yum`), unrestricted `NOPASSWD: ALL` sudo, old kernel.
- **External scan (`openvas` tab)**:
  - OpenVAS/GVM authenticated Local Security Checks (OS/package CVE checks when `Full and fast` + synced feeds are enabled).

---

## 3. Testing a Windows Device (`SMB`)

### Target Preparation (Windows host)

1. **Port 445 reachable**: Ensure **File and Printer Sharing (SMB-In)** is allowed in Windows Defender Firewall for the network profile (Private/Domain) so TCP port `445` is reachable from the scanner/agent.
2. **Enable SMB service** (`Server` / `LanmanServer` service running).
3. **Local Administrator accounts (non-domain Windows workgroup)**:
   - Windows UAC remote restrictions block remote administrative share/registry access (`ADMIN$`, `C$`) for local non-built-in Administrator accounts unless `LocalAccountTokenFilterPolicy` is enabled, or a domain admin / built-in Administrator account is used.
   - To allow a local Administrator account to authenticate remotely over SMB for VA testing (PowerShell as Admin):
     ```powershell
     New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "LocalAccountTokenFilterPolicy" -Value 1 -PropertyType DWord -Force
     ```
   - Make sure the account password is non-empty (Windows blocks SMB network logins with blank passwords by default).

### Option A — Via Web UI (`http://localhost:8088`)

1. Go to **Assets** and add your Windows host IP address.
2. Go to **Scans** → **New scan**.
3. Choose **Internal** (select your Presence Agent) or **External** (OpenVAS/GVM), select your Windows asset, and keep **OpenVAS / Authenticated Audit** checked.
4. Click **Add credential**:
   - Type: **SMB**
   - Username: `Administrator` (or `CORP\scanuser`)
   - Domain (optional): `CORP` (or leave blank for local account / `.`)
   - Password: the Windows user's password
   - Port: `445` (or leave blank for default `445`)
5. Click **Start scan**.

### Option B — Via `curl`

#### Internal scan (Presence Agent SMB audit)
```bash
curl -s -X POST http://localhost:8088/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
    "type": "internal",
    "agent_id": 1,
    "asset_ids": [2],
    "engines": ["openvas"],
    "credentials": [
      {
        "type": "smb",
        "username": "scanuser",
        "domain": "WORKGROUP",
        "secret": "your-windows-password",
        "port": 445
      }
    ]
  }'
```

#### External scan (OpenVAS / GVM with SMB credential)
```bash
curl -s -X POST http://localhost:8088/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
    "type": "external",
    "asset_ids": [2],
    "engines": ["openvas"],
    "credentials": [
      {
        "type": "smb",
        "username": "CORP\\scanuser",
        "secret": "your-windows-password"
      }
    ]
  }'
```

### Expected Windows Results
- **Internal scan (`openvas` tab on Scan Detail)**:
  - Informational finding confirming SMB OS/domain discovery (`smb-os-discovery`).
  - Informational finding listing enumerated shares (`smb-enum-shares`, e.g. `ADMIN$`, `C$`, `IPC$`).
  - **High** finding if SMBv1 (`NT LM 0.12`) is enabled.
  - **Medium** finding if SMB message signing is disabled / not required (`smb2-security-mode` / `smb-security-mode`) or anonymous read/write share access is present.
- **External scan (`openvas` tab)**:
  - OpenVAS/GVM authenticated Windows LSCs (missing Windows patches/KB checks, registry-based checks when `Full and fast` + synced feeds are enabled).

---

## 4. Testing an ESXi Host (`ESXi`)

### Target Preparation (VMware ESXi)
- Ensure HTTPS management port `443/tcp` is reachable from the scanner/agent.
- Have a valid ESXi user account (e.g. `root` or a dedicated read-only/audit user).

### Via Web UI or `curl`

#### Internal scan (Presence Agent ESXi `/sdk` audit)
```bash
curl -s -X POST http://localhost:8088/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
    "type": "internal",
    "agent_id": 1,
    "asset_ids": [3],
    "engines": ["openvas"],
    "credentials": [
      {
        "type": "esxi",
        "username": "root",
        "secret": "your-esxi-password",
        "port": 443
      }
    ]
  }'
```

#### External scan (OpenVAS / GVM with ESXi credential)
```bash
curl -s -X POST http://localhost:8088/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
    "type": "external",
    "asset_ids": [3],
    "engines": ["openvas"],
    "credentials": [
      {
        "type": "esxi",
        "username": "root",
        "secret": "your-esxi-password"
      }
    ]
  }'
```

### Expected ESXi Results
- **Internal scan (`openvas` tab)**:
  - Informational finding confirming `/sdk` authentication + ESXi `fullName` & `build`.
  - **Low** finding if the management endpoint uses a self-signed/untrusted TLS certificate.
  - **Medium** finding if SSH (`22/tcp`) is enabled on the ESXi host.
  - **High** finding if ESXi major version `< 7` (End-of-Life).
- **External scan (`openvas` tab)**:
  - OpenVAS/GVM authenticated ESXi checks (`esxi_credential_id` attached to target).

---

## 5. Testing a Server / Network Device (`SNMP`)

### Target Preparation
- Ensure UDP port `161` is reachable from the scanner/agent.
- Note whether the device uses **SNMP v1/v2c** (community string) or **SNMP v3** (`username`, `auth_algorithm` `sha1`/`md5`, auth passphrase, and optional `privacy_algorithm` `aes`/`des` + privacy passphrase).

### Via `curl`

#### SNMP v2c (Community String)
```bash
curl -s -X POST http://localhost:8088/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
    "type": "internal",
    "agent_id": 1,
    "asset_ids": [4],
    "engines": ["openvas"],
    "credentials": [
      {
        "type": "snmp",
        "snmp_version": "v2c",
        "secret": "public",
        "port": 161
      }
    ]
  }'
```

#### SNMP v3 (`authPriv` with SHA1 + AES)
```bash
curl -s -X POST http://localhost:8088/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
    "type": "external",
    "asset_ids": [4],
    "engines": ["openvas"],
    "credentials": [
      {
        "type": "snmp",
        "snmp_version": "v3",
        "username": "snmpaudit",
        "snmp_auth_algorithm": "sha1",
        "secret": "auth-passphrase",
        "snmp_privacy_algorithm": "aes",
        "snmp_privacy_password": "priv-passphrase",
        "port": 161
      }
    ]
  }'
```

### Expected SNMP Results
- **SNMP v1/v2c**:
  - **Medium** finding for cleartext SNMPv1/v2c.
  - **High** finding if a default/weak community string (`public`, `private`, etc.) is accepted.
  - **Informational** finding with `sysDescr`, `sysName`, `sysLocation`.
- **SNMP v3**:
  - **Informational** finding with `sysDescr`, `sysName`, `sysLocation`.
  - **Low** finding if `authNoPriv` (no privacy encryption) or `md5` auth is used; **Medium** if `des` privacy is used.

---

## 6. Testing a Mixed Multi-Platform Scan Together

You can attach both an **SSH** and an **SMB** credential to a single scan targeting both assets:

```bash
curl -s -X POST http://localhost:8088/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
    "type": "internal",
    "agent_id": 1,
    "asset_ids": [1, 2],
    "engines": ["openvas"],
    "credentials": [
      { "type": "ssh", "auth_method": "password", "username": "ubuntu", "secret": "linux-pass", "port": 22 },
      { "type": "smb", "username": "Administrator", "secret": "win-pass", "port": 445 }
    ]
  }'
```

- On the Linux host, SSH succeeds and records Linux findings.
- On the Windows host, SMB succeeds and records Windows findings.

---

## 7. Quick Troubleshooting

| Symptom | Likely Cause & Fix |
|---|---|
| `OpenVAS socket missing at /run/gvmd/gvmd.sock` | `openvas` container is still initializing/syncing feeds; check `docker compose logs -f openvas`. |
| External OpenVAS finds only ports, no OS/CVE findings | `OPENVAS_SCAN_CONFIG_NAME` is still `Base` or `SKIPSYNC=true` was left enabled; switch to `Full and fast` with `SKIPSYNC=false`. |
| Windows internal scan fails with `Connection refused` / `timed out` on port 445 | Port `445/tcp` is blocked by Windows Firewall or unreachable from the Docker host/agent. |
| Windows SMB reports `The SMB credential was rejected` | Wrong username/password/domain, blank password, or Windows UAC `LocalAccountTokenFilterPolicy` blocking remote logon. |
| Linux SSH key fails with `Invalid SSH private key or wrong passphrase` | Ensure the full `BEGIN ... PRIVATE KEY` / `END ... PRIVATE KEY` header and footer are pasted and `key_phrase` matches if encrypted. |
