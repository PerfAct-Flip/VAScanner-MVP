# Setup Guide: Deploying VAScanner on a New Linux Device

This guide explains how to deploy the **VAScanner** backend, frontend, PostgreSQL, and OpenVAS/GVM stack on a dedicated Linux machine, and connect it to your current devices on the network.

---

## 1. Prerequisites on the Linux Scanner Host

- **OS**: Linux (Ubuntu/Debian/RHEL/etc., x86_64)
- **Docker & Docker Compose v2**:
  ```bash
  docker --version
  docker compose version
  ```
- **Git** (to clone the repository)
- **Network / Firewall**:
  - Allow inbound TCP `8088` on the Linux scanner host if you want to open the Web UI / API from your other devices (`http://<SCANNER_IP>:8088`).
  - Outbound access from the Linux scanner host to your target devices (`22/tcp` for SSH, `445/tcp` for SMB, `443/tcp` for ESXi, `161/udp` for SNMP).

---

## 2. Clone & Configure the Scanner Stack

1. **Clone the repository** on the Linux device:
   ```bash
   git clone <your-repo-url> VAScanner-MVP
   cd VAScanner-MVP
   ```

2. **Create `.env` from `.env.example`**:
   ```bash
   cp .env.example .env
   ```

3. **Generate `CREDENTIAL_ENCRYPTION_KEY`** (used to encrypt SSH/SMB/ESXi/SNMP secrets at rest):
   ```bash
   python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```
   Paste the generated key into `.env`:
   ```env
   CREDENTIAL_ENCRYPTION_KEY=<paste-generated-key-here>
   ```

4. **Enable authenticated OpenVAS scans** (recommended for external OpenVAS scans):
   - In `.env`:
     ```env
     OPENVAS_SCAN_CONFIG_NAME=Full and fast
     ```
   - In `docker-compose.yml`, under `services.openvas.environment`, change:
     ```yaml
     - SKIPSYNC=false
     ```
   *(If you only want fast local testing without CVE feeds, leave `SKIPSYNC=true` and `OPENVAS_SCAN_CONFIG_NAME=Base`.)*

---

## 3. Start the Scanner Services

```bash
docker compose up -d --build
```

Check container status:
```bash
docker compose ps
```

If `SKIPSYNC=false`, watch the first-time OpenVAS vulnerability feed sync (takes ~10–20 minutes once; persisted in the `gvmd_data` volume):
```bash
docker compose logs -f openvas
```

Once running:
- **Web UI**: `http://<SCANNER_IP>:8088` (or `http://localhost:8088` locally)
- **API / Swagger Docs**: `http://<SCANNER_IP>:8088/docs`
- **Health check**: `http://<SCANNER_IP>:8088/health`

---

## 4. Set Up the Presence Agent (for Internal Scans)

Run the Presence Agent on the Linux scanner host (or any Linux machine inside the target LAN) so it can discover hosts and run authenticated **SSH**, **SMB**, **ESXi**, and **SNMP** audits:

```bash
cd agent
docker build -t presence-agent:local .
docker run -d --name presence-agent \
  --restart unless-stopped \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  -e BACKEND_URL=http://<SCANNER_IP>:8088 \
  -e AGENT_NAME=linux-scanner-agent \
  -v presence_agent_data:/data \
  presence-agent:local
```

> **Note:** If the agent runs on the same Linux machine as the backend, `BACKEND_URL=http://localhost:8088` works. If it runs on a different machine on your LAN, use `http://<SCANNER_IP>:8088`.

Verify the agent is **online**:
- Open `http://<SCANNER_IP>:8088/agents` in your browser, or run:
  ```bash
  curl -s http://localhost:8088/api/v1/agents
  ```

---

## 5. Connect & Scan Your Current Devices

1. **Open the Web UI** from your current device's browser: `http://<SCANNER_IP>:8088`.
2. **Add your current devices** under **Assets** (IP address / hostname), or let **Discovery** find them automatically on an **Internal** scan.
3. **Prepare target devices** (if scanning with credentials):
   - **Linux**: SSH reachable on `22/tcp` (password or SSH key).
   - **Windows**: `445/tcp` (SMB-In) allowed in Windows Defender Firewall; for local non-built-in admin accounts in a workgroup, set `LocalAccountTokenFilterPolicy = 1` (see [TESTING.md](file:///home/siyu/Devloper/work/VAScanner-MVP/TESTING.md#L120-L127)).
   - **ESXi**: `443/tcp` management `/sdk` reachable.
   - **SNMP**: `161/udp` reachable (v1/v2c community or v3 credentials).
4. **Start a scan** under **Scans** → **New scan**, attach the matching credential(s), and view findings in **OpenVAS Results** / **Nuclei Results**.
