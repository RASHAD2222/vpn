# Nafaq VPN — Real Verification Guide (No Fake Tunnels)

## Phase 1: Project Build & Privilege Separation
```powershell
dotnet restore NafaqVpn.sln
dotnet build NafaqVpn.sln -c Release -r win-x64
```
- Confirm `NafaqVpn.Client.exe` launches **without** a UAC elevation prompt (`asInvoker`).
- Confirm `sc.exe query NafaqVpnService` reports `STATE : 4  RUNNING`.

## Phase 2: Single-Server Real WireGuardNT Tunnel
- Obtain a real WireGuard keypair and register your device public key on Ubuntu:
  `sudo wg set wg0 peer <CLIENT_PUBKEY> allowed-ips 10.8.0.2/32`
- Connect via `NafaqVpn.Client.exe`.
- Verify tunnel interface and handshake on Windows:
  ```powershell
  Get-NetAdapter -Name "NafaqVpnTunnel"
  curl.exe -4 https://api.ipify.org
  ```
- Verify handshake on Ubuntu server:
  `sudo wg show wg0` (check `latest handshake` and non-zero `transfer`).

## Phase 3: Node.js + PostgreSQL Backend Verification
```bash
psql "$DATABASE_URL" -f backend/sql/schema.sql
curl -k https://localhost:8443/health
```
- Confirm `device_keys` stores only `public_key` and NEVER `private_key`.
- Confirm Free user receives HTTP `403` when requesting a `is_pro_only = true` server.

## Phase 4: WFP Kill Switch, DNS & IPv6 Leak Verification
- While connected with Kill Switch enabled, dump active WFP filters:
  ```powershell
  netsh wfp show filters file=%TEMP%\wfp_filters.xml
  Select-String -Path $env:TEMP\wfp_filters.xml -Pattern "NafaqVpn"
  ```
- Disconnect or block UDP 51820 to test Kill Switch: outbound traffic to non-loopback IPs MUST fail immediately until Kill Switch is disabled.
- Check DNS & IPv6 leaks using `dnsleaktest.com` and `test-ipv6.com` while connected.

## Phase 5: Installer & Clean Uninstall Verification
- Build binaries:
  ```powershell
  dotnet publish src/NafaqVpn.Client -c Release -r win-x64 --self-contained -o publish/client
  dotnet publish src/NafaqVpn.Service -c Release -r win-x64 --self-contained -o publish/service
  ISCC.exe installer\NafaqVpnSetup.iss
  ```
- Install on clean Windows 11 (22H2/24H2) VM, verify auto-start and DPAPI key file ACLs via:
  `icacls "$env:ProgramData\NafaqVpn"`
- Uninstall and verify `sc.exe query NafaqVpnService` returns service does not exist (1060).
