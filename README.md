# Nafaq VPN (Windows 11)

- **Client**: C# / .NET 8 / WPF (unprivileged `asInvoker`, RTL/LTR, Light/Dark, System Tray)
- **Service**: Elevated Windows Service (`LocalSystem`) using official WireGuardNT (`wireguard.dll`), dynamic WFP Kill Switch, DNS/IPv6 leak guards, and DPAPI key storage.
- **Backend**: Node.js + Express + TypeScript + PostgreSQL (Zero-Log schema, HTTPS-only, Free/Pro plans).
- **Server**: Ubuntu 22.04/24.04 WireGuard setup script under `server-ubuntu/`.
- **Installer**: Inno Setup script under `installer/NafaqVpnSetup.iss`.

See `tests/PHASE_TESTS.md` for real verification commands after each phase.
