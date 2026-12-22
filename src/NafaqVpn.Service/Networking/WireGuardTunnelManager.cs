using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using NafaqVpn.Core.Crypto;
using NafaqVpn.Core.Models;
using NafaqVpn.Service.Native;

namespace NafaqVpn.Service.Networking;

public sealed class WireGuardTunnelManager : IDisposable
{
    private const string AdapterName = "NafaqVpnTunnel";
    private const string TunnelType = "WireGuard";
    private static readonly Guid AdapterGuid = new("D1A9B3F2-4E81-4C5A-9F12-7E3B6D4C2A09");

    private readonly DpapiKeyStore _keyStore;
    private readonly WfpKillSwitch _killSwitch = new();
    private readonly object _sync = new();

    private IntPtr _adapter = IntPtr.Zero;
    private TunnelState _state = TunnelState.Disconnected;
    private TunnelConnectRequest? _activeRequest;
    private string? _resolvedEndpointIp;
    private DateTimeOffset? _connectedSinceUtc;
    private ulong _lastRxBytes;
    private ulong _lastTxBytes;
    private DateTimeOffset _lastStatsTime = DateTimeOffset.UtcNow;
    private string? _lastError;

    public WireGuardTunnelManager(DpapiKeyStore keyStore)
    {
        _keyStore = keyStore;
    }

    public string EnsureDevicePublicKey()
    {
        if (!_keyStore.HasStoredKey())
        {
            var pair = WireGuardKeyGenerator.Generate();
            try
            {
                _keyStore.SavePrivateKey(pair.PrivateKey);
                return pair.PublicKeyBase64;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pair.PrivateKey);
                CryptographicOperations.ZeroMemory(pair.PresharedKey);
            }
        }

        var existingPrivate = _keyStore.LoadPrivateKey();
        try
        {
            return WireGuardKeyGenerator.DerivePublicKeyBase64(existingPrivate);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(existingPrivate);
        }
    }

    public void Connect(TunnelConnectRequest request)
    {
        lock (_sync)
        {
            _state = TunnelState.Connecting;
            _lastError = null;

            byte[]? privateKey = null;
            try
            {
                // Resolve endpoint hostname BEFORE enabling Kill Switch WFP block rules
                var addresses = Dns.GetHostAddresses(request.EndpointHost);
                var endpointIp = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                    ?? addresses.FirstOrDefault()
                    ?? throw new InvalidOperationException($"Unable to resolve VPN server host: {request.EndpointHost}");
                _resolvedEndpointIp = endpointIp.ToString();

                privateKey = _keyStore.LoadPrivateKey();
                var serverPubKey = Convert.FromBase64String(request.ServerPublicKey);
                byte[]? psk = string.IsNullOrWhiteSpace(request.PresharedKeyBase64)
                    ? null
                    : Convert.FromBase64String(request.PresharedKeyBase64);

                CloseAdapterLocked();

                _adapter = WireGuardNtInterop.OpenAdapter(AdapterName);
                if (_adapter == IntPtr.Zero)
                {
                    _adapter = WireGuardNtInterop.CreateAdapter(AdapterName, TunnelType, in AdapterGuid);
                }

                if (_adapter == IntPtr.Zero)
                    throw new InvalidOperationException($"WireGuardCreateAdapter failed: Win32 error {Marshal.GetLastWin32Error()}");

                ApplyWireGuardConfig(_adapter, privateKey, serverPubKey, psk, endpointIp, request);

                WireGuardNtInterop.GetAdapterLuid(_adapter, out var luid);

                if (request.EnableKillSwitch || request.BlockDnsLeaks || request.BlockIpv6Leaks)
                {
                    _killSwitch.Enable(endpointIp, luid.Value, request.BlockIpv6Leaks, request.BlockDnsLeaks);
                }

                ConfigureInterfaceAddressesAndDns(AdapterName, request);

                if (!WireGuardNtInterop.SetAdapterState(_adapter, WireGuardNtInterop.AdapterState.Up))
                    throw new InvalidOperationException($"WireGuardSetAdapterState(Up) failed: Win32 error {Marshal.GetLastWin32Error()}");

                _activeRequest = request;
                _connectedSinceUtc = DateTimeOffset.UtcNow;
                _lastRxBytes = 0;
                _lastTxBytes = 0;
                _lastStatsTime = DateTimeOffset.UtcNow;
                _state = TunnelState.Connected;
            }
            catch (Exception ex)
            {
                _killSwitch.Disable();
                CloseAdapterLocked();
                _state = TunnelState.Error;
                _lastError = ex.Message;
                throw;
            }
            finally
            {
                if (privateKey != null)
                    CryptographicOperations.ZeroMemory(privateKey);
            }
        }
    }

    public void Disconnect()
    {
        lock (_sync)
        {
            _state = TunnelState.Disconnecting;
            try
            {
                _killSwitch.Disable();
                CloseAdapterLocked();
                _activeRequest = null;
                _connectedSinceUtc = null;
                _resolvedEndpointIp = null;
                _state = TunnelState.Disconnected;
            }
            catch (Exception ex)
            {
                _lastError = ex.Message;
                _state = TunnelState.Error;
            }
        }
    }

    public TunnelStatusSnapshot GetStatus()
    {
        lock (_sync)
        {
            ulong rx = _lastRxBytes;
            ulong tx = _lastTxBytes;
            double downRate = 0;
            double upRate = 0;
            DateTimeOffset? lastHandshake = null;

            if (_state == TunnelState.Connected && _adapter != IntPtr.Zero)
            {
                if (TryReadPeerStats(_adapter, out var curRx, out var curTx, out var handshakeFileTime))
                {
                    var now = DateTimeOffset.UtcNow;
                    var elapsed = (now - _lastStatsTime).TotalSeconds;
                    if (elapsed > 0.1)
                    {
                        downRate = curRx >= _lastRxBytes ? (curRx - _lastRxBytes) / elapsed : 0;
                        upRate = curTx >= _lastTxBytes ? (curTx - _lastTxBytes) / elapsed : 0;
                        _lastRxBytes = curRx;
                        _lastTxBytes = curTx;
                        _lastStatsTime = now;
                    }
                    rx = curRx;
                    tx = curTx;
                    if (handshakeFileTime > 0)
                    {
                        lastHandshake = DateTimeOffset.FromFileTime(unchecked((long)handshakeFileTime));
                    }
                }
            }

            return new TunnelStatusSnapshot(
                _state,
                _activeRequest?.ServerId,
                _activeRequest?.ClientAddressV4,
                _activeRequest?.ClientAddressV6,
                _resolvedEndpointIp,
                _connectedSinceUtc,
                rx,
                tx,
                downRate,
                upRate,
                _killSwitch.IsActive,
                lastHandshake,
                _lastError
            );
        }
    }

    private static unsafe void ApplyWireGuardConfig(
        IntPtr adapter,
        byte[] privateKey,
        byte[] serverPublicKey,
        byte[]? presharedKey,
        IPAddress endpointIp,
        TunnelConnectRequest req)
    {
        var allowedList = req.AllowedIps.Select(ParseCidr).ToArray();

        int ifaceSize = Marshal.SizeOf<WireGuardNtInterop.WIREGUARD_INTERFACE>();
        int peerSize = Marshal.SizeOf<WireGuardNtInterop.WIREGUARD_PEER>();
        int ipSize = Marshal.SizeOf<WireGuardNtInterop.WIREGUARD_ALLOWED_IP>();
        int totalSize = ifaceSize + peerSize + (allowedList.Length * ipSize);

        IntPtr buffer = Marshal.AllocHGlobal(totalSize);
        try
        {
            new Span<byte>((void*)buffer, totalSize).Clear();

            var iface = (WireGuardNtInterop.WIREGUARD_INTERFACE*)buffer;
            iface->Flags = WireGuardNtInterop.InterfaceFlags.HasPrivateKey | WireGuardNtInterop.InterfaceFlags.ReplacePeers;
            iface->PeersCount = 1;
            Marshal.Copy(privateKey, 0, (IntPtr)iface->PrivateKey, 32);

            var peer = (WireGuardNtInterop.WIREGUARD_PEER*)(buffer + ifaceSize);
            peer->Flags = WireGuardNtInterop.PeerFlags.HasPublicKey
                | WireGuardNtInterop.PeerFlags.HasEndpoint
                | WireGuardNtInterop.PeerFlags.HasPersistentKeepalive
                | WireGuardNtInterop.PeerFlags.ReplaceAllowedIps;
            peer->PersistentKeepalive = (ushort)Math.Clamp(req.PersistentKeepalive, 0, 65535);
            Marshal.Copy(serverPublicKey, 0, (IntPtr)peer->PublicKey, 32);

            if (presharedKey is { Length: 32 })
            {
                peer->Flags |= WireGuardNtInterop.PeerFlags.HasPresharedKey;
                Marshal.Copy(presharedKey, 0, (IntPtr)peer->PresharedKey, 32);
            }

            if (endpointIp.AddressFamily == AddressFamily.InterNetwork)
            {
                peer->Endpoint.Ipv4.sin_family = WireGuardNtInterop.AF_INET;
                peer->Endpoint.Ipv4.sin_port = (ushort)IPAddress.HostToNetworkOrder((short)req.EndpointPort);
                peer->Endpoint.Ipv4.sin_addr = BitConverter.ToUInt32(endpointIp.GetAddressBytes(), 0);
            }
            else
            {
                peer->Endpoint.Ipv6.sin6_family = WireGuardNtInterop.AF_INET6;
                peer->Endpoint.Ipv6.sin6_port = (ushort)IPAddress.HostToNetworkOrder((short)req.EndpointPort);
                Marshal.Copy(endpointIp.GetAddressBytes(), 0, (IntPtr)peer->Endpoint.Ipv6.sin6_addr, 16);
            }

            peer->AllowedIPsCount = (uint)allowedList.Length;

            var allowedPtr = (WireGuardNtInterop.WIREGUARD_ALLOWED_IP*)(buffer + ifaceSize + peerSize);
            for (int i = 0; i < allowedList.Length; i++)
            {
                allowedPtr[i] = allowedList[i];
            }

            if (!WireGuardNtInterop.SetConfiguration(adapter, buffer, (uint)totalSize))
                throw new InvalidOperationException($"WireGuardSetConfiguration failed: Win32 error {Marshal.GetLastWin32Error()}");
        }
        finally
        {
            // Wipe sensitive private key memory before freeing
            new Span<byte>((void*)buffer, totalSize).Clear();
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static unsafe bool TryReadPeerStats(IntPtr adapter, out ulong rx, out ulong tx, out ulong lastHandshake)
    {
        rx = 0;
        tx = 0;
        lastHandshake = 0;
        uint size = 4096;
        IntPtr buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            if (!WireGuardNtInterop.GetConfiguration(adapter, buffer, ref size))
                return false;

            var iface = (WireGuardNtInterop.WIREGUARD_INTERFACE*)buffer;
            if (iface->PeersCount == 0)
                return false;

            var peer = (WireGuardNtInterop.WIREGUARD_PEER*)(buffer + Marshal.SizeOf<WireGuardNtInterop.WIREGUARD_INTERFACE>());
            rx = peer->RxBytes;
            tx = peer->TxBytes;
            lastHandshake = peer->LastHandshake;
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static unsafe WireGuardNtInterop.WIREGUARD_ALLOWED_IP ParseCidr(string cidr)
    {
        var parts = cidr.Split('/');
        var ip = IPAddress.Parse(parts[0].Trim());
        byte prefix = byte.Parse(parts[1].Trim());
        var bytes = ip.GetAddressBytes();
        var item = new WireGuardNtInterop.WIREGUARD_ALLOWED_IP
        {
            AddressFamily = ip.AddressFamily == AddressFamily.InterNetwork
                ? WireGuardNtInterop.AF_INET
                : WireGuardNtInterop.AF_INET6,
            Cidr = prefix
        };
        Marshal.Copy(bytes, 0, (IntPtr)item.Address, bytes.Length);
        return item;
    }

    private static void ConfigureInterfaceAddressesAndDns(string alias, TunnelConnectRequest req)
    {
        // Use netsh with deterministic arguments (no shell injection; values validated before calling)
        var (ipV4, maskLen) = SplitCidr(req.ClientAddressV4);
        RunNetsh($"interface ipv4 set address name=\"{alias}\" static {ipV4} {PrefixToMask(maskLen)}");
        RunNetsh($"interface ipv4 set subinterface \"{alias}\" mtu={Math.Clamp(req.Mtu, 1280, 1500)} store=active");

        if (req.DnsServers.Length > 0)
        {
            var firstDns = IPAddress.Parse(req.DnsServers[0]);
            RunNetsh($"interface ipv4 set dnsservers name=\"{alias}\" static {firstDns} register=none validate=no");
            for (int i = 1; i < req.DnsServers.Length; i++)
            {
                var extraDns = IPAddress.Parse(req.DnsServers[i]);
                RunNetsh($"interface ipv4 add dnsservers name=\"{alias}\" {extraDns} index={i + 1} validate=no");
            }
        }

        if (!string.IsNullOrWhiteSpace(req.ClientAddressV6))
        {
            RunNetsh($"interface ipv6 add address interface=\"{alias}\" address={req.ClientAddressV6} store=active");
        }
    }

    private static (string Ip, int Prefix) SplitCidr(string cidr)
    {
        var p = cidr.Split('/');
        var ip = IPAddress.Parse(p[0]).ToString();
        var prefix = int.Parse(p[1]);
        return (ip, prefix);
    }

    private static string PrefixToMask(int prefix)
    {
        uint mask = prefix == 0 ? 0 : 0xffffffffu << (32 - prefix);
        return new IPAddress(new[]
        {
            (byte)((mask >> 24) & 0xff),
            (byte)((mask >> 16) & 0xff),
            (byte)((mask >> 8) & 0xff),
            (byte)(mask & 0xff)
        }).ToString();
    }

    private static void RunNetsh(string args)
    {
        using var proc = Process.Start(new ProcessStartInfo("netsh.exe", args)
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        });
        proc?.WaitForExit(10_000);
    }

    private void CloseAdapterLocked()
    {
        if (_adapter != IntPtr.Zero)
        {
            WireGuardNtInterop.SetAdapterState(_adapter, WireGuardNtInterop.AdapterState.Down);
            WireGuardNtInterop.CloseAdapter(_adapter);
            _adapter = IntPtr.Zero;
        }
    }

    public void Dispose()
    {
        Disconnect();
        _killSwitch.Dispose();
    }
}
