using System.Runtime.InteropServices;

namespace NafaqVpn.Service.Native;

/// <summary>
/// P/Invoke bindings matching the official wireguard.h ABI from WireGuardNT.
/// Reference: https://git.zx2c4.com/wireguard-nt/tree/api/wireguard.h
/// Note: Verify struct alignment (Pack = 8) on x64 and bundle signed wireguard.dll.
/// </summary>
internal static class WireGuardNtInterop
{
    private const string DllName = "wireguard.dll";

    public const ushort AF_INET = 2;
    public const ushort AF_INET6 = 23;

    [Flags]
    public enum InterfaceFlags : uint
    {
        HasPublicKey = 1 << 0,
        HasPrivateKey = 1 << 1,
        HasListenPort = 1 << 2,
        ReplacePeers = 1 << 3
    }

    [Flags]
    public enum PeerFlags : uint
    {
        HasPublicKey = 1 << 0,
        HasPresharedKey = 1 << 1,
        HasPersistentKeepalive = 1 << 2,
        HasEndpoint = 1 << 3,
        ReplaceAllowedIps = 1 << 5,
        RemoveMe = 1 << 6,
        UpdateOnly = 1 << 7
    }

    public enum AdapterState : uint
    {
        Down = 0,
        Up = 1
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct NET_LUID
    {
        public ulong Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SOCKADDR_IN
    {
        public ushort sin_family;
        public ushort sin_port;
        public uint sin_addr;
        public ulong sin_zero;
    }

    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct SOCKADDR_IN6
    {
        public ushort sin6_family;
        public ushort sin6_port;
        public uint sin6_flowinfo;
        public fixed byte sin6_addr[16];
        public uint sin6_scope_id;
    }

    [StructLayout(LayoutKind.Explicit, Size = 28)]
    public struct SOCKADDR_INET
    {
        [FieldOffset(0)] public SOCKADDR_IN Ipv4;
        [FieldOffset(0)] public SOCKADDR_IN6 Ipv6;
        [FieldOffset(0)] public ushort si_family;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    public unsafe struct WIREGUARD_INTERFACE
    {
        public InterfaceFlags Flags;
        public ushort ListenPort;
        public fixed byte PrivateKey[32];
        public fixed byte PublicKey[32];
        public uint PeersCount;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    public unsafe struct WIREGUARD_PEER
    {
        public PeerFlags Flags;
        public uint Reserved;
        public fixed byte PublicKey[32];
        public fixed byte PresharedKey[32];
        public ushort PersistentKeepalive;
        public SOCKADDR_INET Endpoint;
        public ulong TxBytes;
        public ulong RxBytes;
        public ulong LastHandshake;
        public uint AllowedIPsCount;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    public unsafe struct WIREGUARD_ALLOWED_IP
    {
        public fixed byte Address[16];
        public ushort AddressFamily;
        public byte Cidr;
    }

    [DllImport(DllName, EntryPoint = "WireGuardCreateAdapter", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateAdapter(string name, string tunnelType, in Guid requestedGuid);

    [DllImport(DllName, EntryPoint = "WireGuardOpenAdapter", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr OpenAdapter(string name);

    [DllImport(DllName, EntryPoint = "WireGuardCloseAdapter", SetLastError = true)]
    public static extern void CloseAdapter(IntPtr adapter);

    [DllImport(DllName, EntryPoint = "WireGuardGetAdapterLUID", SetLastError = true)]
    public static extern void GetAdapterLuid(IntPtr adapter, out NET_LUID luid);

    [DllImport(DllName, EntryPoint = "WireGuardSetAdapterState", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetAdapterState(IntPtr adapter, AdapterState state);

    [DllImport(DllName, EntryPoint = "WireGuardSetConfiguration", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetConfiguration(IntPtr adapter, IntPtr config, uint bytes);

    [DllImport(DllName, EntryPoint = "WireGuardGetConfiguration", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetConfiguration(IntPtr adapter, IntPtr config, ref uint bytes);

    [DllImport(DllName, EntryPoint = "WireGuardDeleteDriver", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeleteDriver();
}
