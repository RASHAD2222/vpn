namespace NafaqVpn.Core.Models;

public enum TunnelState
{
    Disconnected = 0,
    Connecting = 1,
    Connected = 2,
    Disconnecting = 3,
    Error = 4
}

public enum UserPlan
{
    Free = 0,
    Pro = 1
}

public sealed record VpnServerDto(
    string Id,
    string CountryCode,
    string CountryNameAr,
    string CountryNameEn,
    string City,
    string EndpointHost,
    int EndpointPort,
    string PublicKey,
    bool IsProOnly,
    int LoadPercent
);

public sealed record TunnelConnectRequest(
    string ServerId,
    string EndpointHost,
    int EndpointPort,
    string ServerPublicKey,
    string ClientAddressV4,
    string? ClientAddressV6,
    string[] DnsServers,
    string[] AllowedIps,
    int Mtu,
    int PersistentKeepalive,
    bool EnableKillSwitch,
    bool BlockIpv6Leaks,
    bool BlockDnsLeaks,
    string? PresharedKeyBase64 = null
);

public sealed record TunnelStatusSnapshot(
    TunnelState State,
    string? ActiveServerId,
    string? AssignedIpV4,
    string? AssignedIpV6,
    string? EndpointIp,
    DateTimeOffset? ConnectedSinceUtc,
    ulong RxBytes,
    ulong TxBytes,
    double DownloadBytesPerSec,
    double UploadBytesPerSec,
    bool KillSwitchActive,
    DateTimeOffset? LastHandshakeUtc,
    string? ErrorMessage
);

public sealed record IpcRequest(
    string Command,
    string? PayloadJson = null
);

public sealed record IpcResponse(
    bool Success,
    string? Error,
    string? PayloadJson = null
);
