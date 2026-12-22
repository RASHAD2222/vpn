using System.Net;
using System.Runtime.InteropServices;

namespace NafaqVpn.Service.Networking;

/// <summary>
/// Real Windows Filtering Platform (WFP) engine wrapper to enforce:
/// 1) Kill Switch: block all outbound IPv4/IPv6 except loopback, VPN tunnel LUID, and VPN server endpoint.
/// 2) DNS Leak Protection: block UDP/TCP port 53 outside the WireGuard tunnel LUID.
/// 3) IPv6 Leak Protection: block non-tunnel IPv6 traffic when IPv6 tunnel is disabled.
/// </summary>
public sealed class WfpKillSwitch : IDisposable
{
    private IntPtr _engineHandle = IntPtr.Zero;
    private static readonly Guid SubLayerGuid = new("8E5A2B4C-9D3E-4C7A-A1F2-5C8D3E9B4A10");
    private static readonly Guid ProviderGuid = new("3F4C8A1D-2B7E-4E91-9A3C-6D1F8B2C5E22");

    // Official WFP Layer GUIDs from fwpmu.h
    private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

    // Official WFP Condition GUIDs
    private static readonly Guid FWPM_CONDITION_IP_LOCAL_INTERFACE = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    private static readonly Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid FWPM_CONDITION_IP_REMOTE_PORT = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid FWPM_CONDITION_FLAGS = new("632ce23b-5167-435c-86d7-e903684aa80c");

    private const uint RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF;
    private const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;
    private const uint FWP_ACTION_BLOCK = 0x00000001 | 0x00001000;
    private const uint FWP_ACTION_PERMIT = 0x00000002 | 0x00001000;
    private const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x00000001;

    private readonly object _sync = new();
    public bool IsActive { get; private set; }

    public void Enable(IPAddress serverEndpointIp, ulong tunnelInterfaceLuid, bool blockIpv6, bool blockDnsLeaks)
    {
        lock (_sync)
        {
            Disable();

            var session = new FWPM_SESSION0
            {
                // Dynamic session automatically removes all filters if the service crashes safely
                flags = FWPM_SESSION_FLAG_DYNAMIC
            };

            uint status = FwpmEngineOpen0(null, RPC_C_AUTHN_DEFAULT, IntPtr.Zero, ref session, out _engineHandle);
            if (status != 0)
                throw new InvalidOperationException($"FwpmEngineOpen0 failed with Win32/WFP error 0x{status:X8}");

            try
            {
                ThrowIfFailed(FwpmTransactionBegin0(_engineHandle, 0), "FwpmTransactionBegin0");

                AddSubLayer();

                // Highest weight (15): Permit loopback traffic (localhost / IPC)
                AddPermitLoopbackRule(FWPM_LAYER_ALE_AUTH_CONNECT_V4, weight: 15);
                AddPermitLoopbackRule(FWPM_LAYER_ALE_AUTH_CONNECT_V6, weight: 15);

                // Weight 14: Permit encrypted UDP packets strictly to the VPN server endpoint IP
                AddPermitRemoteIpRule(serverEndpointIp, weight: 14);

                // Weight 13: Permit all traffic traversing the WireGuardNT adapter LUID
                AddPermitInterfaceLuidRule(FWPM_LAYER_ALE_AUTH_CONNECT_V4, tunnelInterfaceLuid, weight: 13);
                if (!blockIpv6)
                {
                    AddPermitInterfaceLuidRule(FWPM_LAYER_ALE_AUTH_CONNECT_V6, tunnelInterfaceLuid, weight: 13);
                }

                // Weight 10: Block DNS (port 53) on any non-tunnel interface
                if (blockDnsLeaks)
                {
                    AddBlockPortRule(FWPM_LAYER_ALE_AUTH_CONNECT_V4, 53, weight: 10);
                    AddBlockPortRule(FWPM_LAYER_ALE_AUTH_CONNECT_V6, 53, weight: 10);
                }

                // Weight 1: Default block all remaining outbound IPv4 (and IPv6) traffic
                AddBlockAllRule(FWPM_LAYER_ALE_AUTH_CONNECT_V4, weight: 1);
                AddBlockAllRule(FWPM_LAYER_ALE_AUTH_CONNECT_V6, weight: 1);

                ThrowIfFailed(FwpmTransactionCommit0(_engineHandle), "FwpmTransactionCommit0");
                IsActive = true;
            }
            catch
            {
                FwpmTransactionAbort0(_engineHandle);
                FwpmEngineClose0(_engineHandle);
                _engineHandle = IntPtr.Zero;
                IsActive = false;
                throw;
            }
        }
    }

    public void Disable()
    {
        lock (_sync)
        {
            if (_engineHandle != IntPtr.Zero)
            {
                // Closing a dynamic WFP session cleanly tears down every filter in this session
                FwpmEngineClose0(_engineHandle);
                _engineHandle = IntPtr.Zero;
            }
            IsActive = false;
        }
    }

    private void AddSubLayer()
    {
        var namePtr = Marshal.StringToHGlobalUni("NafaqVpn Kill Switch SubLayer");
        try
        {
            var subLayer = new FWPM_SUBLAYER0
            {
                subLayerKey = SubLayerGuid,
                displayData = new FWPM_DISPLAY_DATA0 { name = namePtr },
                weight = 0xFFFF
            };
            uint status = FwpmSubLayerAdd0(_engineHandle, ref subLayer, IntPtr.Zero);
            // FWP_E_ALREADY_EXISTS (0x80320009) is safe to ignore
            if (status != 0 && status != 0x80320009)
                ThrowIfFailed(status, "FwpmSubLayerAdd0");
        }
        finally
        {
            Marshal.FreeHGlobal(namePtr);
        }
    }

    private void AddPermitLoopbackRule(Guid layerKey, byte weight)
    {
        var cond = CreateUint32Condition(FWPM_CONDITION_FLAGS, FWP_MATCH_TYPE.FWP_MATCH_FLAGS_ALL_SET, FWP_CONDITION_FLAG_IS_LOOPBACK);
        AddFilter(layerKey, "NafaqVpn Permit Loopback", FWP_ACTION_PERMIT, weight, new[] { cond });
    }

    private void AddPermitInterfaceLuidRule(Guid layerKey, ulong luid, byte weight)
    {
        IntPtr luidPtr = Marshal.AllocHGlobal(sizeof(ulong));
        try
        {
            Marshal.WriteInt64(luidPtr, unchecked((long)luid));
            var cond = new FWPM_FILTER_CONDITION0
            {
                fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE,
                matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                conditionValue = new FWP_CONDITION_VALUE0
                {
                    type = FWP_DATA_TYPE.FWP_UINT64,
                    valuePtr = luidPtr
                }
            };
            AddFilter(layerKey, "NafaqVpn Permit Tunnel LUID", FWP_ACTION_PERMIT, weight, new[] { cond });
        }
        finally
        {
            Marshal.FreeHGlobal(luidPtr);
        }
    }

    private void AddPermitRemoteIpRule(IPAddress remoteIp, byte weight)
    {
        if (remoteIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            byte[] bytes = remoteIp.GetAddressBytes();
            Array.Reverse(bytes); // WFP expects host byte order for FWP_UINT32 IPv4
            uint ipv4HostOrder = BitConverter.ToUInt32(bytes, 0);
            var cond = CreateUint32Condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_TYPE.FWP_MATCH_EQUAL, ipv4HostOrder);
            AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, "NafaqVpn Permit VPN Endpoint", FWP_ACTION_PERMIT, weight, new[] { cond });
        }
        else if (remoteIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            byte[] bytes = remoteIp.GetAddressBytes();
            IntPtr addrPtr = Marshal.AllocHGlobal(16);
            try
            {
                Marshal.Copy(bytes, 0, addrPtr, 16);
                var cond = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                    conditionValue = new FWP_CONDITION_VALUE0
                    {
                        type = FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE,
                        valuePtr = addrPtr
                    }
                };
                AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, "NafaqVpn Permit VPN Endpoint IPv6", FWP_ACTION_PERMIT, weight, new[] { cond });
            }
            finally
            {
                Marshal.FreeHGlobal(addrPtr);
            }
        }
    }

    private void AddBlockPortRule(Guid layerKey, ushort port, byte weight)
    {
        var cond = CreateUint16Condition(FWPM_CONDITION_IP_REMOTE_PORT, port);
        AddFilter(layerKey, $"NafaqVpn Block Port {port}", FWP_ACTION_BLOCK, weight, new[] { cond });
    }

    private void AddBlockAllRule(Guid layerKey, byte weight)
    {
        AddFilter(layerKey, "NafaqVpn Block Non-Tunnel Traffic", FWP_ACTION_BLOCK, weight, Array.Empty<FWPM_FILTER_CONDITION0>());
    }

    private void AddFilter(Guid layerKey, string name, uint actionType, byte weightValue, FWPM_FILTER_CONDITION0[] conditions)
    {
        IntPtr namePtr = Marshal.StringToHGlobalUni(name);
        IntPtr condPtr = IntPtr.Zero;
        try
        {
            if (conditions.Length > 0)
            {
                int size = Marshal.SizeOf<FWPM_FILTER_CONDITION0>();
                condPtr = Marshal.AllocHGlobal(size * conditions.Length);
                for (int i = 0; i < conditions.Length; i++)
                {
                    Marshal.StructureToPtr(conditions[i], condPtr + (i * size), false);
                }
            }

            var filter = new FWPM_FILTER0
            {
                displayData = new FWPM_DISPLAY_DATA0 { name = namePtr },
                layerKey = layerKey,
                subLayerKey = SubLayerGuid,
                weight = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT8, byteValue = weightValue },
                numFilterConditions = (uint)conditions.Length,
                filterCondition = condPtr,
                action = new FWPM_ACTION0 { type = actionType }
            };

            ThrowIfFailed(FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out _), $"FwpmFilterAdd0({name})");
        }
        finally
        {
            if (condPtr != IntPtr.Zero) Marshal.FreeHGlobal(condPtr);
            Marshal.FreeHGlobal(namePtr);
        }
    }

    private static FWPM_FILTER_CONDITION0 CreateUint32Condition(Guid fieldKey, FWP_MATCH_TYPE match, uint val)
    {
        return new FWPM_FILTER_CONDITION0
        {
            fieldKey = fieldKey,
            matchType = match,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_UINT32,
                uint32Value = val
            }
        };
    }

    private static FWPM_FILTER_CONDITION0 CreateUint16Condition(Guid fieldKey, ushort val)
    {
        return new FWPM_FILTER_CONDITION0
        {
            fieldKey = fieldKey,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_UINT16,
                uint16Value = val
            }
        };
    }

    private static void ThrowIfFailed(uint status, string op)
    {
        if (status != 0)
            throw new InvalidOperationException($"{op} failed with WFP error 0x{status:X8}");
    }

    public void Dispose() => Disable();

    #region Native WFP Structs & Imports
    private enum FWP_DATA_TYPE : uint
    {
        FWP_UINT8 = 1,
        FWP_UINT16 = 2,
        FWP_UINT32 = 3,
        FWP_UINT64 = 4,
        FWP_BYTE_ARRAY16_TYPE = 10
    }

    private enum FWP_MATCH_TYPE : uint
    {
        FWP_MATCH_EQUAL = 0,
        FWP_MATCH_FLAGS_ALL_SET = 7
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_DISPLAY_DATA0
    {
        public IntPtr name;
        public IntPtr description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SESSION0
    {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        public IntPtr username;
        [MarshalAs(UnmanagedType.Bool)] public bool kernelMod;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public ushort flags;
        public IntPtr providerKey;
        public uint providerDataSize;
        public IntPtr providerDataPtr;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct FWP_VALUE0
    {
        [FieldOffset(0)] public FWP_DATA_TYPE type;
        [FieldOffset(8)] public byte byteValue;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct FWP_CONDITION_VALUE0
    {
        [FieldOffset(0)] public FWP_DATA_TYPE type;
        [FieldOffset(8)] public ushort uint16Value;
        [FieldOffset(8)] public uint uint32Value;
        [FieldOffset(8)] public IntPtr valuePtr;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER_CONDITION0
    {
        public Guid fieldKey;
        public FWP_MATCH_TYPE matchType;
        public FWP_CONDITION_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER0
    {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public uint providerDataSize;
        public IntPtr providerDataPtr;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FWPM_ACTION0 action;
        public ulong context;
        public IntPtr reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(string? serverName, uint authnService, IntPtr authIdentity, ref FWPM_SESSION0 session, out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);
    #endregion
}
