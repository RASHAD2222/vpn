using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using NafaqVpn.Core.Models;
using NafaqVpn.Service.Networking;

namespace NafaqVpn.Service.Ipc;

public sealed class IpcPipeServer : BackgroundService
{
    public const string PipeName = "NafaqVpn.Control.v1";

    private readonly WireGuardTunnelManager _tunnel;
    private readonly ILogger<IpcPipeServer> _logger;

    public IpcPipeServer(WireGuardTunnelManager tunnel, ILogger<IpcPipeServer> logger)
    {
        _tunnel = tunnel;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var pipeSecurity = new PipeSecurity();
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        // Allow interactive desktop users (unprivileged WPF UI) to send commands locally
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));
        // Explicitly deny network/remote clients
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));

        while (!stoppingToken.IsCancellationRequested)
        {
            await using var server = NamedPipeServerStreamAcl.Create(
                PipeName,
                PipeDirection.InOut,
                NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,
                0,
                0,
                pipeSecurity);

            await server.WaitForConnectionAsync(stoppingToken);

            try
            {
                using var reader = new StreamReader(server, Encoding.UTF8, false, 4096, leaveOpen: true);
                await using var writer = new StreamWriter(server, Encoding.UTF8, 4096, leaveOpen: true) { AutoFlush = true };

                var line = await reader.ReadLineAsync(stoppingToken);
                if (string.IsNullOrWhiteSpace(line)) continue;

                var req = JsonSerializer.Deserialize<IpcRequest>(line);
                var resp = HandleCommand(req);
                await writer.WriteLineAsync(JsonSerializer.Serialize(resp));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "IPC request failed");
            }
        }
    }

    private IpcResponse HandleCommand(IpcRequest? req)
    {
        if (req == null)
            return new IpcResponse(false, "Empty IPC command");

        try
        {
            return req.Command switch
            {
                "GET_PUBLIC_KEY" => new IpcResponse(true, null, JsonSerializer.Serialize(new
                {
                    publicKey = _tunnel.EnsureDevicePublicKey()
                })),
                "CONNECT" => HandleConnect(req.PayloadJson),
                "DISCONNECT" => HandleDisconnect(),
                "GET_STATUS" => new IpcResponse(true, null, JsonSerializer.Serialize(_tunnel.GetStatus())),
                _ => new IpcResponse(false, $"Unknown command: {req.Command}")
            };
        }
        catch (Exception ex)
        {
            return new IpcResponse(false, ex.Message);
        }
    }

    private IpcResponse HandleConnect(string? payloadJson)
    {
        if (string.IsNullOrWhiteSpace(payloadJson))
            return new IpcResponse(false, "Missing connect payload");

        var connectReq = JsonSerializer.Deserialize<TunnelConnectRequest>(payloadJson)
            ?? throw new InvalidOperationException("Invalid connect request payload");

        _tunnel.Connect(connectReq);
        return new IpcResponse(true, null, JsonSerializer.Serialize(_tunnel.GetStatus()));
    }

    private IpcResponse HandleDisconnect()
    {
        _tunnel.Disconnect();
        return new IpcResponse(true, null, JsonSerializer.Serialize(_tunnel.GetStatus()));
    }
}
