using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using NafaqVpn.Core.Models;

namespace NafaqVpn.Client.Services;

public sealed class IpcPipeClient
{
    public const string PipeName = "NafaqVpn.Control.v1";

    public async Task<IpcResponse> SendAsync(string command, object? payload = null, CancellationToken ct = default)
    {
        await using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(3000, ct);

        using var reader = new StreamReader(client, Encoding.UTF8, false, 4096, leaveOpen: true);
        await using var writer = new StreamWriter(client, Encoding.UTF8, false, 4096, leaveOpen: true) { AutoFlush = true };

        var req = new IpcRequest(
            command,
            payload is null ? null : JsonSerializer.Serialize(payload));

        await writer.WriteLineAsync(JsonSerializer.Serialize(req));
        var line = await reader.ReadLineAsync(ct);

        if (string.IsNullOrWhiteSpace(line))
            return new IpcResponse(false, "No response from NafaqVpnService");

        return JsonSerializer.Deserialize<IpcResponse>(line)
            ?? new IpcResponse(false, "Invalid IPC response");
    }

    public async Task<string> GetDevicePublicKeyAsync(CancellationToken ct = default)
    {
        var resp = await SendAsync("GET_PUBLIC_KEY", ct: ct);
        if (!resp.Success || string.IsNullOrWhiteSpace(resp.PayloadJson))
            throw new InvalidOperationException(resp.Error ?? "Failed to get device public key");

        using var doc = JsonDocument.Parse(resp.PayloadJson);
        return doc.RootElement.GetProperty("publicKey").GetString()
            ?? throw new InvalidOperationException("Missing publicKey field");
    }

    public async Task<TunnelStatusSnapshot> GetStatusAsync(CancellationToken ct = default)
    {
        var resp = await SendAsync("GET_STATUS", ct: ct);
        if (!resp.Success || string.IsNullOrWhiteSpace(resp.PayloadJson))
            throw new InvalidOperationException(resp.Error ?? "Failed to query status");

        return JsonSerializer.Deserialize<TunnelStatusSnapshot>(resp.PayloadJson)
            ?? throw new InvalidOperationException("Invalid status payload");
    }
}
