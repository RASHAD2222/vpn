using System.Net.NetworkInformation;
using NafaqVpn.Core.Models;

namespace NafaqVpn.Client.Services;

public sealed record ServerPingResult(VpnServerDto Server, long? LatencyMs);

public static class ServerPingService
{
    public static async Task<IReadOnlyList<ServerPingResult>> PingAllAsync(
        IEnumerable<VpnServerDto> servers,
        int timeoutMs = 1500,
        CancellationToken ct = default)
    {
        var tasks = servers.Select(async server =>
        {
            try
            {
                using var ping = new Ping();
                var reply = await ping.SendPingAsync(server.EndpointHost, timeoutMs);
                return new ServerPingResult(
                    server,
                    reply.Status == IPStatus.Success ? reply.RoundtripTime : null);
            }
            catch
            {
                return new ServerPingResult(server, null);
            }
        });

        var results = await Task.WhenAll(tasks);
        return results
            .OrderBy(r => r.LatencyMs ?? long.MaxValue)
            .ThenBy(r => r.Server.LoadPercent)
            .ToArray();
    }

    public static ServerPingResult? PickFastestAllowed(
        IEnumerable<ServerPingResult> results,
        UserPlan plan)
    {
        return results
            .Where(r => r.LatencyMs.HasValue && (plan == UserPlan.Pro || !r.Server.IsProOnly))
            .OrderBy(r => r.LatencyMs!.Value)
            .ThenBy(r => r.Server.LoadPercent)
            .FirstOrDefault();
    }
}
