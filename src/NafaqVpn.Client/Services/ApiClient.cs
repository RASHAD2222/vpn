using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using NafaqVpn.Core.Models;

namespace NafaqVpn.Client.Services;

public sealed record AuthResult(string AccessToken, string Email, string Plan);
public sealed record KeyRegistrationResponse(string ClientAddressV4, string? ClientAddressV6, string[] DnsServers, string ServerPublicKey, string EndpointHost, int EndpointPort);

public sealed class ApiClient
{
    private readonly HttpClient _http;
    private string? _accessToken;

    public ApiClient(string baseHttpsUrl)
    {
        if (!Uri.TryCreate(baseHttpsUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException("API base URL must strictly use HTTPS.", nameof(baseHttpsUrl));

        _http = new HttpClient
        {
            BaseAddress = uri,
            Timeout = TimeSpan.FromSeconds(15)
        };
    }

    public void SetToken(string? token)
    {
        _accessToken = token;
        _http.DefaultRequestHeaders.Authorization = string.IsNullOrWhiteSpace(token)
            ? null
            : new AuthenticationHeaderValue("Bearer", token);
    }

    public async Task<AuthResult> LoginAsync(string email, string password, CancellationToken ct = default)
    {
        var resp = await _http.PostAsJsonAsync("/api/auth/login", new { email, password }, ct);
        resp.EnsureSuccessStatusCode();
        var data = await resp.Content.ReadFromJsonAsync<AuthResult>(ct)
            ?? throw new InvalidOperationException("Invalid auth response");
        SetToken(data.AccessToken);
        return data;
    }

    public async Task<IReadOnlyList<VpnServerDto>> GetServersAsync(CancellationToken ct = default)
    {
        var list = await _http.GetFromJsonAsync<List<VpnServerDto>>("/api/servers", ct);
        return list ?? new List<VpnServerDto>();
    }

    public async Task<KeyRegistrationResponse> RegisterPublicKeyAsync(
        string serverId,
        string publicKeyBase64,
        string deviceLabel,
        CancellationToken ct = default)
    {
        var resp = await _http.PostAsJsonAsync("/api/keys/register", new
        {
            serverId,
            publicKey = publicKeyBase64,
            deviceLabel
        }, ct);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<KeyRegistrationResponse>(ct)
            ?? throw new InvalidOperationException("Invalid key registration response");
    }
}
