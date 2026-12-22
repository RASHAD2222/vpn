using System.Security.Cryptography;
using NafaqVpn.Core.Crypto;
using NafaqVpn.Service.Ipc;
using NafaqVpn.Service.Networking;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "NafaqVpnService";
});

var programDataDir = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
    "NafaqVpn");
var keyPath = Path.Combine(programDataDir, "device_wg.key.dpapi");

builder.Services.AddSingleton(_ => new DpapiKeyStore(keyPath, DataProtectionScope.LocalMachine));
builder.Services.AddSingleton<WireGuardTunnelManager>();
builder.Services.AddHostedService<IpcPipeServer>();

var host = builder.Build();
host.Run();
