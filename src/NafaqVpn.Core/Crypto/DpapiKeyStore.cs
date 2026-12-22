using System.Security.Cryptography;
using System.Text;

namespace NafaqVpn.Core.Crypto;

/// <summary>
/// Persists the device WireGuard private key encrypted using Windows DPAPI.
/// Use DataProtectionScope.LocalMachine for the Windows Service account (SYSTEM)
/// with strict NTFS ACLs restricting access to Administrators & SYSTEM only.
/// </summary>
public sealed class DpapiKeyStore
{
    private readonly string _keyFilePath;
    private readonly byte[] _entropy;
    private readonly DataProtectionScope _scope;

    public DpapiKeyStore(string keyFilePath, DataProtectionScope scope = DataProtectionScope.LocalMachine)
    {
        _keyFilePath = keyFilePath;
        _scope = scope;
        _entropy = Encoding.UTF8.GetBytes("NafaqVpn.WireGuard.KeyStore.v1");
    }

    public bool HasStoredKey() => File.Exists(_keyFilePath);

    public void SavePrivateKey(ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != WireGuardKeyGenerator.KeyLength)
            throw new ArgumentException("Invalid WireGuard private key length.");

        var directory = Path.GetDirectoryName(_keyFilePath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var plaintext = privateKey.ToArray();
        try
        {
            var protectedBytes = ProtectedData.Protect(plaintext, _entropy, _scope);
            var tempPath = _keyFilePath + ".tmp";
            File.WriteAllBytes(tempPath, protectedBytes);
            File.Move(tempPath, _keyFilePath, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public byte[] LoadPrivateKey()
    {
        if (!File.Exists(_keyFilePath))
            throw new FileNotFoundException("DPAPI-protected WireGuard key not found.", _keyFilePath);

        var protectedBytes = File.ReadAllBytes(_keyFilePath);
        return ProtectedData.Unprotect(protectedBytes, _entropy, _scope);
    }

    public void DeleteKey()
    {
        if (File.Exists(_keyFilePath))
        {
            File.Delete(_keyFilePath);
        }
    }
}
