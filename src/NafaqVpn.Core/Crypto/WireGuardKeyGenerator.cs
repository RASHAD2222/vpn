using System.Security.Cryptography;
using Org.BouncyCastle.Math.EC.Rfc7748;

namespace NafaqVpn.Core.Crypto;

public sealed record WireGuardKeyPair(
    byte[] PrivateKey,
    string PublicKeyBase64,
    byte[] PresharedKey
);

/// <summary>
/// Generates RFC 7748 X25519 keys strictly on the client device.
/// Private keys never leave the device and must be encrypted via DPAPI.
/// </summary>
public static class WireGuardKeyGenerator
{
    public const int KeyLength = 32;

    public static WireGuardKeyPair Generate()
    {
        var privateKey = new byte[KeyLength];
        RandomNumberGenerator.Fill(privateKey);

        // RFC 7748 scalar clamping required by WireGuard
        privateKey[0] &= 248;
        privateKey[31] &= 127;
        privateKey[31] |= 64;

        var publicKey = new byte[KeyLength];
        X25519.ScalarMultBase(privateKey, 0, publicKey, 0);

        var presharedKey = new byte[KeyLength];
        RandomNumberGenerator.Fill(presharedKey);

        return new WireGuardKeyPair(
            privateKey,
            Convert.ToBase64String(publicKey),
            presharedKey
        );
    }

    public static string DerivePublicKeyBase64(ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != KeyLength)
            throw new ArgumentException("WireGuard private key must be 32 bytes.", nameof(privateKey));

        var privCopy = privateKey.ToArray();
        var pub = new byte[KeyLength];
        try
        {
            X25519.ScalarMultBase(privCopy, 0, pub, 0);
            return Convert.ToBase64String(pub);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privCopy);
        }
    }
}
