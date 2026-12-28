using System.Security.Cryptography;
using System.Text;

namespace PidRoute.Core.Security;

public interface ICredentialProtector
{
    string? Protect(string? plaintext);
    string? Unprotect(string? protectedValue);
}

/// <summary>
/// Encrypts proxy credentials at rest using Windows Data Protection API (DPAPI) scoped
/// strictly to the current logged-in Windows user account (<see cref="DataProtectionScope.CurrentUser"/>).
/// </summary>
public sealed class DpapiCredentialProtector : ICredentialProtector
{
    private const string Prefix = "dpapi:";
    // Keep the legacy entropy so saved proxy passwords remain decryptable after upgrades.
    private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("Subflow.ProxyCredential.v1");

    public string? Protect(string? plaintext)
    {
        if (string.IsNullOrEmpty(plaintext))
            return null;

        byte[] raw = Encoding.UTF8.GetBytes(plaintext);
        byte[] cipher = ProtectedData.Protect(raw, Entropy, DataProtectionScope.CurrentUser);
        return Prefix + Convert.ToBase64String(cipher);
    }

    public string? Unprotect(string? protectedValue)
    {
        if (string.IsNullOrEmpty(protectedValue))
            return null;

        if (!protectedValue.StartsWith(Prefix, StringComparison.Ordinal))
        {
            // Legacy plaintext migration support: caller will re-save in DPAPI format
            return protectedValue;
        }

        try
        {
            byte[] cipher = Convert.FromBase64String(protectedValue[Prefix.Length..]);
            byte[] raw = ProtectedData.Unprotect(cipher, Entropy, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(raw);
        }
        catch (CryptographicException)
        {
            return null;
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
