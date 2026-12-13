using System.Security.Cryptography.X509Certificates;

namespace KestrelAcme;

/// <summary>Settings for obtaining and renewing certificates from an ACME certificate authority.</summary>
public sealed class AcmeOptions
{
    /// <summary>
    /// The domain names the certificate covers. The first one becomes the subject. Wildcards
    /// (<c>*.example.com</c>) need an <see cref="IDnsChallengeProvider"/>. May be empty when an
    /// <see cref="IOnDemandCertificatePolicy"/> is registered.
    /// </summary>
    public IList<string> Domains { get; } = new List<string>();

    /// <summary>
    /// When <see langword="true"/>, each domain gets a certificate of its own instead of one certificate for all of them,
    /// and the handshake's server name picks which one is served. Names stay private from each other, and one domain
    /// failing validation doesn't hold up the others.
    /// </summary>
    public bool CertificatePerDomain { get; set; }

    /// <summary>Contact address the certificate authority uses for expiry and policy notices. Optional.</summary>
    public string? Email { get; set; }

    /// <summary>
    /// Must be <see langword="true"/>: confirms you accept the certificate authority's subscriber agreement
    /// (for Let's Encrypt: https://letsencrypt.org/repository/).
    /// </summary>
    public bool AcceptTermsOfService { get; set; }

    /// <summary>The ACME directory URL. Defaults to Let's Encrypt production.</summary>
    public Uri DirectoryUri { get; set; } = AcmeDirectories.LetsEncrypt;

    /// <summary>
    /// Which challenge types may be used to prove control of the domains. DNS-01 is only used when an
    /// <see cref="IDnsChallengeProvider"/> is registered.
    /// </summary>
    public AcmeChallengeTypes Challenges { get; set; } = AcmeChallengeTypes.All;

    /// <summary>
    /// How long to wait after creating DNS-01 TXT records before asking the CA to check them, so they have
    /// reached the authoritative name servers.
    /// </summary>
    public TimeSpan DnsPropagationDelay { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>The key type of the issued certificate.</summary>
    public CertificateKeyAlgorithm KeyAlgorithm { get; set; } = CertificateKeyAlgorithm.EcdsaP256;

    /// <summary>
    /// Certificate profile to request, such as <c>"shortlived"</c> on Let's Encrypt.
    /// Leave empty to use the certificate authority's default.
    /// </summary>
    public string? Profile { get; set; }

    /// <summary>
    /// Renew when less than this much validity is left. When <see langword="null"/> (the default), the certificate
    /// authority's renewal window (ARI) is used, or one third of the lifetime if it doesn't provide one.
    /// </summary>
    public TimeSpan? RenewBefore { get; set; }

    /// <summary>Directory for the account key and certificates. Defaults to a folder under the user's profile.</summary>
    public string? StoragePath { get; set; }

    /// <summary>External account binding, required by some certificate authorities (ZeroSSL, Google Trust Services).</summary>
    public ExternalAccountBinding? ExternalAccountBinding { get; set; }

    /// <summary>How long to wait for the certificate authority to validate challenges and issue the certificate.</summary>
    public TimeSpan IssuanceTimeout { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Common name of the root (or topmost intermediate's issuer) whose chain to serve, when the certificate authority
    /// offers several, such as <c>"ISRG Root X1"</c>. The CA's default chain is used when none matches. Like
    /// certbot's <c>--preferred-chain</c>.
    /// </summary>
    public string? PreferredChain { get; set; }

    /// <summary>
    /// Serves <paramref name="certificate"/> until one has been issued, instead of a generated self-signed one. It
    /// needs its private key. Like LettuceEncrypt's <c>FallbackCertificate</c>.
    /// </summary>
    /// <remarks>A method, not a property, so binding the options to configuration leaves it alone.</remarks>
    public void UseFallbackCertificate(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        _fallbackCertificate = certificate;
    }

    // A field: the configuration binder's source generator tries to bind every property, internal ones included.
    private X509Certificate2? _fallbackCertificate;

    internal X509Certificate2? GetFallbackCertificate() => _fallbackCertificate;

    /// <summary>
    /// Moving from LettuceEncrypt: the folder it kept its data in, the directory passed to <c>PersistDataToDirectory</c>,
    /// or <c>"."</c> (the app's folder) if that wasn't called. While nothing is stored yet, its account and a valid
    /// certificate for the same domains (from that folder or the current user's certificate store) are imported, so
    /// nothing new is ordered. Relative paths start at the app's folder.
    /// </summary>
    public string? ImportLettuceEncryptFrom { get; set; }

    /// <summary>The password LettuceEncrypt's <c>.pfx</c> files were saved with, if <c>PersistDataToDirectory</c> was given one.</summary>
    public string? LettuceEncryptPfxPassword { get; set; }
}

/// <summary>Well-known ACME directory URLs.</summary>
public static class AcmeDirectories
{
    /// <summary>Let's Encrypt production. Certificates are trusted by browsers; rate limits apply.</summary>
    public static readonly Uri LetsEncrypt = new("https://acme-v02.api.letsencrypt.org/directory");

    /// <summary>Let's Encrypt staging. Untrusted certificates, much higher rate limits. Use it while testing.</summary>
    public static readonly Uri LetsEncryptStaging = new("https://acme-staging-v02.api.letsencrypt.org/directory");
}

/// <summary>Challenge types used to prove control of a domain.</summary>
[Flags]
public enum AcmeChallengeTypes
{
    /// <summary>None.</summary>
    None = 0,

    /// <summary>The certificate authority fetches a token over plain HTTP on port 80.</summary>
    Http01 = 1,

    /// <summary>The certificate authority connects on port 443 with the <c>acme-tls/1</c> protocol (RFC 8737).</summary>
    TlsAlpn01 = 2,

    /// <summary>
    /// The certificate authority looks up a TXT record under <c>_acme-challenge.</c>, created through an
    /// <see cref="IDnsChallengeProvider"/>. The only type that can validate wildcard names.
    /// </summary>
    Dns01 = 4,

    /// <summary>Every challenge type.</summary>
    All = Http01 | TlsAlpn01 | Dns01,
}

/// <summary>Key type of the issued certificate.</summary>
public enum CertificateKeyAlgorithm
{
    /// <summary>ECDSA on the P-256 curve. Small, fast and supported by every modern client.</summary>
    EcdsaP256,

    /// <summary>ECDSA on the P-384 curve.</summary>
    EcdsaP384,

    /// <summary>RSA with a 2048-bit key, for old clients.</summary>
    Rsa2048,

    /// <summary>RSA with a 4096-bit key.</summary>
    Rsa4096,
}

/// <summary>Credentials that link the ACME account to an existing account at the certificate authority (RFC 8555 §7.3.4).</summary>
/// <param name="KeyId">The key identifier given by the certificate authority.</param>
/// <param name="HmacKey">The HMAC key given by the certificate authority, base64url-encoded.</param>
public sealed record ExternalAccountBinding(string KeyId, string HmacKey);
