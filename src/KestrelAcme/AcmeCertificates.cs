using System.Security.Cryptography.X509Certificates;
using KestrelAcme.Certificates;
using KestrelAcme.Diagnostics;
using KestrelAcme.Hosting;
using Microsoft.Extensions.Logging;

namespace KestrelAcme;

/// <summary>The certificate KestrelAcme serves: read it, follow its renewals, renew or revoke it. Get it from dependency injection.</summary>
public sealed class AcmeCertificates
{
    private readonly CertificateSelector _selector;
    private readonly AcmeRenewalService _renewal;
    private readonly AcmeCertificateIssuer _issuer;
    private readonly ILogger _logger;

    internal AcmeCertificates(
        CertificateSelector selector, AcmeRenewalService renewal, AcmeCertificateIssuer issuer, ILogger<AcmeCertificates> logger)
    {
        _selector = selector;
        _renewal = renewal;
        _issuer = issuer;
        _logger = logger;
        selector.Changed += OnChanged;
    }

    /// <summary>
    /// The certificate being served, with its private key, or <see langword="null"/> before one has been issued. With
    /// several certificates, the one for the first domain. It is disposed a few minutes after it is replaced: export it
    /// if you keep it.
    /// </summary>
    public X509Certificate2? Current => _renewal.Find(null) is { Current: { IsFallback: false } current } ? current.Leaf : null;

    /// <summary>The certificate served for <paramref name="domain"/>, or <see langword="null"/> if none covers it yet.</summary>
    public X509Certificate2? Get(string domain) =>
        _selector.Find(AcmeOptionsNormalizer.Normalize(domain)) is { IsFallback: false } certificate ? certificate.Leaf : null;

    /// <summary>
    /// Raised when a new certificate starts being served, whether this instance ordered it or loaded it from the store
    /// after another instance did: to copy it to a load balancer or another service, for instance. Keep handlers quick;
    /// they run on the renewal loop. The same disposal note as <see cref="Current"/> applies.
    /// </summary>
    public event Action<X509Certificate2>? Changed;

    /// <summary>
    /// Orders a new certificate now, whatever its renewal window says. Completes once the new certificate is served, or
    /// throws the first attempt's error; attempts go on with backoff either way. With several certificates, renews the
    /// one for the first domain.
    /// </summary>
    public Task RenewAsync(CancellationToken cancellationToken = default) => RenewAsync(Managed(null), cancellationToken);

    /// <summary>Same as <see cref="RenewAsync(CancellationToken)"/>, for the certificate that covers <paramref name="domain"/>.</summary>
    /// <exception cref="ArgumentException">No certificate is managed for <paramref name="domain"/>.</exception>
    public Task RenewAsync(string domain, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domain);
        return RenewAsync(Managed(domain), cancellationToken);
    }

    /// <summary>
    /// Revokes the served certificate with the certificate authority, then orders a new one. Completes once the
    /// new certificate is served. Use it when the private key may have leaked. With several certificates, revokes the
    /// one for the first domain.
    /// </summary>
    /// <exception cref="InvalidOperationException">No certificate has been issued yet.</exception>
    /// <exception cref="AcmeException">The certificate authority refused, for one issued to another account.</exception>
    public Task RevokeAsync(AcmeRevocationReason reason = AcmeRevocationReason.Unspecified, CancellationToken cancellationToken = default) =>
        RevokeAsync(Managed(null), reason, cancellationToken);

    /// <summary>Same as <see cref="RevokeAsync(AcmeRevocationReason, CancellationToken)"/>, for the certificate that covers <paramref name="domain"/>.</summary>
    /// <exception cref="ArgumentException">No certificate is managed for <paramref name="domain"/>.</exception>
    public Task RevokeAsync(string domain, AcmeRevocationReason reason = AcmeRevocationReason.Unspecified, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domain);
        return RevokeAsync(Managed(domain), reason, cancellationToken);
    }

    private ManagedCertificate Managed(string? domain) => _renewal.Find(domain)
        ?? throw (domain is null
            ? new InvalidOperationException("No certificate is managed yet.")
            : new ArgumentException($"No certificate is managed for '{domain}'.", nameof(domain)));

    private static Task RenewAsync(ManagedCertificate managed, CancellationToken cancellationToken) =>
        managed.RenewNowAsync(managed.Current, cancellationToken);

    private async Task RevokeAsync(ManagedCertificate managed, AcmeRevocationReason reason, CancellationToken cancellationToken)
    {
        var current = managed.Current;
        if (current.IsFallback)
            throw new InvalidOperationException("No certificate has been issued yet.");

        var client = await _issuer.GetClientAsync(cancellationToken).ConfigureAwait(false);
        await client.RevokeAsync(current.Leaf.RawData, (int)reason, cancellationToken).ConfigureAwait(false);
        Log.Revoked(_logger, string.Join(", ", current.DnsNames), reason);
        await managed.RenewNowAsync(current, cancellationToken).ConfigureAwait(false);
    }

    private void OnChanged(CertificateBundle certificate)
    {
        if (certificate.IsFallback || Changed is not { } handlers)
            return;
        foreach (var handler in handlers.GetInvocationList().Cast<Action<X509Certificate2>>())
        {
            try
            {
                handler(certificate.Leaf);
            }
            catch (Exception e)
            {
                Log.ChangedHandlerFailed(_logger, e);
            }
        }
    }
}

/// <summary>Why a certificate is revoked (RFC 5280 §5.3.1). Let's Encrypt accepts these.</summary>
public enum AcmeRevocationReason
{
    /// <summary>No reason given.</summary>
    Unspecified = 0,

    /// <summary>The private key may have been seen by someone else.</summary>
    KeyCompromise = 1,

    /// <summary>A domain on it is no longer yours.</summary>
    AffiliationChanged = 3,

    /// <summary>Replaced by a new certificate.</summary>
    Superseded = 4,

    /// <summary>A domain on it is no longer used.</summary>
    CessationOfOperation = 5,
}
