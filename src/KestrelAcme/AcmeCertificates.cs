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
    /// The certificate being served, with its private key, or <see langword="null"/> before one has been issued.
    /// It is disposed a few minutes after it is replaced: export it if you keep it.
    /// </summary>
    public X509Certificate2? Current => _selector.Current is { IsFallback: false } current ? current.Leaf : null;

    /// <summary>
    /// Raised when a new certificate starts being served, whether this instance ordered it or loaded it from the store
    /// after another instance did: to copy it to a load balancer or another service, for instance. Keep handlers quick;
    /// they run on the renewal loop. The same disposal note as <see cref="Current"/> applies.
    /// </summary>
    public event Action<X509Certificate2>? Changed;

    /// <summary>
    /// Orders a new certificate now, whatever its renewal window says. Completes once the new certificate is served, or
    /// throws the first attempt's error; attempts go on with backoff either way.
    /// </summary>
    public Task RenewAsync(CancellationToken cancellationToken = default) =>
        _renewal.RenewNowAsync(_selector.Current, cancellationToken);

    /// <summary>
    /// Revokes the served certificate with the certificate authority, then orders a new one. Completes once the
    /// new certificate is served. Use it when the private key may have leaked.
    /// </summary>
    /// <exception cref="InvalidOperationException">No certificate has been issued yet.</exception>
    /// <exception cref="AcmeException">The certificate authority refused, for one issued to another account.</exception>
    public async Task RevokeAsync(AcmeRevocationReason reason = AcmeRevocationReason.Unspecified, CancellationToken cancellationToken = default)
    {
        var current = _selector.Current;
        if (current.IsFallback)
            throw new InvalidOperationException("No certificate has been issued yet.");

        var client = await _issuer.GetClientAsync(cancellationToken).ConfigureAwait(false);
        await client.RevokeAsync(current.Leaf.RawData, (int)reason, cancellationToken).ConfigureAwait(false);
        Log.Revoked(_logger, string.Join(", ", current.DnsNames), reason);
        await _renewal.RenewNowAsync(current, cancellationToken).ConfigureAwait(false);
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
