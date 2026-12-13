namespace KestrelAcme;

/// <summary>
/// Turns on on-demand TLS: a certificate is ordered during the first handshake for a host name that no certificate
/// covers yet, if this policy allows it. For apps that serve their customers' own domains. Register an implementation
/// with <c>services.AddSingleton&lt;IOnDemandCertificatePolicy, MyPolicy&gt;()</c>.
/// </summary>
/// <remarks>
/// Anyone can send any name in a handshake, so allow only names you know are yours or your customers', such as
/// ones in your database: every allowed name costs an order, and the certificate authority's rate limits apply.
/// The policy is asked on such handshakes and before each renewal, so keep it quick (cache if needed). A name it stops
/// allowing is no longer renewed.
/// </remarks>
public interface IOnDemandCertificatePolicy
{
    /// <summary>Whether a certificate may be ordered for <paramref name="domain"/>, given in lower case.</summary>
    ValueTask<bool> IsAllowedAsync(string domain, CancellationToken cancellationToken);
}
