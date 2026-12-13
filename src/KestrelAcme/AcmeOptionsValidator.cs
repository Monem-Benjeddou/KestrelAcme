using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace KestrelAcme;

internal sealed class AcmeOptionsValidator(bool hasDnsProvider, bool hasOnDemandPolicy) : IValidateOptions<AcmeOptions>
{
    public AcmeOptionsValidator()
        : this(false, false)
    {
    }

    // Asks whether they are registered without building them: options are validated while the app is built, and a
    // policy depending on AcmeCertificates would wait on these very options forever.
    public AcmeOptionsValidator(IServiceProviderIsService services)
        : this(services.IsService(typeof(IDnsChallengeProvider)), services.IsService(typeof(IOnDemandCertificatePolicy)))
    {
    }

    public ValidateOptionsResult Validate(string? name, AcmeOptions options)
    {
        var canUseDns = options.Challenges.HasFlag(AcmeChallengeTypes.Dns01) && hasDnsProvider;
        var errors = new List<string>();

        if (options.Domains.Count == 0 && !hasOnDemandPolicy)
            errors.Add("At least one domain is required (AcmeOptions.Domains), unless an IOnDemandCertificatePolicy is registered.");

        foreach (var domain in options.Domains)
        {
            if (IpAddresses.Is(domain))
            {
                // RFC 8738 §7: an address can't be validated through DNS.
                if ((options.Challenges & (AcmeChallengeTypes.Http01 | AcmeChallengeTypes.TlsAlpn01)) == 0)
                    errors.Add($"'{domain}': an IP address can only be validated with HTTP-01 or TLS-ALPN-01.");
                else if (IsLetsEncrypt(options.DirectoryUri) && options.Profile != "shortlived")
                    errors.Add($"'{domain}': Let's Encrypt only issues IP address certificates with the \"shortlived\" "
                        + "profile. Set AcmeOptions.Profile = \"shortlived\".");
            }
            else if (!IsValidDomain(domain))
                errors.Add($"'{domain}' is not a valid domain name.");
            else if (domain.StartsWith("*.", StringComparison.Ordinal) && !canUseDns)
                errors.Add($"'{domain}': wildcard names can only be validated with DNS-01. Register an IDnsChallengeProvider "
                    + "and keep AcmeChallengeTypes.Dns01 enabled.");
        }

        if (!options.AcceptTermsOfService)
            errors.Add("Set AcmeOptions.AcceptTermsOfService = true to accept the certificate authority's terms of service.");

        if (!options.DirectoryUri.IsAbsoluteUri || options.DirectoryUri.Scheme != Uri.UriSchemeHttps)
            errors.Add("AcmeOptions.DirectoryUri must be an absolute https URL.");

        if (options.Challenges == AcmeChallengeTypes.None)
            errors.Add("Enable at least one challenge type (AcmeOptions.Challenges).");

        if (options.Email is { } email && (email.Length == 0 || email.Contains(':') || !email.Contains('@')))
            errors.Add($"'{email}' is not a valid email address.");

        if (options.RenewBefore is { } renewBefore && renewBefore <= TimeSpan.Zero)
            errors.Add("AcmeOptions.RenewBefore must be positive.");

        if (options.DnsPropagationDelay < TimeSpan.Zero)
            errors.Add("AcmeOptions.DnsPropagationDelay can't be negative.");

        if (options.IssuanceTimeout <= TimeSpan.Zero)
            errors.Add("AcmeOptions.IssuanceTimeout must be positive.");

        if (options.ExternalAccountBinding is { } eab &&
            (string.IsNullOrWhiteSpace(eab.KeyId) || string.IsNullOrWhiteSpace(eab.HmacKey)))
            errors.Add("ExternalAccountBinding needs both KeyId and HmacKey.");
        else if (options.ExternalAccountBinding is { } binding && !Protocol.Base64Url.TryDecodeLenient(binding.HmacKey, out _))
            errors.Add("ExternalAccountBinding.HmacKey is not valid base64 or base64url.");

        if (options.GetFallbackCertificate() is { HasPrivateKey: false })
            errors.Add("The certificate given to AcmeOptions.UseFallbackCertificate needs its private key.");

        if (options.PreferredChain is { } chain && string.IsNullOrWhiteSpace(chain))
            errors.Add("AcmeOptions.PreferredChain can't be blank.");

        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }

    private static bool IsLetsEncrypt(Uri directory) =>
        directory.IsAbsoluteUri && directory.Host.EndsWith(".api.letsencrypt.org", StringComparison.OrdinalIgnoreCase);

    internal static bool IsValidDomain(string domain)
    {
        var name = domain.StartsWith("*.", StringComparison.Ordinal) ? domain[2..] : domain;
        return name.Length is > 0 and <= 253
            && !name.EndsWith('.')
            && Uri.CheckHostName(name) == UriHostNameType.Dns;
    }
}
