using KestrelAcme.Yarp;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Connects YARP's routes to KestrelAcme.</summary>
public static class KestrelAcmeReverseProxyBuilderExtensions
{
    /// <summary>
    /// Gets a certificate for every exact host YARP's routes match, ordered on its first visit (on-demand TLS) and
    /// renewed while a route still matches it. Also call <c>AddKestrelAcme</c>; <c>Domains</c> may then be empty.
    /// </summary>
    public static IReverseProxyBuilder AddKestrelAcmeCertificates(this IReverseProxyBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<KestrelAcme.IOnDemandCertificatePolicy, YarpRouteHostPolicy>());
        return builder;
    }
}
