using Microsoft.Extensions.DependencyInjection;
using Yarp.ReverseProxy;

namespace KestrelAcme.Yarp;

/// <summary>
/// Allows on-demand certificates for the hosts YARP's routes match, as they are now: a route added at run time is
/// certified on its first visit, and a removed one stops being renewed.
/// </summary>
/// <remarks>
/// Only exact hosts count. A wildcard host such as <c>*.example.com</c> would let anyone make up names that each cost an
/// order; get a wildcard certificate for it through DNS-01 instead, in <see cref="AcmeOptions.Domains"/>.
/// To combine with a policy of your own (the last registered one is used), call this one from yours.
/// </remarks>
public sealed class YarpRouteHostPolicy(IServiceProvider services) : IOnDemandCertificatePolicy
{
    // Resolved on first use: KestrelAcme resolves policies while the app is built, before YARP can load its routes.
    private IProxyStateLookup? _proxy;

    /// <inheritdoc />
    public ValueTask<bool> IsAllowedAsync(string domain, CancellationToken cancellationToken)
    {
        _proxy ??= services.GetRequiredService<IProxyStateLookup>();
        foreach (var route in _proxy.GetRoutes())
        {
            foreach (var host in route.Config.Match.Hosts ?? [])
            {
                if (string.Equals(WithoutPort(host), domain, StringComparison.OrdinalIgnoreCase))
                    return ValueTask.FromResult(true);
            }
        }
        return ValueTask.FromResult(false);
    }

    // "example.com:8443" routes example.com on that port only; the certificate is for the name.
    private static string WithoutPort(string host)
    {
        var colon = host.LastIndexOf(':');
        return colon > 0 && host.IndexOf(':') == colon ? host[..colon] : host;
    }
}
