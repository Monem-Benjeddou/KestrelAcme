using System.Net.Security;
using KestrelAcme.Hosting;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;

namespace KestrelAcme;

/// <summary>Serves the ACME certificate on one Kestrel endpoint.</summary>
public static class AcmeListenOptionsExtensions
{
    /// <summary>
    /// Serves the ACME certificate on this endpoint, HTTP/3 included. Endpoints without a certificate of their own get
    /// it anyway; call this for HTTP/3, which Kestrel doesn't allow through the HTTPS defaults KestrelAcme uses.
    /// </summary>
    /// <example>
    /// <code>
    /// builder.WebHost.ConfigureKestrel(k => k.ListenAnyIP(443, listen =>
    /// {
    ///     listen.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
    ///     listen.UseKestrelAcme();
    /// }));
    /// </code>
    /// </example>
    public static ListenOptions UseKestrelAcme(this ListenOptions listenOptions)
    {
        ArgumentNullException.ThrowIfNull(listenOptions);
        var services = listenOptions.ApplicationServices;
        if (services.GetService<CertificateSelector>() is null)
            throw new InvalidOperationException("Call services.AddKestrelAcme(...) before UseKestrelAcme().");

        var setup = ActivatorUtilities.CreateInstance<KestrelOptionsSetup>(services);
        return listenOptions.UseHttps(new TlsHandshakeCallbackOptions
        {
            // HTTP/1.1 and HTTP/2 connections come through the ClientHello middleware, so TLS-ALPN-01 is answered here
            // too. Kestrel picks the ALPN protocols when ApplicationProtocols is left null, and QUIC sets h3 itself.
            OnConnection = async context =>
            {
                var serverName = context.ClientHelloInfo.ServerName;
                if (context.Connection.Features.Get<ClientHello>() is null // QUIC: the middleware didn't wait for it
                    && setup.OnDemand is { OnDemandEnabled: true } renewal && !string.IsNullOrEmpty(serverName)
                    && services.GetRequiredService<CertificateSelector>().Find(serverName) is null)
                    await renewal.EnsureOnDemandAsync(serverName, context.CancellationToken).ConfigureAwait(false);

                var ssl = new SslServerAuthenticationOptions();
                setup.Serve(context.Connection, serverName, ssl);
                return ssl;
            },
        });
    }
}
