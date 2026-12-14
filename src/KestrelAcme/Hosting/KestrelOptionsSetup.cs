using KestrelAcme.Certificates;
using System.Net.Security;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace KestrelAcme.Hosting;

/// <summary>
/// Plugs into every Kestrel endpoint: a connection middleware reads the ClientHello, then the HTTPS defaults
/// pick the certificate in <c>OnAuthenticate</c>, using a certificate context so the full chain is sent.
/// </summary>
/// <remarks>
/// The placeholder certificate is set as the default HTTPS certificate. An endpoint whose certificate is still the
/// placeholder at handshake time gets the ACME certificate; endpoints that configured their own are left alone.
/// </remarks>
internal sealed class KestrelOptionsSetup(
    CertificateSelector selector,
    ChallengeResponder challenges,
    IServiceProvider services,
    ILogger<KestrelOptionsSetup> logger) : IConfigureOptions<KestrelServerOptions>
{
    private static readonly List<SslApplicationProtocol> AcmeTlsOnly = [new(ChallengeResponder.AcmeTlsProtocol)];

    public void Configure(KestrelServerOptions options)
    {
        options.ConfigureEndpointDefaults(listen =>
            listen.Use(next => new ClientHelloMiddleware(next, challenges, selector, () => OnDemand, logger).InvokeAsync));

        options.ConfigureHttpsDefaults(https =>
        {
            https.ServerCertificate = selector.Placeholder.Leaf;
            https.OnAuthenticate += (connection, ssl) => OnAuthenticate(connection, ssl);
        });
    }

    // Resolved on first use: the renewal service depends on the server, which is being configured here.
    private AcmeRenewalService? _renewal;

    internal AcmeRenewalService? OnDemand =>
        _renewal ??= services.GetService(typeof(AcmeRenewalService)) as AcmeRenewalService;

    internal void OnAuthenticate(ConnectionContext connection, SslServerAuthenticationOptions ssl)
    {
        if (TryServeChallenge(connection, ssl)
            || !selector.IsPlaceholder(ssl.ServerCertificateContext?.TargetCertificate ?? ssl.ServerCertificate))
            return;

        UseCertificate(ssl, Select(connection, connection.Features.Get<ClientHello>()?.ServerName).Context);
    }

    /// <summary>For an endpoint that only serves the ACME certificate (<see cref="AcmeListenOptionsExtensions.UseKestrelAcme"/>).</summary>
    /// <remarks>QUIC connections skip the ClientHello middleware, so the server name comes from Kestrel.</remarks>
    internal void Serve(ConnectionContext connection, string? serverName, SslServerAuthenticationOptions ssl)
    {
        if (!TryServeChallenge(connection, ssl))
            UseCertificate(ssl, Select(connection, serverName).Context);
    }

    /// <summary>
    /// The certificate for the server name; without one (clients send none for an address), the certificate for
    /// the address the connection came in on, if there is one.
    /// </summary>
    private CertificateBundle Select(ConnectionContext connection, string? serverName) =>
        selector.Select(serverName
            ?? (connection.LocalEndPoint is System.Net.IPEndPoint local ? IpAddresses.Canonical(local.Address) : null));

    private bool TryServeChallenge(ConnectionContext connection, SslServerAuthenticationOptions ssl)
    {
        var clientHello = connection.Features.Get<ClientHello>();

        // RFC 8737: a validation connection offers only acme-tls/1 and must get the challenge certificate.
        // This instance's own order first, then one another instance shared (loaded by ClientHelloMiddleware).
        var challenge = clientHello?.Offers(ChallengeResponder.AcmeTlsProtocol) != true ? null
            : challenges.TryGetTlsAlpn01(clientHello.ServerName, out var own) ? own
            : connection.Features.Get<SharedTlsAlpn01Challenge>()?.Certificate;
        if (challenge is not null)
        {
            Log.TlsAlpnChallengeServed(logger, clientHello!.ServerName!);
            UseCertificate(ssl, challenge.Context);
            ssl.ApplicationProtocols = AcmeTlsOnly;
            return true;
        }
        return false;
    }

    private static void UseCertificate(SslServerAuthenticationOptions ssl, SslStreamCertificateContext context)
    {
        ssl.ServerCertificate = null;
        ssl.ServerCertificateSelectionCallback = null;
        ssl.ServerCertificateContext = context;
    }
}
