# Configuration

[← All docs](README.md)

## Options

| Option | Default | |
|---|---|---|
| `Domains` | (required) | Names on the certificate, or [IP addresses](#ip-address-certificates). The first name is the subject. Optional with [on-demand TLS](#on-demand-tls). |
| `CertificatePerDomain` | `false` | A certificate for each domain instead of one for all; the handshake's server name picks it. See [several certificates](#several-certificates). |
| `AcceptTermsOfService` | `false` | Must be `true`. |
| `Email` | none | For expiry notices from the CA. |
| `DirectoryUri` | Let's Encrypt production | `AcmeDirectories.LetsEncryptStaging`, or another CA. |
| `Challenges` | `All` | Which challenge types may be used. DNS-01 also needs an `IDnsChallengeProvider`. |
| `DnsPropagationDelay` | 30 seconds | Wait between creating TXT records and asking the CA to check them. |
| `KeyAlgorithm` | `EcdsaP256` | `EcdsaP384`, `Rsa2048`, `Rsa4096`. |
| `Profile` | CA default | e.g. `"shortlived"` on Let's Encrypt. |
| `RenewBefore` | ARI, else 1/3 of lifetime | Fixed margin, e.g. `TimeSpan.FromDays(30)`. |
| `StoragePath` | `<LocalApplicationData>/KestrelAcme` | Where the account key and certificates live. |
| `ExternalAccountBinding` | none | `new("key-id", "hmac-key")` for CAs that need it. |
| `IssuanceTimeout` | 5 minutes | Per order. |
| `PreferredChain` | CA default | Common name of the root to chain to when the CA offers several, e.g. `"ISRG Root X1"`. |
| `UseFallbackCertificate(cert)` | self-signed | A certificate (with its private key) to serve until the first one is issued. A method, so configuration binding skips it. |
| `ImportLettuceEncryptFrom` | none | Moving from LettuceEncrypt: see [the migration guide](migrating-from-lettuceencrypt.md). |
| `LettuceEncryptPfxPassword` | none | The `pfxPassword` given to LettuceEncrypt's `PersistDataToDirectory`. |

## Renewing, revoking and following the certificate

`AcmeCertificates`, from dependency injection, is the certificate being served:

```csharp
var certificates = app.Services.GetRequiredService<AcmeCertificates>();

// Copy each new certificate somewhere else, such as a load balancer. Raised on every instance, including those
// that picked it up from the shared store.
certificates.Changed += certificate => PushToLoadBalancer(certificate.Export(X509ContentType.Pkcs12));

await certificates.RenewAsync();      // order a new one now, whatever the renewal window says
await certificates.RevokeAsync(AcmeRevocationReason.KeyCompromise); // revoke it, then order a new one
```

`Current` is `null` until a certificate is issued. A certificate is disposed a few minutes after it is replaced, so
export it if you keep it. Both calls complete once the new certificate is served, and throw if the first attempt fails
(attempts go on with backoff). On several instances, one of them orders and the others pick it up. A request to renew
is forgotten on restart. A revoked certificate is still renewed after a restart, because the CA's renewal window
(ARI) for a revoked certificate is already open.

## Several certificates

By default one certificate covers every domain. With `CertificatePerDomain = true`, each domain gets its own, and
each handshake is served the one for the name the client asked for:

```csharp
builder.Services.AddKestrelAcme(o =>
{
    o.Domains.Add("example.com");
    o.Domains.Add("customer-a.example.net");
    o.CertificatePerDomain = true;
    // ...
});
```

Use it when the domains belong to different customers (one certificate would list them all to anyone who looks), or
so one domain failing validation doesn't hold up the others. A handshake for a name no certificate covers, or with no
name, gets the first domain's certificate. Moving to it orders a new certificate for each domain, four at a time,
as with every order, to stay within the CA's rate limits.

With several certificates, `AcmeCertificates.Current` is the first domain's; `Get(domain)`, `RenewAsync(domain)` and
`RevokeAsync(domain, reason)` work on the one for a given name.

## On-demand TLS

For apps that serve their customers' own domains, which you don't know in advance: register an
`IOnDemandCertificatePolicy`, and a certificate is ordered during the first handshake for a name that no certificate
covers, if the policy allows it. That handshake waits for the order, a few seconds; later ones get the certificate
straight away.

```csharp
builder.Services.AddKestrelAcme(o =>
{
    o.Email = "ops@example.com";
    o.AcceptTermsOfService = true;
});
builder.Services.AddSingleton<IOnDemandCertificatePolicy, CustomerDomains>();

sealed class CustomerDomains(IMemoryCache cache, CustomerDb db) : IOnDemandCertificatePolicy
{
    public async ValueTask<bool> IsAllowedAsync(string domain, CancellationToken cancellationToken) =>
        await cache.GetOrCreateAsync(domain, _ => db.HasVerifiedDomainAsync(domain, cancellationToken));
}
```

Anyone can send any name in a handshake, so **allow only names you know are yours or your customers'**: each allowed
name costs an order, and the CA's rate limits apply. The policy is asked on such handshakes, so keep it quick. It is
asked again before each renewal; a name it no longer allows stops being renewed and served. Certificates ordered on
demand are kept in the store, loaded on their name's first handshake after a restart, and renewed from then on. A name
whose order failed gets the default certificate until a retry succeeds, without making handshakes wait. Wildcard
names can't be ordered on demand. `Domains` is optional here; configured ones work as usual.

## IP address certificates

A certificate for an address instead of a name, for a server reached as `https://203.0.113.7/` (RFC 8738). Put the
address in `Domains`, alone or beside names. On Let's Encrypt they need the six-day `shortlived` profile:

```csharp
builder.Services.AddKestrelAcme(o =>
{
    o.Domains.Add("203.0.113.7");
    o.Profile = "shortlived";
    // ...
});
```

The CA connects to the address itself, so it validates with HTTP-01 on port 80 or TLS-ALPN-01 on port 443, never
DNS-01. Clients send no server name when they connect to an address; the certificate for the address the connection
arrived on is served, so with `CertificatePerDomain` an address and a name each get their own. Behind NAT the server
sees its private address instead, and a handshake nothing matches gets the first domain's certificate: put the
address first. Six-day certificates are
renewed when the CA says, through ARI, about every three days. Addresses can't be ordered on demand.

## Behind YARP

With [YARP](https://github.com/dotnet/yarp) in the same app, the `KestrelAcme.Yarp` package gets a certificate for
every host your routes match. It is on-demand TLS with a policy that allows exactly those hosts, so a route added at
run time is covered on its first visit, and a removed one stops being renewed:

```csharp
builder.Services.AddKestrelAcme(o =>
{
    o.Email = "ops@example.com";
    o.AcceptTermsOfService = true;
});
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddKestrelAcmeCertificates();
```

Wildcard route hosts such as `*.example.com` are left out, since anyone could make up names under them that each cost
an order: put a wildcard certificate (DNS-01) for them in `Domains`. To combine with a policy of your own, call
`YarpRouteHostPolicy` from it; the last policy registered is the one used.

## Adding domains without a restart

`Domains` follows configuration reloads: edit `appsettings.json` (or any configuration source that reloads) and the
new certificate is ordered within seconds, while the old one keeps being served. With `CertificatePerDomain`, a removed
domain's certificate stops being served and renewed. A reload that fails validation is
logged and ignored, it doesn't stop the app. The other options take effect at the next start.

## HTTP/3

Kestrel doesn't let the HTTPS defaults KestrelAcme uses reach HTTP/3 endpoints. Call `UseKestrelAcme()` on them:

```csharp
builder.WebHost.ConfigureKestrel(k => k.ListenAnyIP(443, listen =>
{
    listen.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
    listen.UseKestrelAcme();
}));
```

## Proxies and custom HTTP settings

The CA is called through a named `HttpClient`:

```csharp
builder.Services.AddHttpClient(AcmeServiceCollectionExtensions.HttpClientName)
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { Proxy = new WebProxy("http://proxy:3128") });
```

