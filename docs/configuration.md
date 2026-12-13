# Configuration

[← All docs](README.md)

## Options

| Option | Default | |
|---|---|---|
| `Domains` | (required) | Names on the certificate. The first is the subject. |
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

## Adding domains without a restart

`Domains` follows configuration reloads: edit `appsettings.json` (or any configuration source that reloads) and the
new certificate is ordered within seconds, while the old one keeps being served. A reload that fails validation is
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

