# Moving from LettuceEncrypt

[← All docs](README.md)

LettuceEncrypt was archived in 2025. KestrelAcme does the same job, so moving is mostly renaming:

```diff
- builder.Services.AddLettuceEncrypt(o =>
+ builder.Services.AddKestrelAcme(o =>
  {
-     o.DomainNames = ["example.com", "www.example.com"];
-     o.EmailAddress = "ops@example.com";
+     o.Domains.Add("example.com");
+     o.Domains.Add("www.example.com");
+     o.Email = "ops@example.com";
      o.AcceptTermsOfService = true;
+     o.ImportLettuceEncryptFrom = "/var/lettuce";   // keep the certificate and account you have
- }).PersistDataToDirectory(new DirectoryInfo("/var/lettuce"), "pfx-password");
+     o.LettuceEncryptPfxPassword = "pfx-password";
+ });

- builder.WebHost.UseKestrel(k => k.ConfigureHttpsDefaults(h => h.UseLettuceEncrypt(k.ApplicationServices)));
```

The last line goes away: KestrelAcme plugs into Kestrel by itself.

| LettuceEncrypt | KestrelAcme |
|---|---|
| `DomainNames` | `Domains` (and it [reloads](configuration.md#adding-domains-without-a-restart)) |
| `EmailAddress` | `Email` |
| `UseStagingServer = true` | `DirectoryUri = AcmeDirectories.LetsEncryptStaging` |
| `ICertificateAuthorityConfiguration` (other CA) | `DirectoryUri` |
| `EabCredentials` | `ExternalAccountBinding` |
| `KeyAlgorithm` `ES256` / `ES384` / `RS256` | `KeyAlgorithm` `EcdsaP256` / `EcdsaP384` / `Rsa2048` |
| `AllowedChallengeTypes` | `Challenges` |
| `RenewDaysInAdvance` | `RenewBefore`, or nothing: the CA's renewal window (ARI) is used |
| `RenewalCheckPeriod` | Nothing: checks are scheduled from the renewal time |
| `FallbackCertificate` | `UseFallbackCertificate(cert)` |
| `AdditionalIssuers` | Not needed: the CA's chain is sent as is. To pick another chain the CA offers, `PreferredChain` |
| `PersistDataToDirectory(dir, password)` | `StoragePath = dir` (KestrelAcme's own layout) |
| `PersistCertificatesToAzureKeyVault`, `ICertificateRepository`, `ICertificateSource` | `IAcmeStore` ([Storage](storage-and-scaling.md#storage)) |
| `IHttpChallengeResponseStore` (several servers) | Built in ([Several instances](storage-and-scaling.md#several-instances)) |
| `IDnsChallengeProvider` | `IDnsChallengeProvider`: see below |
| `UseLettuceEncrypt(...)` on an endpoint | Nothing, or `UseKestrelAcme()` for [HTTP/3](configuration.md#http3) |

**Keeping your certificate.** Set `ImportLettuceEncryptFrom` to the directory you passed to `PersistDataToDirectory`,
or to `"."` if you never called it (LettuceEncrypt then kept its account in the app's folder). At the first start,
before anything is stored, KestrelAcme imports:

- LettuceEncrypt's account, so the CA sees the same subscriber. An RSA account key can't be imported; a new account
  is made instead, which works the same.
- The valid certificate for exactly the same domains that expires last, from `certs/*.pfx` in that directory and,
  on Linux and Windows, from the current user's certificate store, where LettuceEncrypt always saved a copy.

It's served from the first handshake, and renewed as a renewal of that certificate, so nothing new is ordered and
no rate limit is spent. Once KestrelAcme has stored its own, the setting does nothing and can be removed.

**DNS-01 providers.** Same record name (`_acme-challenge.example.com`), but `AddTxtRecordAsync` returns nothing and
`RemoveTxtRecordAsync` takes the name and value instead of a context:

```diff
- public async Task<DnsTxtRecordContext> AddTxtRecordAsync(string domainName, string txt, CancellationToken ct)
+ public async Task AddTxtRecordAsync(string name, string value, CancellationToken ct)
- public async Task RemoveTxtRecordAsync(DnsTxtRecordContext context, CancellationToken ct)
+ public async Task RemoveTxtRecordAsync(string name, string value, CancellationToken ct)
```

