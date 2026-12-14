# Changelog

## [0.4.0]

- **IP address certificates** (RFC 8738). Put an IPv4 or IPv6 address in `Domains`; it is validated with HTTP-01
  or TLS-ALPN-01 and served to clients that connect by address. Let's Encrypt issues these only with
  `Profile = "shortlived"`.
- **KestrelAcme.Yarp**, a new package. `AddReverseProxy().AddKestrelAcmeCertificates()` gets a certificate on
  demand for every host a YARP route matches, and refuses any other name.
- At most four orders run at a time, so on-demand TLS or many domains stay within the CA's rate limits.
- **Fix:** a renewal the CA refused for any reason other than a rate limit is placed again without `replaces`,
  instead of failing until the next check.

## [0.3.0]

For people moving from LettuceEncrypt:

- **HTTP/3.** `listen.UseKestrelAcme()` serves the certificate on an endpoint with HTTP/3 enabled, which Kestrel
  doesn't allow through the HTTPS defaults.
- **Domains reload.** `Domains` follows configuration reloads, so a domain is added without a restart. An invalid
  reload is logged and ignored instead of taking the app down.
- **Import from LettuceEncrypt.** `ImportLettuceEncryptFrom` (and `LettuceEncryptPfxPassword`) imports its account
  and its certificate on the first start, so moving over orders nothing. A migration guide is in the README.
- **Fix:** a renewal of a certificate issued to another account (imported, or after the account key was lost) was
  refused by the CA as `unauthorized`, which was taken for an account problem and retried forever. The order is
  now placed again without `replaces`.

Features other ACME clients have:

- **Renew and revoke from code.** `AcmeCertificates` (from dependency injection) has `RenewAsync()`, like certbot's
  `--force-renewal`, and `RevokeAsync(reason)`, which revokes the certificate and orders a new one.
- **`AcmeCertificates.Changed`**, raised on every instance when a new certificate starts being served, to copy it
  elsewhere (a deploy hook, in certbot's terms). `Current` is the served certificate.
- **`PreferredChain`** serves the chain to the named root when the CA offers several, like certbot's
  `--preferred-chain`.
- **`UseFallbackCertificate(cert)`** serves your certificate until the first one is issued, like LettuceEncrypt's
  `FallbackCertificate`.
- **`CertificatePerDomain`** gives each domain its own certificate, picked by the handshake's server name.
- **On-demand TLS**, like Caddy's: register an `IOnDemandCertificatePolicy` and a certificate is ordered during the
  first handshake for a name it allows. `Domains` may then be empty.
- `AcmeCertificates.Get(domain)`, `RenewAsync(domain)` and `RevokeAsync(domain, reason)` for one certificate among
  several. The health check reports the certificate closest to expiry; the expiry metric has one value per
  certificate, tagged `domain`.
- Challenge answers shared between instances are stored per domain (`challenges/<ca>/<domain>.txt`), so two
  certificates ordered at once don't overwrite each other's.

## [0.2.2]

Fixes from a security review. Nothing let an anonymous client obtain a certificate or read keys; these close
resource-exhaustion and hostile-CA paths:

- The TLS-ALPN-01 certificate for another instance's answer is built once and shared between connections, not
  generated per connection, and dropped a minute after the answer is withdrawn. Anyone offering `acme-tls/1` could
  otherwise make a replica generate a key per connection.
- Identifiers the CA asks to validate must be ones that were ordered; a hostile CA could otherwise make the app
  create DNS records or serve challenge certificates for other names.
- Every URL the CA supplies must be https, and CA responses are capped at 1 MB.
- The Kubernetes service account token is redacted from `HttpClient` trace logging.
- Problem text from the CA has control characters removed before it reaches the logs.
- An instance whose order was cancelled (lost lease) no longer removes the published answers, which may by then be
  the next holder's.

## [0.2.1]

Fixes from a review of the multi-instance support, all with tests:

- Challenge answers are published once per order and read at most once a second by the other instances, instead of
  one store read per request with a limit of 4: under Let's Encrypt's multi-location validation, or requests for
  made-up tokens, answers could be refused and validation fail.
- A Kubernetes lease renewal that hangs is cut off at the 40 s deadline, so the holder still gives up before another
  replica can take over.
- The lock is kept until the issued certificate is stored, so another instance doesn't order again.
- An error reading the store backs off instead of counting as "no certificate" and ordering.
- With a custom `IAcmeStore` and no `IAcmeLock`, nothing is written to or read from the store for challenges, and a
  log line says instances won't coordinate.
- `KubernetesAcmeOptions.Name` is validated at startup.
- `IAcmeLockHandle` (public) lets a custom lock signal that it was lost.
- The Kubernetes API server's intermediate certificates are used to validate it.
- HTTP-01 answers are logged at Debug, as TLS-ALPN-01 answers are.

## [0.2.0]

- Several instances behind a load balancer share one certificate. One orders it under a lock (`IAcmeLock`), held
  until the order succeeds so the others don't multiply retries; the others pick it up from the store without a
  restart. Challenge answers are shared through the store, so any instance can answer the CA.
- The default lock is a file lock next to the certificate: replicas sharing `StoragePath` on a volume coordinate
  with no configuration.
- `AddKestrelAcmeKubernetes()`: storage in Secrets and a Lease for the lock, calling the API server directly
  (no client library).
- `IAcmeStore.DeleteAsync`, with a default implementation, so existing stores keep compiling.

## [0.1.0]

First release.

- Certificates from any ACME CA (RFC 8555), Let's Encrypt by default.
- HTTP-01, TLS-ALPN-01 and DNS-01 challenges, chosen per domain, with automatic fallback.
- Wildcard certificates through DNS-01 and a pluggable `IDnsChallengeProvider`.
- Renewal driven by ACME Renewal Information (RFC 9773), with `replaces`; otherwise at one third of the lifetime.
- Certificate swap without restart, full chain sent to clients, self-signed placeholder until the first issuance.
- Certificate profiles, external account binding, ECDSA and RSA keys.
- Pluggable storage (`IAcmeStore`), file-system store by default.
- Logs, metrics and traces (`KestrelAcme`), health check.
- .NET 8 and .NET 10. Trimming and Native AOT compatible.
