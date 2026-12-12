# How it works

[← All docs](README.md)

## Everything it does

- **All three challenge types:** TLS-ALPN-01 (port 443 only), HTTP-01 (port 80) and DNS-01 (through your DNS
  host's API). It picks per domain, falls back from one to the next, and skips a type it can't answer.
- **Wildcard certificates** (`*.example.com`) via DNS-01, in the same certificate as `example.com`.
- **Renews when the CA says so** (ACME Renewal Information, RFC 9773), with the `replaces` field so renewals
  are exempt from Let's Encrypt rate limits. Without ARI: when a third of the lifetime is left.
- **Zero-downtime swap.** New handshakes get the new certificate immediately. The full chain is sent.
- **Starts fast.** The stored certificate is loaded before Kestrel accepts its first connection.
- **Never breaks a handshake.** A self-signed placeholder is served until the first certificate arrives.
- **Several instances, one certificate.** Replicas behind a load balancer take turns through a lock: one orders,
  the others pick up the certificate it stores, and any of them answers the CA's challenges. Works on a shared
  volume with no setup, and in Kubernetes through Secrets and a Lease, without a client library.
- **Plays well with others.** Endpoints that configure their own certificate are left alone. HTTP-01 answers
  run before your middleware, so `UseHttpsRedirection` or authentication can't block them.
- **Production details:** remembers which challenge type works so failed validations don't eat rate limits,
  exponential backoff honouring `Retry-After`, nonce retry, internationalized domain names, profiles
  (`o.Profile = "shortlived"`), external account binding (ZeroSSL, Google Trust Services), RSA or ECDSA keys.
- **Observable:** structured logs, OpenTelemetry metrics and traces (`KestrelAcme`), and a health check.
- **No dependencies** beyond ASP.NET Core. Trimming and Native AOT compatible. .NET 8 and .NET 10.

## Inside

```
TCP ─▶ ClientHello peek ─▶ TLS (OnAuthenticate) ─▶ HTTP-01 middleware ─▶ your app
       reads SNI + ALPN    picks the challenge or
       without consuming   the current certificate
```

- A Kestrel connection middleware reads the TLS ClientHello without consuming it. .NET's `SslClientHelloInfo`
  doesn't expose the client's ALPN list, which TLS-ALPN-01 needs.
- `OnAuthenticate` hands `SslStream` a certificate context (leaf + intermediates) or, for an `acme-tls/1`
  validation, the challenge certificate.
- Replicas coordinate through `IAcmeLock`: the holder orders, and every replica reads the store before ordering
  and again after taking the lock, so a certificate another replica just stored is used instead of ordered again.
- A background service orders, renews and stores certificates. The ACME client (RFC 8555, JWS/ES256) is written
  from scratch in a few hundred lines, so there is no dependency to go stale.

## Limitations

- **HTTP/3 needs `UseKestrelAcme()` on the endpoint** ([HTTP/3](configuration.md#http3)). Without it, an endpoint with
  `Protocols = Http1AndHttp2AndHttp3` fails to start with *"The OnAuthenticate callback is not supported with
  HTTP/3"*.
- One certificate covers every domain: no certificate per domain.
- Kestrel only: not IIS or HTTP.sys.
- On Linux, ports below 1024 need root or `CAP_NET_BIND_SERVICE`
  (`sudo setcap 'cap_net_bind_service=+ep' /path/to/app`).

