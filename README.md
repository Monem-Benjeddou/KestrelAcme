# KestrelAcme

[![CI](https://github.com/Monem-Benjeddou/KestrelAcme/actions/workflows/ci.yml/badge.svg)](https://github.com/Monem-Benjeddou/KestrelAcme/actions/workflows/ci.yml)
[![NuGet](https://img.shields.io/nuget/v/KestrelAcme.svg)](https://www.nuget.org/packages/KestrelAcme)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/LICENSE)


Free, automatic HTTPS for ASP.NET Core Kestrel, on Windows, Linux and macOS. KestrelAcme gets a certificate from
Let's Encrypt (or any ACME CA) when your app starts, renews it in the background and swaps it in without a restart.
No certbot, no cron job, no reverse proxy.

```csharp
builder.Services.AddKestrelAcme(o =>
{
    o.Domains.Add("example.com");
    o.Email = "ops@example.com";
    o.AcceptTermsOfService = true;
});
```

**[Read the docs](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/README.md)** · [Configuration](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/configuration.md) · [Wildcards](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/dns-01.md) ·
[Kubernetes and replicas](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/storage-and-scaling.md) · [Coming from LettuceEncrypt?](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/migrating-from-lettuceencrypt.md)

## Why

ACME support in Kestrel is one of the oldest open requests in ASP.NET Core
([dotnet/aspnetcore#4712](https://github.com/dotnet/aspnetcore/issues/4712), open since 2016). LettuceEncrypt,
the library most people used, was archived in 2025, and certificate lifetimes keep shrinking (47 days by 2029).

## Features

- **Every challenge type:** TLS-ALPN-01, HTTP-01 and DNS-01, picked per domain with fallback. Wildcards via DNS-01.
- **Renews when the CA says so** (ARI, RFC 9773), exempt from Let's Encrypt rate limits.
- **Zero downtime:** the stored certificate loads before the first connection, and renewals swap in live.
- **Add domains without a restart** by editing configuration.
- **One certificate or one per domain, or on demand:** certificates for your customers' domains, ordered on their first visit.
- **IP address certificates** (RFC 8738), such as Let's Encrypt's six-day ones, for servers reached by address.
- **YARP:** with `KestrelAcme.Yarp`, a certificate for every host your routes match.
- **Several replicas, one certificate:** on a shared volume or in Kubernetes, with no extra setup.
- **Keeps your LettuceEncrypt certificate and account** when you switch.
- **In your hands:** renew or revoke from code, a `Changed` event for every new certificate, a preferred chain, your own fallback certificate.
- **Observable:** logs, OpenTelemetry metrics and traces, and a health check.
- **No dependencies** beyond ASP.NET Core. Trimming and Native AOT compatible. .NET 8 and .NET 10.

## Getting started

```
dotnet add package KestrelAcme
```

Requirements:

1. Kestrel is the edge server: no proxy terminating TLS in front of it.
2. The domain's DNS points at the machine.
3. Kestrel listens on **443** (and on **80** if you want HTTP-01).

```csharp
using KestrelAcme;

var builder = WebApplication.CreateBuilder(args);

builder.WebHost.UseUrls("http://*:80", "https://*:443");
builder.Services.AddKestrelAcme(builder.Configuration.GetSection("Acme"));
builder.Services.AddHealthChecks().AddKestrelAcme();

var app = builder.Build();
app.UseHttpsRedirection();
app.MapGet("/", () => "Hello over HTTPS!");
app.MapHealthChecks("/healthz");
app.Run();
```

```json
{
  "Acme": {
    "Domains": [ "example.com", "www.example.com" ],
    "Email": "ops@example.com",
    "AcceptTermsOfService": true,
    "DirectoryUri": "https://acme-staging-v02.api.letsencrypt.org/directory"
  }
}
```

Start with Let's Encrypt **staging** (as above) and remove `DirectoryUri` once it works: staging certificates
aren't trusted by browsers, but its rate limits are much higher.

> Using `WebApplication.CreateSlimBuilder` (Native AOT)? Add `builder.WebHost.UseKestrelHttpsConfiguration();`
> so Kestrel accepts `https://` addresses.

## Learn more

| | |
|---|---|
| [Configuration](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/configuration.md) | All options, live domain changes, HTTP/3, proxies |
| [Wildcards and DNS-01](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/dns-01.md) | `IDnsChallengeProvider`, with a Cloudflare example |
| [Storage and several instances](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/storage-and-scaling.md) | Containers, Key Vault, shared volumes, Kubernetes |
| [Monitoring](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/monitoring.md) | Metrics to alert on, the health check |
| [Moving from LettuceEncrypt](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/migrating-from-lettuceencrypt.md) | Option mapping, keeping your certificate |
| [How it works](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/how-it-works.md) | Architecture and limitations |
| [Contributing](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/CONTRIBUTING.md) | Building and running the tests |

## License

[MIT](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/LICENSE)
