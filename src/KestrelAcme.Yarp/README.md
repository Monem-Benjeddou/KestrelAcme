# KestrelAcme.Yarp

Automatic HTTPS for [YARP](https://github.com/dotnet/yarp): [KestrelAcme](https://github.com/Monem-Benjeddou/KestrelAcme)
gets a Let's Encrypt certificate for every host your routes match, on its first visit, and keeps renewing it while a
route still matches it. Routes added at run time are covered too.

```csharp
builder.Services.AddKestrelAcme(o =>
{
    o.Email = "ops@example.com";
    o.AcceptTermsOfService = true;
});
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddKestrelAcmeCertificates();

var app = builder.Build();
app.MapReverseProxy();
app.Run();
```

The first visit to a host waits a few seconds for its certificate; later ones don't. List a host in `Domains` as well to
have its certificate ready at startup.

Only exact hosts are certified. A wildcard route host such as `*.example.com` would let anyone make up names that each
cost an order, so get a wildcard certificate for it with DNS-01 and put it in `Domains`.
See [on-demand TLS](https://github.com/Monem-Benjeddou/KestrelAcme/blob/main/docs/configuration.md#on-demand-tls).
