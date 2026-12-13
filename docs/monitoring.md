# Monitoring

[← All docs](README.md)

```csharp
builder.Services.AddOpenTelemetry()
    .WithMetrics(m => m.AddMeter("KestrelAcme"))
    .WithTracing(t => t.AddSource("KestrelAcme"));
```

| Metric | |
|---|---|
| `kestrelacme.certificate.time_to_expiry` | Seconds until each served certificate expires, tagged `domain` (its first name). Alert on this. |
| `kestrelacme.issuances` | Orders, tagged `result=success\|failure`. |
| `kestrelacme.issuance.duration` | Seconds per order. |

The health check reports *Degraded* while the placeholder is served or less than 7 days are left, and
*Unhealthy* once the certificate has expired.

