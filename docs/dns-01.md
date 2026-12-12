# Wildcards and DNS-01

[← All docs](README.md)

DNS-01 proves control by publishing a TXT record, so it works for wildcard names and for servers that aren't
reachable from the internet. Implement `IDnsChallengeProvider` (two methods) for your DNS host and register it:

```csharp
builder.Services.AddSingleton<IDnsChallengeProvider, CloudflareDns>();
builder.Services.AddKestrelAcme(o =>
{
    o.Domains.Add("example.com");
    o.Domains.Add("*.example.com");   // DNS-01; example.com itself can still use TLS-ALPN-01
    o.AcceptTermsOfService = true;
});
```

Here is a provider for Cloudflare, as an example (an API token with *Zone → DNS → Edit*):

```csharp
sealed class CloudflareDns(IHttpClientFactory http, IConfiguration config) : IDnsChallengeProvider
{
    private HttpClient Client()
    {
        var client = http.CreateClient();
        client.BaseAddress = new($"https://api.cloudflare.com/client/v4/zones/{config["Cloudflare:ZoneId"]}/");
        client.DefaultRequestHeaders.Authorization = new("Bearer", config["Cloudflare:Token"]);
        return client;
    }

    public async Task AddTxtRecordAsync(string name, string value, CancellationToken ct) =>
        (await Client().PostAsJsonAsync("dns_records", new { type = "TXT", name, content = value, ttl = 60 }, ct))
            .EnsureSuccessStatusCode();

    public async Task RemoveTxtRecordAsync(string name, string value, CancellationToken ct)
    {
        var client = Client();
        var found = await client.GetFromJsonAsync<JsonElement>(
            $"dns_records?type=TXT&name={Uri.EscapeDataString(name)}&content={Uri.EscapeDataString(value)}", ct);
        foreach (var record in found.GetProperty("result").EnumerateArray())
            (await client.DeleteAsync($"dns_records/{record.GetProperty("id").GetString()}", ct)).EnsureSuccessStatusCode();
    }
}
```

After creating the records, KestrelAcme waits `DnsPropagationDelay` (30 s by default) before asking the CA to
check them.

