using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Xunit.Abstractions;

namespace KestrelAcme.IntegrationTests;

[Collection(PebbleCollection.Name)]
public sealed class CertificateManagementTests(PebbleFixture pebble, ITestOutputHelper output) : IDisposable
{
    private readonly string _storage = Directory.CreateTempSubdirectory("kestrelacme-").FullName;

    [PebbleFact]
    public async Task Serves_the_preferred_chain_when_the_ca_offers_it()
    {
        using var alternateRoot = await pebble.GetIssuingRootAsync(alternate: 1);
        var rootName = alternateRoot.GetNameInfo(X509NameType.SimpleName, forIssuer: false);

        await using var app = await TestApp.StartAsync(pebble, output, "chain.kestrelacme.test", _storage,
            o => o.PreferredChain = rootName);

        var issued = await app.WaitForCertificateAsync();
        var top = issued.Intermediates[^1];
        Assert.Equal(rootName, top.GetNameInfo(X509NameType.SimpleName, forIssuer: true));
    }

    [PebbleFact]
    public async Task Renew_orders_a_new_certificate_now_and_raises_changed()
    {
        await using var app = await TestApp.StartAsync(pebble, output, "renewnow.kestrelacme.test", _storage);
        var first = await app.WaitForCertificateAsync();
        var certificates = app.Services.GetRequiredService<AcmeCertificates>();
        Assert.Equal(first.Leaf.Thumbprint, certificates.Current?.Thumbprint);

        string? changedTo = null;
        certificates.Changed += c => changedTo = c.Thumbprint;
        await certificates.RenewAsync().WaitAsync(TimeSpan.FromSeconds(60));

        var renewed = app.Selector.Current;
        Assert.NotEqual(first.Leaf.Thumbprint, renewed.Leaf.Thumbprint);
        Assert.Equal(renewed.Leaf.Thumbprint, changedTo);
        var (leaf, _, _) = await TestApp.HandshakeAsync("renewnow.kestrelacme.test");
        Assert.Equal(renewed.Leaf.Thumbprint, leaf.Thumbprint);
    }

    [PebbleFact]
    public async Task Revoke_revokes_with_the_ca_and_serves_a_new_certificate()
    {
        await using var app = await TestApp.StartAsync(pebble, output, "revoke.kestrelacme.test", _storage);
        var first = await app.WaitForCertificateAsync();
        var serial = first.Leaf.SerialNumber;

        await app.Services.GetRequiredService<AcmeCertificates>()
            .RevokeAsync(AcmeRevocationReason.Superseded).WaitAsync(TimeSpan.FromSeconds(60));

        Assert.NotEqual(first.Leaf.Thumbprint, app.Selector.Current.Leaf.Thumbprint);
        Assert.Equal("Revoked", await pebble.GetCertificateStatusAsync(serial));
    }

    [PebbleFact]
    public async Task Each_domain_gets_its_own_certificate_picked_by_server_name()
    {
        await using var app = await TestApp.StartAsync(pebble, output, "a.perdomain.kestrelacme.test", _storage, o =>
        {
            o.Domains.Add("b.perdomain.kestrelacme.test");
            o.CertificatePerDomain = true;
        });

        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        while (app.Selector.All.Count(c => !c.IsFallback) < 2 && elapsed.Elapsed < TimeSpan.FromSeconds(60))
            await Task.Delay(100);

        foreach (var name in new[] { "a.perdomain.kestrelacme.test", "b.perdomain.kestrelacme.test" })
        {
            var (leaf, _, _) = await TestApp.HandshakeAsync(name);
            Assert.Equal([name], Certificates.CertificateFactory.GetDnsNames(leaf));
        }
    }

    [PebbleFact]
    public async Task On_demand_orders_during_the_first_handshake_for_an_allowed_name_only()
    {
        await using var app = await TestApp.StartAsync(pebble, output, "base.ondemand.kestrelacme.test", _storage,
            services: s => s.AddSingleton<IOnDemandCertificatePolicy>(new SuffixPolicy(".shops.kestrelacme.test")));
        var configured = await app.WaitForCertificateAsync();

        // The first handshake waits for the order and gets the new certificate.
        var (leaf, _, _) = await TestApp.HandshakeAsync("alice.shops.kestrelacme.test").WaitAsync(TimeSpan.FromSeconds(60));
        Assert.Equal(["alice.shops.kestrelacme.test"], Certificates.CertificateFactory.GetDnsNames(leaf));
        Assert.Equal(leaf.Thumbprint, app.Services.GetRequiredService<AcmeCertificates>().Get("alice.shops.kestrelacme.test")?.Thumbprint);

        // A name the policy refuses gets the configured certificate, and nothing is ordered.
        var (other, _, _) = await TestApp.HandshakeAsync("evil.example.test");
        Assert.Equal(configured.Leaf.Thumbprint, other.Thumbprint);
        Assert.Null(app.Renewal.Find("evil.example.test"));
    }

    private sealed class SuffixPolicy(string suffix) : IOnDemandCertificatePolicy
    {
        public ValueTask<bool> IsAllowedAsync(string domain, CancellationToken cancellationToken) =>
            ValueTask.FromResult(domain.EndsWith(suffix, StringComparison.Ordinal));
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_storage, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}
