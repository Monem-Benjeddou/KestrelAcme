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
