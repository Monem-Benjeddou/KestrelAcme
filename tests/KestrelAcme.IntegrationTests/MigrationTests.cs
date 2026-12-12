using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using KestrelAcme.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit.Abstractions;

namespace KestrelAcme.IntegrationTests;

/// <summary>What people moving from LettuceEncrypt asked for: HTTP/3, domains without a restart, keeping what they have.</summary>
[Collection(PebbleCollection.Name)]
public sealed class MigrationTests(PebbleFixture pebble, ITestOutputHelper output) : IDisposable
{
    private readonly string _storage = Directory.CreateTempSubdirectory("kestrelacme-").FullName;
    private readonly string _lettuce = Directory.CreateTempSubdirectory("lettuceencrypt-").FullName;

    [PebbleFact]
    public async Task Http3_endpoint_with_UseKestrelAcme_starts_issues_and_serves_the_chain()
    {
        // Through the HTTPS defaults, this endpoint fails to start ("OnAuthenticate is not supported with HTTP/3").
        await using var app = await TestApp.StartAsync(pebble, output, "h3.kestrelacme.test", _storage,
            o => o.Challenges = AcmeChallengeTypes.TlsAlpn01,
            kestrel: k => k.Listen(IPAddress.Loopback, PebbleFixture.TlsPort, listen =>
            {
                listen.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
                listen.UseKestrelAcme();
            }));

        var issued = await app.WaitForCertificateAsync();
        var (leaf, chain, protocol) = await TestApp.HandshakeAsync("h3.kestrelacme.test");

        Assert.Equal(issued.Leaf.Thumbprint, leaf.Thumbprint);
        Assert.True(chain.Count >= 2, "the server should send the intermediate certificate");
        Assert.Equal("http/1.1", protocol);
    }

    [PebbleFact]
    public async Task Domain_added_to_configuration_is_certified_without_a_restart()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection().Build();
        await using var app = await TestApp.StartAsync(pebble, output, "reload-a.kestrelacme.test", _storage,
            services: s => s.AddOptions<AcmeOptions>().Bind(configuration));
        var first = await app.WaitForCertificateAsync();

        configuration["Domains:0"] = "reload-b.kestrelacme.test";
        configuration.Reload();

        var second = await app.WaitForCertificateAsync(first.Leaf.Thumbprint);
        Assert.Equal(["reload-a.kestrelacme.test", "reload-b.kestrelacme.test"], second.DnsNames.Order());
        var (leaf, _, _) = await TestApp.HandshakeAsync("reload-b.kestrelacme.test");
        Assert.Equal(second.Leaf.Thumbprint, leaf.Thumbprint);
    }

    [PebbleFact]
    public async Task LettuceEncrypt_certificate_and_account_are_imported_and_renewed()
    {
        // What LettuceEncrypt's PersistDataToDirectory leaves: certs/<thumbprint>.pfx (leaf only) and an account JSON.
        string thumbprint;
        string accountPem;
        await using (var lettuce = await TestApp.StartAsync(pebble, output, "lettuce.kestrelacme.test", _storage))
        {
            var issued = await lettuce.WaitForCertificateAsync();
            thumbprint = issued.Leaf.Thumbprint;
            Directory.CreateDirectory(Path.Combine(_lettuce, "certs"));
            File.WriteAllBytes(Path.Combine(_lettuce, "certs", thumbprint + ".pfx"), issued.Leaf.Export(X509ContentType.Pfx, "pw"));
        }
        accountPem = File.ReadAllText(Path.Combine(_storage, "accounts", AcmeCertificateIssuer.StoreName(PebbleFixture.Directory), "account.pem"));

        // LettuceEncrypt names the folder after the CA's host:port, which Windows can't create for Pebble's port 14000
        // (real CAs use 443). There the certificate is imported alone and renewed by a new account.
        var withAccount = !OperatingSystem.IsWindows();
        if (withAccount)
        {
            using var key = ECDsa.Create();
            key.ImportFromPem(accountPem);
            var folder = Directory.CreateDirectory(Path.Combine(_lettuce, "accounts", PebbleFixture.Directory.Authority, "dir"));
            File.WriteAllText(Path.Combine(folder.FullName, "1.json"),
                JsonSerializer.Serialize(new { id = 1, emailAddresses = Array.Empty<string>(), privateKey = key.ExportPkcs8PrivateKey() }));
        }

        var fresh = Directory.CreateTempSubdirectory("kestrelacme-").FullName;
        try
        {
            await using var app = await TestApp.StartAsync(pebble, output, "lettuce.kestrelacme.test", fresh, o =>
            {
                o.ImportLettuceEncryptFrom = _lettuce;
                o.LettuceEncryptPfxPassword = "pw";
            });

            // Served from the first handshake, nothing ordered.
            Assert.Equal(thumbprint, app.Selector.Current.Leaf.Thumbprint);
            var (leaf, _, _) = await TestApp.HandshakeAsync("lettuce.kestrelacme.test");
            Assert.Equal(thumbprint, leaf.Thumbprint);

            // Renewed as a renewal of that certificate, by the same account.
            var now = DateTimeOffset.UtcNow;
            await pebble.SetRenewalInfoAsync(app.Selector.Current.Leaf, now.AddHours(-2), now.AddHours(-1));
            app.Renewal.RequestCheck();
            await app.WaitForCertificateAsync(thumbprint);
            if (withAccount)
                Assert.Equal(accountPem, File.ReadAllText(Path.Combine(fresh, "accounts", AcmeCertificateIssuer.StoreName(PebbleFixture.Directory), "account.pem")));
        }
        finally
        {
            Directory.Delete(fresh, recursive: true);
        }
    }

    public void Dispose()
    {
        foreach (var folder in new[] { _storage, _lettuce })
        {
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }
}
