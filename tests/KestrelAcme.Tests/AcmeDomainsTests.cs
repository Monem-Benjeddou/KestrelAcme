using KestrelAcme.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace KestrelAcme.Tests;

public sealed class AcmeDomainsTests : IDisposable
{
    private readonly IConfigurationRoot _configuration = new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Domains:0"] = "a.example.com",
            ["AcceptTermsOfService"] = "true",
        })
        .Build();

    private readonly ServiceProvider _services;
    private readonly AcmeDomains _domains;

    public AcmeDomainsTests()
    {
        _services = new ServiceCollection().AddLogging().AddKestrelAcme(_configuration).BuildServiceProvider();
        _domains = _services.GetRequiredService<AcmeDomains>();
    }

    [Fact]
    public void Added_domain_takes_effect_on_reload_and_is_announced()
    {
        var changed = 0;
        _domains.Changed += () => changed++;

        _configuration["Domains:1"] = "B.Example.com";
        _configuration.Reload();

        Assert.Equal(["a.example.com", "b.example.com"], _domains.Current); // normalized like at startup
        Assert.Equal(1, changed);
    }

    [Fact]
    public void Invalid_reload_is_ignored_instead_of_crashing()
    {
        var changed = 0;
        _domains.Changed += () => changed++;

        _configuration["Domains:0"] = "not a domain!";
        _configuration.Reload(); // IOptionsMonitor would throw here, from the reload callback

        Assert.Equal(["a.example.com"], _domains.Current);
        Assert.Equal(0, changed);
    }

    [Fact]
    public void Reload_without_a_domain_change_is_quiet()
    {
        var changed = 0;
        _domains.Changed += () => changed++;

        _configuration["Email"] = "ops@example.com";
        _configuration.Reload();

        Assert.Equal(0, changed);
    }

    public void Dispose() => _services.Dispose();
}
