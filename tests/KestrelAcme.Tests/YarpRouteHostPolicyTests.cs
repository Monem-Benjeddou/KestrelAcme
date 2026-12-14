using KestrelAcme.Yarp;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Yarp.ReverseProxy.Configuration;

namespace KestrelAcme.Tests;

public class YarpRouteHostPolicyTests
{
    [Fact]
    public async Task Allows_exactly_the_hosts_routes_match()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddKestrelAcme(o => o.AcceptTermsOfService = true);
        builder.Services.AddReverseProxy()
            .LoadFromMemory(
                [
                    new RouteConfig { RouteId = "shop", ClusterId = "c", Match = new() { Hosts = ["Shop.Example.com", "api.example.com:8443"] } },
                    new RouteConfig { RouteId = "wild", ClusterId = "c", Match = new() { Hosts = ["*.example.net"] } },
                    new RouteConfig { RouteId = "any", ClusterId = "c", Match = new() { Path = "/{**rest}" } },
                ],
                [new ClusterConfig { ClusterId = "c" }])
            .AddKestrelAcmeCertificates();

        await using var app = builder.Build();
        app.MapReverseProxy();
        await app.StartAsync();

        var policy = Assert.IsType<YarpRouteHostPolicy>(app.Services.GetRequiredService<IOnDemandCertificatePolicy>());
        Assert.True(await policy.IsAllowedAsync("shop.example.com", default));
        Assert.True(await policy.IsAllowedAsync("api.example.com", default));
        Assert.False(await policy.IsAllowedAsync("random.example.net", default));
        Assert.False(await policy.IsAllowedAsync("other.example.com", default));

        await app.StopAsync();
    }
}
