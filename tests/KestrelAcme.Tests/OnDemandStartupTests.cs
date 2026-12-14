using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;

namespace KestrelAcme.Tests;

public class OnDemandStartupTests
{
    // KestrelAcme used to build the policy while Kestrel's options were being built, so a policy depending on
    // AcmeCertificates (or on YARP's routes) waited on those options forever and the app never started.
    [Fact]
    public async Task A_policy_may_depend_on_AcmeCertificates()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddKestrelAcme(o => o.AcceptTermsOfService = true);
        builder.Services.AddSingleton<IOnDemandCertificatePolicy, NotYetCertified>();

        var started = Task.Run(async () =>
        {
            await using var app = builder.Build();
            await app.StartAsync();
            Assert.True(await app.Services.GetRequiredService<IOnDemandCertificatePolicy>().IsAllowedAsync("example.com", default));
            await app.StopAsync();
        });
        await started.WaitAsync(TimeSpan.FromSeconds(30));
    }

    private sealed class NotYetCertified(AcmeCertificates certificates) : IOnDemandCertificatePolicy
    {
        public ValueTask<bool> IsAllowedAsync(string domain, CancellationToken cancellationToken) =>
            ValueTask.FromResult(certificates.Get(domain) is null);
    }
}
