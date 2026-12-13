using System.Collections.Concurrent;
using KestrelAcme.Diagnostics;
using KestrelAcme.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace KestrelAcme.Hosting;

/// <summary>
/// Keeps every certificate valid: one <see cref="ManagedCertificate"/> for the configured domains (or one per domain,
/// with <see cref="AcmeOptions.CertificatePerDomain"/>), plus one per name ordered on demand. Stored certificates are
/// loaded before Kestrel starts; orders wait until it listens.
/// </summary>
internal sealed class AcmeRenewalService(
    AcmeCertificateIssuer issuer,
    AcmeDomains liveDomains,
    IAcmeStore store,
    IAcmeLock renewalLock,
    CertificateSelector selector,
    AcmeMetrics metrics,
    IHostApplicationLifetime lifetime,
    IOptions<AcmeOptions> options,
    IServiceProvider services,
    TimeProvider time,
    ILogger<AcmeRenewalService> logger) : BackgroundService, IHostedLifecycleService
{
    /// <summary>How soon an instance that found the lock taken looks again, for the certificate or the lock.</summary>
    internal static readonly TimeSpan LockedRetry = TimeSpan.FromSeconds(30);

    /// <summary>How soon saving an issued certificate is retried after the store failed to take it.</summary>
    internal static readonly TimeSpan UnsavedRetry = TimeSpan.FromMinutes(1);

    // Resolved on first use: a policy may depend on AcmeCertificates, which depends on this service.
    private readonly Lazy<IOnDemandCertificatePolicy?> _onDemand = new(() => services.GetServices<IOnDemandCertificatePolicy>().LastOrDefault());
    private readonly ConcurrentDictionary<string, ManagedCertificate> _managed = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    // Set once Kestrel listens: loops started before then couldn't answer HTTP-01 or TLS-ALPN-01.
    private CancellationToken _stopping;
    private volatile bool _running;

    internal CertificateSelector Selector => selector;
    internal AcmeCertificateIssuer Issuer => issuer;
    internal IAcmeStore Store => store;
    internal IAcmeLock Lock => renewalLock;
    internal AcmeMetrics Metrics => metrics;
    internal AcmeOptions Options => options.Value;
    internal TimeProvider Time => time;
    internal ILogger Logger => logger;

    /// <summary>Whether certificates are ordered for unknown names during handshakes.</summary>
    public bool OnDemandEnabled => _onDemand.Value is not null;

    /// <summary>
    /// The certificate managed for <paramref name="domain"/>: its own, or the shared one that covers it. Without a domain,
    /// the first configured one. Null if none is.
    /// </summary>
    public ManagedCertificate? Find(string? domain)
    {
        if (domain is null)
            return _managed.Values.Where(m => !m.OnDemand).OrderBy(m => IndexOf(m.Id)).FirstOrDefault()
                ?? _managed.Values.FirstOrDefault();
        domain = AcmeOptionsNormalizer.Normalize(domain);
        return _managed.TryGetValue(domain, out var own) ? own
            : _managed.TryGetValue(CertificateSelector.DefaultId, out var shared) && shared.Domains.Contains(domain) ? shared
            : null;
    }

    /// <summary>Makes every certificate's loop look now instead of at its next scheduled check.</summary>
    public void RequestCheck()
    {
        foreach (var managed in _managed.Values)
            managed.RequestCheck();
    }

    private int IndexOf(string id) => id == CertificateSelector.DefaultId ? -1 : IndexOfDomain(id);

    private int IndexOfDomain(string domain)
    {
        var index = liveDomains.Current.ToList().IndexOf(domain);
        return index < 0 ? int.MaxValue : index;
    }

    /// <summary>Runs before any hosted service starts (Kestrel included), so the first handshake gets the stored certificates.</summary>
    public async Task StartingAsync(CancellationToken cancellationToken)
    {
        liveDomains.Changed += Reconcile;
        foreach (var (id, domains) in Configured())
        {
            var managed = _managed.GetOrAdd(id, _ => new ManagedCertificate(id, domains, onDemand: false, this));
            await managed.LoadStoredAsync(startup: true, managed.Domains, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>The configured certificates: their ids and domains.</summary>
    private IEnumerable<(string Id, Func<IReadOnlyList<string>> Domains)> Configured()
    {
        var domains = liveDomains.Current;
        if (!Options.CertificatePerDomain)
            return domains.Count == 0 ? [] : [(CertificateSelector.DefaultId, () => liveDomains.Current)];
        return domains.Select(d => (d, (Func<IReadOnlyList<string>>)(() => [d])));
    }

    /// <summary>After a configuration reload: starts certificates for new domains, stops those for removed ones.</summary>
    private void Reconcile()
    {
        lock (_gate)
        {
            var wanted = Configured().ToDictionary(c => c.Id, c => c.Domains, StringComparer.OrdinalIgnoreCase);
            foreach (var managed in _managed.Values.Where(m => !m.OnDemand && !wanted.ContainsKey(m.Id)).ToList())
                Drop(managed);
            foreach (var (id, domains) in wanted)
            {
                if (_managed.TryGetValue(id, out var existing))
                {
                    existing.RequestCheck(); // the shared certificate's names may have changed
                    continue;
                }
                var managed = new ManagedCertificate(id, domains, onDemand: false, this);
                _managed[id] = managed;
                if (_running)
                    managed.Start(_stopping);
            }
        }
    }

    /// <summary>Stops managing and serving a certificate.</summary>
    internal void Drop(ManagedCertificate managed)
    {
        lock (_gate)
        {
            if (!_managed.TryRemove(new KeyValuePair<string, ManagedCertificate>(managed.Id, managed)))
                return;
            managed.Stop();
            selector.Remove(managed.Id);
        }
        Log.CertificateDropped(logger, string.Join(", ", managed.Domains));
    }

    /// <summary>
    /// During a handshake for a name no certificate covers: if the on-demand policy allows the name, orders a certificate
    /// for it and waits until it is served (or the order fails).
    /// </summary>
    public async Task EnsureOnDemandAsync(string serverName, CancellationToken cancellationToken)
    {
        if (_onDemand.Value is null || !_running)
            return;

        var domain = serverName.ToLowerInvariant();
        if (!_managed.TryGetValue(domain, out var managed))
        {
            if (domain.StartsWith("*.", StringComparison.Ordinal) || !AcmeOptionsValidator.IsValidDomain(domain)
                || !await IsAllowedOnDemandAsync(domain, cancellationToken).ConfigureAwait(false))
                return;

            lock (_gate)
            {
                if (!_managed.TryGetValue(domain, out managed))
                {
                    managed = new ManagedCertificate(domain, () => [domain], onDemand: true, this);
                    _managed[domain] = managed;
                    managed.Start(_stopping);
                    Log.OnDemandStarted(logger, domain);
                }
            }
        }

        await managed.WaitForCertificateAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Asks the on-demand policy. A policy that throws allows nothing.</summary>
    internal async ValueTask<bool> IsAllowedOnDemandAsync(string domain, CancellationToken cancellationToken)
    {
        if (_onDemand.Value is not { } policy)
            return false;
        try
        {
            if (await policy.IsAllowedAsync(domain, cancellationToken).ConfigureAwait(false))
                return true;
            Log.OnDemandRefused(logger, domain);
            return false;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.OnDemandPolicyFailed(logger, domain, e);
            return false;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // HTTP-01 and TLS-ALPN-01 need Kestrel to be listening before the CA calls back.
        if (!await WaitForApplicationStartedAsync(stoppingToken).ConfigureAwait(false))
            return;

        lock (_gate)
        {
            _stopping = stoppingToken;
            _running = true;
            foreach (var managed in _managed.Values)
                managed.Start(stoppingToken);
        }

        try
        {
            await Task.Delay(Timeout.Infinite, stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        // Each loop releases its lock as it ends.
        await Task.WhenAll(_managed.Values.Select(m => m.Stopped)).ConfigureAwait(false);
    }

    private async Task<bool> WaitForApplicationStartedAsync(CancellationToken stoppingToken)
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var onStarted = lifetime.ApplicationStarted.Register(() => started.TrySetResult());
        using var onStopping = stoppingToken.Register(() => started.TrySetCanceled(stoppingToken));
        try
        {
            await started.Task.ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    public Task StartedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
