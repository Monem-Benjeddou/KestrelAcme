using KestrelAcme.Certificates;
using KestrelAcme.Diagnostics;
using KestrelAcme.Protocol;
using KestrelAcme.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace KestrelAcme.Hosting;

/// <summary>
/// Loads the stored certificate before Kestrel starts, then keeps it valid: issues one if there is none,
/// and renews it when the CA's renewal window (or the configured margin) is reached.
/// </summary>
/// <remarks>
/// Instances sharing a store take turns through <see cref="IAcmeLock"/>: one orders, the others wait and pick up
/// the certificate it stores.
/// </remarks>
internal sealed class AcmeRenewalService(
    AcmeCertificateIssuer issuer,
    AcmeDomains liveDomains,
    IAcmeStore store,
    IAcmeLock renewalLock,
    CertificateSelector selector,
    AcmeMetrics metrics,
    IHostApplicationLifetime lifetime,
    IOptions<AcmeOptions> options,
    TimeProvider time,
    ILogger<AcmeRenewalService> logger) : BackgroundService, IHostedLifecycleService
{
    private static readonly TimeSpan SaveTimeout = TimeSpan.FromSeconds(30);

    /// <summary>How soon an instance that found the lock taken looks again, for the certificate or the lock.</summary>
    internal static readonly TimeSpan LockedRetry = TimeSpan.FromSeconds(30);

    /// <summary>How soon saving an issued certificate is retried after the store failed to take it.</summary>
    internal static readonly TimeSpan UnsavedRetry = TimeSpan.FromMinutes(1);

    private readonly SemaphoreSlim _wake = new(0, 1);

    // Picked once per certificate, so the moment inside the CA's window doesn't move every time we look.
    private double _windowPosition = Random.Shared.NextDouble();

    // An issued certificate the store failed to save, and its store key; saving is retried on every check.
    private CertificateBundle? _unsaved;
    private string? _unsavedKey;

    // Taken when an order is due and kept until one succeeds, through retries: other instances must neither order
    // the same certificate nor multiply failed attempts (and the CA's rate limits) while this one backs off.
    private IAsyncDisposable? _lock;

    // RenewNowAsync: the thumbprint of the certificate to replace regardless of its renewal window, and who waits.
    private readonly object _renewNowGate = new();
    private string? _replaceNow;
    private TaskCompletionSource? _renewNowWaiter;

    private AcmeOptions Options => options.Value;

    /// <summary>
    /// Orders a new certificate now, whatever the renewal window says. Completes once one other than
    /// <paramref name="toReplace"/> is served (from this instance or another one), or fails with the first failed attempt;
    /// attempts go on with backoff either way.
    /// </summary>
    public Task RenewNowAsync(CertificateBundle toReplace, CancellationToken cancellationToken)
    {
        TaskCompletionSource waiter;
        lock (_renewNowGate)
        {
            _replaceNow = toReplace.Leaf.Thumbprint;
            waiter = _renewNowWaiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        Log.RenewalRequested(logger);
        RequestCheck();
        return waiter.Task.WaitAsync(cancellationToken);
    }

    /// <summary>Settles RenewNowAsync: done once the certificate it asked to replace is no longer served.</summary>
    private void SettleRenewNow(Exception? failure)
    {
        TaskCompletionSource? waiter;
        lock (_renewNowGate)
        {
            if (_replaceNow is null)
                return;
            if (failure is null && selector.Current.Leaf.Thumbprint == _replaceNow)
                return;
            if (failure is null)
                _replaceNow = null;
            waiter = _renewNowWaiter;
            _renewNowWaiter = null;
        }
        if (failure is null)
            waiter?.TrySetResult();
        else
            waiter?.TrySetException(failure);
    }

    /// <summary>Makes the service look at the certificate now instead of at the next scheduled check.</summary>
    public void RequestCheck()
    {
        try
        {
            _wake.Release();
        }
        catch (SemaphoreFullException)
        {
            // A check is already requested.
        }
    }

    /// <summary>Runs before any hosted service starts (Kestrel included), so the first handshake gets the stored certificate.</summary>
    public Task StartingAsync(CancellationToken cancellationToken)
    {
        liveDomains.Changed += RequestCheck;
        return LoadStoredAsync(startup: true, liveDomains.Current, cancellationToken);
    }

    /// <summary>
    /// Serves the stored certificate if it is newer than the one being served: at startup, and after another
    /// instance renewed. Returns whether it did.
    /// </summary>
    private async Task<bool> LoadStoredAsync(bool startup, IReadOnlyList<string> domains, CancellationToken cancellationToken)
    {
        var key = issuer.CertificateKey(domains);
        byte[]? pfx;
        try
        {
            pfx = await store.ReadAsync(key, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (startup && e is not OperationCanceledException)
        {
            // Not "no certificate": ordering because the store had a hiccup would spend the CA's duplicate-certificate
            // limit. After startup, the error fails the check, which retries with backoff.
            Log.StoreUnreadable(logger, e);
            return false;
        }

        if (pfx is null && startup && Options.ImportLettuceEncryptFrom is not null)
            pfx = await ImportLettuceEncryptAsync(domains, key).ConfigureAwait(false);

        if (pfx is null)
        {
            if (startup)
                Log.NoStoredCertificate(logger);
            return false;
        }

        CertificateBundle certificate;
        try
        {
            certificate = CertificateFactory.FromPfx(pfx);
        }
        catch (Exception e)
        {
            Log.StoredCertificateUnreadable(logger, e); // corrupt: replaced by the next order
            return false;
        }

        var current = selector.Current;
        var ignored = !certificate.Covers(domains) ? "it covers other domains"
            : certificate.NotAfter <= time.GetUtcNow() ? "it has expired"
            : null;

        // NotBefore, not NotAfter: a newer certificate can expire sooner, after a switch to a shorter profile.
        if (ignored is null && (current.IsFallback || !current.Covers(domains) || certificate.NotBefore > current.NotBefore))
        {
            selector.Use(certificate);
            Log.LoadedCertificate(logger, string.Join(", ", certificate.DnsNames), certificate.NotAfter);
            return true;
        }

        if (startup && ignored is not null)
            Log.StoredCertificateIgnored(logger, ignored);
        certificate.Dispose();
        return false;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // HTTP-01 and TLS-ALPN-01 need Kestrel to be listening before the CA calls back.
        if (!await WaitForApplicationStartedAsync(stoppingToken).ConfigureAwait(false))
            return;

        var failures = 0;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                TimeSpan wait;
                try
                {
                    wait = await CheckAsync(stoppingToken).ConfigureAwait(false);
                    failures = 0;
                }
                catch (Exception e) when (!stoppingToken.IsCancellationRequested)
                {
                    SettleRenewNow(e);
                    failures++;
                    wait = RenewalPlanner.GetRetryDelay(failures, (e as AcmeException)?.RetryAfter);
                    Log.RenewalFailed(logger, e, failures, wait);
                }

                await SleepAsync(wait, stoppingToken).ConfigureAwait(false);
            }
        }
        finally
        {
            await ReleaseLockAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Issues or renews if due. Returns how long to wait before the next check.</summary>
    internal async Task<TimeSpan> CheckAsync(CancellationToken cancellationToken)
    {
        await TrySaveAsync().ConfigureAwait(false);
        var domains = liveDomains.Current;
        await LoadStoredAsync(startup: false, domains, cancellationToken).ConfigureAwait(false);
        SettleRenewNow(null); // another instance may have replaced it

        var current = selector.Current;
        string? replaces = null;
        var renewNow = _replaceNow == current.Leaf.Thumbprint;

        if (!current.IsFallback && current.Covers(domains))
            replaces = CertificateFactory.GetRenewalId(current.Leaf);

        if (replaces is not null && !renewNow)
        {
            var (window, retryAfter) = await GetRenewalWindowAsync(replaces, cancellationToken).ConfigureAwait(false);

            var now = time.GetUtcNow();
            var renewAt = RenewalPlanner.GetRenewalTime(current.NotBefore, current.NotAfter, window, Options.RenewBefore, _windowPosition);
            if (renewAt > now)
            {
                var wait = RenewalPlanner.GetWaitTime(now, renewAt, retryAfter);
                Log.RenewalScheduled(logger, renewAt, wait);
                if (_unsaved is not null)
                    return wait < UnsavedRetry ? wait : UnsavedRetry; // keep the lock until it's saved
                await ReleaseLockAsync().ConfigureAwait(false);
                return wait;
            }
        }

        if (_lock is null)
        {
            _lock = await renewalLock.TryAcquireAsync(issuer.CertificateKey(domains), cancellationToken).ConfigureAwait(false);
            if (_lock is null)
            {
                Log.RenewalLocked(logger, LockedRetry);
                return LockedRetry;
            }

            // The previous holder may have stored a certificate since we looked: check again before ordering.
            if (await LoadStoredAsync(startup: false, domains, cancellationToken).ConfigureAwait(false))
                return TimeSpan.Zero;
        }

        var started = time.GetTimestamp();
        var lost = (_lock as IAcmeLockHandle)?.Lost ?? CancellationToken.None;
        using var orderCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, lost);
        CertificateBundle issued;
        try
        {
            issued = await issuer.IssueAsync(domains, replaces, orderCancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (lost.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            // Another instance may hold the lock now: leave the order to it and pick up what it stores.
            metrics.RecordIssuance(success: false, time.GetElapsedTime(started));
            await ReleaseLockAsync().ConfigureAwait(false);
            return LockedRetry;
        }
        catch
        {
            metrics.RecordIssuance(success: false, time.GetElapsedTime(started));
            throw;
        }

        var duration = time.GetElapsedTime(started);
        metrics.RecordIssuance(success: true, duration);
        Log.Issued(logger, string.Join(", ", issued.DnsNames), issued.NotAfter, duration);

        // Save before serving, so a shutdown right after issuance can't lose the certificate and cost another
        // order (and rate limit) on the next start. A failing store must not keep it from being served, though.
        _unsaved = issued;
        _unsavedKey = issuer.CertificateKey(domains);
        await TrySaveAsync().ConfigureAwait(false);

        selector.Use(issued);
        _windowPosition = Random.Shared.NextDouble();
        SettleRenewNow(null);

        // Released before the certificate is stored, the lock would let another instance order one again.
        if (_unsaved is null)
            await ReleaseLockAsync().ConfigureAwait(false);
        return TimeSpan.Zero;
    }

    private async Task ReleaseLockAsync()
    {
        if (Interlocked.Exchange(ref _lock, null) is not { } held)
            return;
        try
        {
            await held.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception e)
        {
            // A lock that expires frees itself; one that doesn't is released when the process exits.
            Log.LockReleaseFailed(logger, e);
        }
    }

    /// <summary>Writes the last issued certificate to the store, if it isn't there yet.</summary>
    private async Task TrySaveAsync()
    {
        if (_unsaved is not { } certificate)
            return;

        try
        {
            // Not tied to shutdown: abandoning the write when the app stops is exactly what must not happen.
            // Bounded instead, so a hanging custom store can't block shutdown forever.
            using var timeout = new CancellationTokenSource(SaveTimeout, time);
            await store.WriteAsync(_unsavedKey!, CertificateFactory.ToPfx(certificate), timeout.Token)
                .ConfigureAwait(false);
            _unsaved = null;
        }
        catch (Exception e)
        {
            Log.StoreWriteFailed(logger, e);
        }
    }

    /// <summary>
    /// Copies a certificate LettuceEncrypt obtained for the same domains into the store, so moving over doesn't order
    /// one. Returns it as PKCS#12, or <see langword="null"/> if there is none.
    /// </summary>
    private async Task<byte[]?> ImportLettuceEncryptAsync(IReadOnlyList<string> domains, string key)
    {
        var from = LettuceEncryptImport.ResolveRoot(Options.ImportLettuceEncryptFrom!);
        byte[]? pfx;
        try
        {
            pfx = LettuceEncryptImport.FindCertificate(from, Options.LettuceEncryptPfxPassword, domains, time.GetUtcNow());
            if (pfx is null)
                return null;
        }
        catch (Exception e)
        {
            Log.LettuceEncryptImportFailed(logger, "certificate", from, e);
            return null;
        }

        // Serve it even if it can't be saved: the next start imports it again.
        try
        {
            using var timeout = new CancellationTokenSource(SaveTimeout, time);
            await store.WriteAsync(key, pfx, timeout.Token).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            Log.StoreWriteFailed(logger, e);
        }
        Log.LettuceEncryptImported(logger, "certificate", from);
        return pfx;
    }

    private async Task<(RenewalWindow? Window, TimeSpan? RetryAfter)> GetRenewalWindowAsync(
        string? certificateId, CancellationToken cancellationToken)
    {
        if (Options.RenewBefore is not null || certificateId is null)
            return (null, null);

        try
        {
            var client = await issuer.GetClientAsync(cancellationToken).ConfigureAwait(false);
            var info = await client.GetRenewalInfoAsync(certificateId, cancellationToken).ConfigureAwait(false);
            return (info?.Value.SuggestedWindow, info?.RetryAfter);
        }
        catch (Exception e) when (e is AcmeException or HttpRequestException)
        {
            // ARI is advisory: without it, fall back to renewing at one third of the lifetime.
            Log.RenewalInfoUnavailable(logger, e.Message);
            return (null, null);
        }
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

    private async Task SleepAsync(TimeSpan wait, CancellationToken stoppingToken)
    {
        if (wait <= TimeSpan.Zero)
            return;

        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var delay = Task.Delay(wait, time, cancel.Token);
        var wake = _wake.WaitAsync(cancel.Token);
        await Task.WhenAny(delay, wake).ConfigureAwait(false);
        await cancel.CancelAsync().ConfigureAwait(false);
    }

    public Task StartedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
