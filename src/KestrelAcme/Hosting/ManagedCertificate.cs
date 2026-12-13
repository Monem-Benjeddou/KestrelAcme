using KestrelAcme.Certificates;
using KestrelAcme.Diagnostics;
using KestrelAcme.Protocol;
using KestrelAcme.Storage;
using Microsoft.Extensions.Logging;

namespace KestrelAcme.Hosting;

/// <summary>
/// One certificate and its renewal loop: loads it from the store, issues one if there is none, and renews it when the
/// CA's renewal window (or the configured margin) is reached.
/// </summary>
/// <remarks>
/// Instances sharing a store take turns through <see cref="IAcmeLock"/>: one orders, the others wait and pick up
/// the certificate it stores.
/// </remarks>
internal sealed class ManagedCertificate
{
    private static readonly TimeSpan SaveTimeout = TimeSpan.FromSeconds(30);

    private readonly AcmeRenewalService _owner;
    private readonly Func<IReadOnlyList<string>> _domains;
    private readonly SemaphoreSlim _wake = new(0, 1);
    private readonly CancellationTokenSource _stop = new();
    private Task _loop = Task.CompletedTask;

    // Picked once per certificate, so the moment inside the CA's window doesn't move every time we look.
    private double _windowPosition = Random.Shared.NextDouble();

    // An issued certificate the store failed to save, and its store key; saving is retried on every check.
    private CertificateBundle? _unsaved;
    private string? _unsavedKey;

    // Taken when an order is due and kept until one succeeds, through retries: other instances must neither order
    // the same certificate nor multiply failed attempts (and the CA's rate limits) while this one backs off.
    private IAsyncDisposable? _lock;

    // RenewNowAsync: the thumbprint of the certificate to replace regardless of its renewal window, and who waits.
    // FirstReady: who waits for the first certificate (on-demand handshakes).
    private readonly object _gate = new();
    private string? _replaceNow;
    private TaskCompletionSource? _renewNowWaiter;
    private TaskCompletionSource? _readyWaiter;

    public ManagedCertificate(string id, Func<IReadOnlyList<string>> domains, bool onDemand, AcmeRenewalService owner)
    {
        Id = id;
        _domains = domains;
        OnDemand = onDemand;
        _owner = owner;
    }

    /// <summary>The certificate's id in the <see cref="CertificateSelector"/>.</summary>
    public string Id { get; }

    /// <summary>Ordered during a handshake, through <see cref="IOnDemandCertificatePolicy"/>.</summary>
    public bool OnDemand { get; }

    /// <summary>Failed checks in a row.</summary>
    public int Failures { get; private set; }

    public IReadOnlyList<string> Domains => _domains();

    /// <summary>The certificate served under <see cref="Id"/>, or the placeholder.</summary>
    public CertificateBundle Current => Selector.Get(Id) ?? Selector.Placeholder;

    private CertificateSelector Selector => _owner.Selector;
    private AcmeCertificateIssuer Issuer => _owner.Issuer;
    private IAcmeStore Store => _owner.Store;
    private AcmeOptions Options => _owner.Options;
    private TimeProvider Time => _owner.Time;
    private ILogger Logger => _owner.Logger;

    /// <summary>Starts the renewal loop.</summary>
    public void Start(CancellationToken stoppingToken)
    {
        var linked = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, _stop.Token);
        _loop = Task.Run(() => RunAsync(linked.Token), CancellationToken.None).ContinueWith(_ => linked.Dispose(), TaskScheduler.Default);
    }

    /// <summary>Ends the renewal loop. Doesn't wait, so the loop can stop itself.</summary>
    public void Stop() => _stop.Cancel();

    /// <summary>Waits for the renewal loop to end, after <see cref="Stop"/> or shutdown.</summary>
    public Task Stopped => _loop;

    /// <summary>
    /// Completes once a certificate is served, or at once if the last check failed: a handshake should not wait out
    /// the backoff.
    /// </summary>
    public Task WaitForCertificateAsync(CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (!Current.IsFallback || Failures > 0)
                return Task.CompletedTask;
            _readyWaiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            return _readyWaiter.Task.WaitAsync(cancellationToken);
        }
    }

    private void SettleReady()
    {
        TaskCompletionSource? waiter;
        lock (_gate)
        {
            if (Current.IsFallback && Failures == 0)
                return;
            waiter = _readyWaiter;
            _readyWaiter = null;
        }
        waiter?.TrySetResult();
    }

    /// <summary>
    /// Orders a new certificate now, whatever the renewal window says. Completes once one other than
    /// <paramref name="toReplace"/> is served (from this instance or another one), or fails with the first failed attempt;
    /// attempts go on with backoff either way.
    /// </summary>
    public Task RenewNowAsync(CertificateBundle toReplace, CancellationToken cancellationToken)
    {
        TaskCompletionSource waiter;
        lock (_gate)
        {
            _replaceNow = toReplace.Leaf.Thumbprint;
            waiter = _renewNowWaiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        Log.RenewalRequested(Logger);
        RequestCheck();
        return waiter.Task.WaitAsync(cancellationToken);
    }

    /// <summary>Settles RenewNowAsync: done once the certificate it asked to replace is no longer served.</summary>
    private void SettleRenewNow(Exception? failure)
    {
        TaskCompletionSource? waiter;
        lock (_gate)
        {
            if (_replaceNow is null)
                return;
            if (failure is null && Current.Leaf.Thumbprint == _replaceNow)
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

    /// <summary>Makes the loop look at the certificate now instead of at the next scheduled check.</summary>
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

    /// <summary>
    /// Serves the stored certificate if it is newer than the one being served: at startup, and after another
    /// instance renewed. Returns whether it did.
    /// </summary>
    public async Task<bool> LoadStoredAsync(bool startup, IReadOnlyList<string> domains, CancellationToken cancellationToken)
    {
        var key = Issuer.CertificateKey(domains);
        byte[]? pfx;
        try
        {
            pfx = await Store.ReadAsync(key, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (startup && e is not OperationCanceledException)
        {
            // Not "no certificate": ordering because the store had a hiccup would spend the CA's duplicate-certificate
            // limit. After startup, the error fails the check, which retries with backoff.
            Log.StoreUnreadable(Logger, e);
            return false;
        }

        if (pfx is null && startup && Options.ImportLettuceEncryptFrom is not null)
            pfx = await ImportLettuceEncryptAsync(domains, key).ConfigureAwait(false);

        if (pfx is null)
        {
            if (startup)
                Log.NoStoredCertificate(Logger);
            return false;
        }

        CertificateBundle certificate;
        try
        {
            certificate = CertificateFactory.FromPfx(pfx);
        }
        catch (Exception e)
        {
            Log.StoredCertificateUnreadable(Logger, e); // corrupt: replaced by the next order
            return false;
        }

        var current = Current;
        var ignored = !certificate.Covers(domains) ? "it covers other domains"
            : certificate.NotAfter <= Time.GetUtcNow() ? "it has expired"
            : null;

        // NotBefore, not NotAfter: a newer certificate can expire sooner, after a switch to a shorter profile.
        if (ignored is null && (current.IsFallback || !current.Covers(domains) || certificate.NotBefore > current.NotBefore))
        {
            Selector.Use(Id, certificate);
            Log.LoadedCertificate(Logger, string.Join(", ", certificate.DnsNames), certificate.NotAfter);
            return true;
        }

        if (startup && ignored is not null)
            Log.StoredCertificateIgnored(Logger, ignored);
        certificate.Dispose();
        return false;
    }

    private async Task RunAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                TimeSpan wait;
                try
                {
                    wait = await CheckAsync(stoppingToken).ConfigureAwait(false);
                    Failures = 0;
                }
                catch (Exception e) when (!stoppingToken.IsCancellationRequested)
                {
                    Failures++;
                    SettleRenewNow(e);
                    SettleReady();
                    wait = RenewalPlanner.GetRetryDelay(Failures, (e as AcmeException)?.RetryAfter);
                    Log.RenewalFailed(Logger, e, Failures, wait);
                }

                await SleepAsync(wait, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Shutdown, or the certificate was dropped.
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
        var domains = Domains;
        if (domains.Count == 0)
            return Timeout.InfiniteTimeSpan;

        await LoadStoredAsync(startup: false, domains, cancellationToken).ConfigureAwait(false);
        SettleRenewNow(null); // another instance may have replaced it
        SettleReady();

        var current = Current;
        string? replaces = null;
        var renewNow = _replaceNow == current.Leaf.Thumbprint;

        if (!current.IsFallback && current.Covers(domains))
            replaces = CertificateFactory.GetRenewalId(current.Leaf);

        if (replaces is not null && !renewNow)
        {
            var (window, retryAfter) = await GetRenewalWindowAsync(replaces, cancellationToken).ConfigureAwait(false);

            var now = Time.GetUtcNow();
            var renewAt = RenewalPlanner.GetRenewalTime(current.NotBefore, current.NotAfter, window, Options.RenewBefore, _windowPosition);
            if (renewAt > now)
            {
                var wait = RenewalPlanner.GetWaitTime(now, renewAt, retryAfter);
                Log.RenewalScheduled(Logger, renewAt, wait);
                if (_unsaved is not null)
                    return wait < AcmeRenewalService.UnsavedRetry ? wait : AcmeRenewalService.UnsavedRetry; // keep the lock until it's saved
                await ReleaseLockAsync().ConfigureAwait(false);
                return wait;
            }
        }

        // A name the policy no longer allows isn't renewed: its owner may have left, and its orders would fail.
        if (OnDemand && !current.IsFallback && !await _owner.IsAllowedOnDemandAsync(Id, cancellationToken).ConfigureAwait(false))
        {
            _owner.Drop(this);
            return Timeout.InfiniteTimeSpan;
        }

        if (_lock is null)
        {
            _lock = await _owner.Lock.TryAcquireAsync(Issuer.CertificateKey(domains), cancellationToken).ConfigureAwait(false);
            if (_lock is null)
            {
                Log.RenewalLocked(Logger, AcmeRenewalService.LockedRetry);
                return AcmeRenewalService.LockedRetry;
            }

            // The previous holder may have stored a certificate since we looked: check again before ordering.
            if (await LoadStoredAsync(startup: false, domains, cancellationToken).ConfigureAwait(false))
                return TimeSpan.Zero;
        }

        var started = Time.GetTimestamp();
        var lost = (_lock as IAcmeLockHandle)?.Lost ?? CancellationToken.None;
        using var orderCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, lost);
        CertificateBundle issued;
        try
        {
            issued = await Issuer.IssueAsync(domains, replaces, orderCancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (lost.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            // Another instance may hold the lock now: leave the order to it and pick up what it stores.
            _owner.Metrics.RecordIssuance(success: false, Time.GetElapsedTime(started));
            await ReleaseLockAsync().ConfigureAwait(false);
            return AcmeRenewalService.LockedRetry;
        }
        catch
        {
            _owner.Metrics.RecordIssuance(success: false, Time.GetElapsedTime(started));
            throw;
        }

        var duration = Time.GetElapsedTime(started);
        _owner.Metrics.RecordIssuance(success: true, duration);
        Log.Issued(Logger, string.Join(", ", issued.DnsNames), issued.NotAfter, duration);

        // Save before serving, so a shutdown right after issuance can't lose the certificate and cost another
        // order (and rate limit) on the next start. A failing store must not keep it from being served, though.
        _unsaved = issued;
        _unsavedKey = Issuer.CertificateKey(domains);
        await TrySaveAsync().ConfigureAwait(false);

        Selector.Use(Id, issued);
        _windowPosition = Random.Shared.NextDouble();
        SettleRenewNow(null);
        Failures = 0;
        SettleReady();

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
            Log.LockReleaseFailed(Logger, e);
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
            using var timeout = new CancellationTokenSource(SaveTimeout, Time);
            await Store.WriteAsync(_unsavedKey!, CertificateFactory.ToPfx(certificate), timeout.Token)
                .ConfigureAwait(false);
            _unsaved = null;
        }
        catch (Exception e)
        {
            Log.StoreWriteFailed(Logger, e);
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
            pfx = LettuceEncryptImport.FindCertificate(from, Options.LettuceEncryptPfxPassword, domains, Time.GetUtcNow());
            if (pfx is null)
                return null;
        }
        catch (Exception e)
        {
            Log.LettuceEncryptImportFailed(Logger, "certificate", from, e);
            return null;
        }

        // Serve it even if it can't be saved: the next start imports it again.
        try
        {
            using var timeout = new CancellationTokenSource(SaveTimeout, Time);
            await Store.WriteAsync(key, pfx, timeout.Token).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            Log.StoreWriteFailed(Logger, e);
        }
        Log.LettuceEncryptImported(Logger, "certificate", from);
        return pfx;
    }

    private async Task<(RenewalWindow? Window, TimeSpan? RetryAfter)> GetRenewalWindowAsync(
        string? certificateId, CancellationToken cancellationToken)
    {
        if (Options.RenewBefore is not null || certificateId is null)
            return (null, null);

        try
        {
            var client = await Issuer.GetClientAsync(cancellationToken).ConfigureAwait(false);
            var info = await client.GetRenewalInfoAsync(certificateId, cancellationToken).ConfigureAwait(false);
            return (info?.Value.SuggestedWindow, info?.RetryAfter);
        }
        catch (Exception e) when (e is AcmeException or HttpRequestException)
        {
            // ARI is advisory: without it, fall back to renewing at one third of the lifetime.
            Log.RenewalInfoUnavailable(Logger, e.Message);
            return (null, null);
        }
    }

    private async Task SleepAsync(TimeSpan wait, CancellationToken stoppingToken)
    {
        if (wait == TimeSpan.Zero)
            return;

        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var delay = Task.Delay(wait, Time, cancel.Token);
        var wake = _wake.WaitAsync(cancel.Token);
        await Task.WhenAny(delay, wake).ConfigureAwait(false);
        await cancel.CancelAsync().ConfigureAwait(false);
    }
}
