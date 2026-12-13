using System.Collections.Concurrent;
using System.Text;
using KestrelAcme.Certificates;
using KestrelAcme.Protocol;
using KestrelAcme.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace KestrelAcme.Hosting;

/// <summary>
/// The challenge responses currently being served, while an order is in progress. When instances coordinate, the
/// ordering one also publishes its answers to the store, so another instance behind the same load balancer can answer
/// when the certificate authority reaches it.
/// </summary>
internal sealed class ChallengeResponder(
    IAcmeStore store,
    IAcmeLock acmeLock,
    AcmeDomains domains,
    IServiceProvider services,
    IOptions<AcmeOptions> options,
    TimeProvider time,
    ILogger<ChallengeResponder> logger)
{
    public const string AcmeTlsProtocol = "acme-tls/1";
    public const string Http01PathPrefix = "/.well-known/acme-challenge/";

    /// <summary>
    /// How long the ordering instance waits between publishing its answers and letting the CA check them. Longer than
    /// <see cref="MinRefreshInterval"/>, so an instance whose copy predates the publication reads it again in time.
    /// </summary>
    internal static readonly TimeSpan PublishDelay = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Instances read the published answers at most this often, however many requests come in: anyone can ask for a
    /// made-up token, and those requests must not turn into a stream of store (or Kubernetes API) reads.
    /// </summary>
    internal static readonly TimeSpan MinRefreshInterval = TimeSpan.FromSeconds(1);

    private static readonly TimeSpan RefreshTimeout = TimeSpan.FromSeconds(10);

    /// <summary>A copy of the published answers older than this is read again even on a hit, so removed answers drop out.</summary>
    internal static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(1);

    private readonly ConcurrentDictionary<string, string> _http01 = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, CertificateBundle> _tlsAlpn01 = new(StringComparer.OrdinalIgnoreCase);

    // One copy of the published answers per domain, created only for domains this app may certify.
    private readonly ConcurrentDictionary<string, PublishedAnswers> _published = new(StringComparer.Ordinal);
    // Resolved on first use, not here: Kestrel's options build this class, and a policy depending on anything that
    // needs the server (YARP's routes, AcmeCertificates) would otherwise wait on those options forever.
    private readonly Lazy<IOnDemandCertificatePolicy?> _onDemand = new(() => services.GetServices<IOnDemandCertificatePolicy>().LastOrDefault());
    private readonly IAcmeStore _store = store;
    private readonly TimeProvider _time = time;
    private readonly ILogger _logger = logger;

    /// <summary>
    /// Whether answers go through the store. Not with a custom store that has no lock: those instances don't
    /// coordinate, and the store is left as it was before multi-instance support.
    /// </summary>
    public bool Shares { get; } = acmeLock is not UncoordinatedAcmeLock;

    public void AddHttp01(string token, string keyAuthorization) => _http01[token] = keyAuthorization;

    public void RemoveHttp01(string token) => _http01.TryRemove(token, out _);

    public bool TryGetHttp01(string token, out string keyAuthorization) =>
        _http01.TryGetValue(token, out keyAuthorization!);

    public void AddTlsAlpn01(string domain, CertificateBundle certificate) => _tlsAlpn01[domain] = certificate;

    public bool RemoveTlsAlpn01(string domain, out CertificateBundle certificate) =>
        _tlsAlpn01.TryRemove(domain, out certificate!);

    public bool TryGetTlsAlpn01(string? domain, out CertificateBundle certificate)
    {
        certificate = null!;
        return domain is not null && _tlsAlpn01.TryGetValue(domain, out certificate!);
    }

    /// <summary>One key per domain: every instance that may be asked to validate it reads the same one.</summary>
    public string PublishedKey(string domain) =>
        $"challenges/{AcmeCertificateIssuer.StoreName(options.Value.DirectoryUri)}/{AcmeCertificateIssuer.FileName(domain)}.txt";

    /// <summary>Publishes an order's HTTP-01 tokens and TLS-ALPN-01 domains with their key authorizations, one key per domain.</summary>
    public async Task PublishAsync(IReadOnlyCollection<SharedAnswer> answers, CancellationToken cancellationToken)
    {
        foreach (var group in answers.GroupBy(a => a.Domain))
        {
            var text = new StringBuilder();
            foreach (var answer in group)
                text.Append(answer.Type).Append(' ').Append(answer.Id).Append(' ').Append(answer.KeyAuthorization).Append('\n');
            try
            {
                await _store.WriteAsync(PublishedKey(group.Key), Encoding.ASCII.GetBytes(text.ToString()), cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                Log.ChallengeShareFailed(_logger, e); // this instance still answers from memory
            }
        }
    }

    public async Task UnpublishAsync(IEnumerable<string> domainsToRemove)
    {
        foreach (var domain in domainsToRemove)
            await _store.DeleteAsync(PublishedKey(domain), CancellationToken.None).ConfigureAwait(false);
    }

    /// <summary>The answer for an HTTP-01 token on <paramref name="host"/>: this instance's, or one another instance published.</summary>
    public async Task<string?> FindHttp01Async(string host, string token, CancellationToken cancellationToken)
    {
        if (TryGetHttp01(token, out var keyAuthorization))
            return keyAuthorization;
        return IsToken(token) && await PublishedForAsync(host, cancellationToken).ConfigureAwait(false) is { } published
            ? await published.FindAsync($"{AcmeChallenge.Http01} {token}", cancellationToken).ConfigureAwait(false)
            : null;
    }

    /// <summary>
    /// The TLS-ALPN-01 certificate for an answer another instance published, or null. Shared between connections;
    /// it stays valid for the handshake because retirement waits <see cref="CertificateBundle.RetirementDelay"/>.
    /// </summary>
    public async Task<CertificateBundle?> LoadSharedTlsAlpn01Async(string domain, CancellationToken cancellationToken)
    {
        if (await PublishedForAsync(domain, cancellationToken).ConfigureAwait(false) is not { } published)
            return null;
        domain = domain.ToLowerInvariant();
        var keyAuthorization = await published.FindAsync($"{AcmeChallenge.TlsAlpn01} {domain}", cancellationToken).ConfigureAwait(false);
        return keyAuthorization is null ? null : published.GetTlsAlpn01Certificate(domain, keyAuthorization);
    }

    /// <summary>
    /// The published answers for <paramref name="host"/>, if instances share them and the host is one this app may
    /// certify: anyone can send any Host header or server name, and those must not each become store reads.
    /// </summary>
    private async ValueTask<PublishedAnswers?> PublishedForAsync(string host, CancellationToken cancellationToken)
    {
        if (!Shares || !IsHostName(host))
            return null;
        host = IpAddresses.TryNormalize(host, out var address) ? address : host.ToLowerInvariant();
        if (_published.TryGetValue(host, out var published))
            return published;

        var known = domains.Current.Contains(host, StringComparer.Ordinal)
            || (_onDemand.Value is not null && await IsAllowedAsync(host, cancellationToken).ConfigureAwait(false));
        return known ? _published.GetOrAdd(host, h => new PublishedAnswers(this, PublishedKey(h))) : null;
    }

    private async ValueTask<bool> IsAllowedAsync(string host, CancellationToken cancellationToken)
    {
        try
        {
            return await _onDemand.Value!.IsAllowedAsync(host, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.OnDemandPolicyFailed(_logger, host, e);
            return false;
        }
    }

    /// <summary>
    /// This instance's copy of one domain's published answers. On a miss, the store is read again if the last read
    /// started at least <see cref="MinRefreshInterval"/> ago; concurrent misses share one read.
    /// </summary>
    private sealed class PublishedAnswers(ChallengeResponder owner, string key)
    {
        private readonly object _gate = new();
        private volatile Dictionary<string, string> _answers = [];
        private long _refreshedAt;

        // A completed task, not null, marks "no read running": a read that completes synchronously would otherwise
        // clear the field before it is set, and block every later read.
        private Task _refreshing = Task.CompletedTask;

        // Built once per published answer, not per connection: generating a key per connection would let anyone
        // offering acme-tls/1 burn CPU. Entries are retired when the answer disappears from the published copy.
        private readonly ConcurrentDictionary<string, CertificateBundle> _tlsAlpn01 = new(StringComparer.Ordinal);

        public async Task<string?> FindAsync(string id, CancellationToken cancellationToken)
        {
            var time = owner._time;
            if (_answers.TryGetValue(id, out var keyAuthorization) && time.GetElapsedTime(_refreshedAt) < MaxAge)
                return keyAuthorization;

            Task refresh;
            lock (_gate)
            {
                if (_refreshing.IsCompleted && time.GetElapsedTime(_refreshedAt) >= MinRefreshInterval)
                {
                    _refreshedAt = time.GetTimestamp();
                    _refreshing = RefreshAsync();
                }
                refresh = _refreshing;
            }

            await refresh.WaitAsync(cancellationToken).ConfigureAwait(false);
            return _answers.GetValueOrDefault(id);
        }

        public CertificateBundle GetTlsAlpn01Certificate(string domain, string keyAuthorization)
        {
            if (_tlsAlpn01.TryGetValue(keyAuthorization, out var existing))
                return existing;
            var built = CertificateFactory.CreateTlsAlpnChallenge(domain, keyAuthorization, owner._time.GetUtcNow());
            if (_tlsAlpn01.TryAdd(keyAuthorization, built))
                return built;
            built.Dispose();
            return _tlsAlpn01[keyAuthorization];
        }

        private async Task RefreshAsync()
        {
            try
            {
                // Not tied to the request that triggered it: others may be waiting on the same read.
                using var timeout = new CancellationTokenSource(RefreshTimeout, owner._time);
                var value = await owner._store.ReadAsync(key, timeout.Token).ConfigureAwait(false);

                var answers = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (var line in Encoding.ASCII.GetString(value ?? []).Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    var parts = line.Split(' ');
                    if (parts.Length == 3)
                        answers[$"{parts[0]} {parts[1]}"] = parts[2];
                }
                _answers = answers;

                // Answers that are gone take their certificates with them.
                foreach (var (keyAuthorization, _) in _tlsAlpn01)
                    if (!answers.ContainsValue(keyAuthorization) && _tlsAlpn01.TryRemove(keyAuthorization, out var removed))
                        removed.Retire(owner._time);
            }
            catch (Exception e)
            {
                Log.ChallengeLookupFailed(owner._logger, key, e);
            }
        }
    }

    /// <summary>A challenge token: base64url, at least 128 bits (RFC 8555 §8.3). Anything else is never looked up.</summary>
    internal static bool IsToken(string token) =>
        token.Length is >= 22 and <= 128 && token.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    /// <summary>An ASCII host name, as sent in SNI, or an IP address. Anything else is never looked up.</summary>
    internal static bool IsHostName(string name) =>
        IpAddresses.Is(name) ||
        (name.Length is > 0 and <= 253 && name[0] != '.' && !name.Contains("..", StringComparison.Ordinal)
        && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.'));
}

/// <summary>
/// An answer another instance may have to give for <paramref name="Domain"/>: an HTTP-01 token or a TLS-ALPN-01 domain
/// (<paramref name="Id"/>), and its key authorization.
/// </summary>
internal sealed record SharedAnswer(string Type, string Domain, string Id, string KeyAuthorization);
