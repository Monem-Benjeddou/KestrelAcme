using KestrelAcme.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace KestrelAcme.Hosting;

/// <summary>
/// The domains to certify. Unlike the other options, they follow configuration reloads, so a domain can be added or
/// removed without a restart.
/// </summary>
/// <remarks>
/// Not <see cref="IOptionsMonitor{TOptions}"/>: it validates inside the reload callback and throws there when the new
/// configuration is invalid, which takes the app down. Here an invalid reload is logged and the domains are kept.
/// </remarks>
internal sealed class AcmeDomains : IDisposable
{
    private readonly IOptionsFactory<AcmeOptions>? _factory;
    private readonly ILogger? _logger;
    private readonly List<IDisposable> _subscriptions = [];
    private volatile IReadOnlyList<string> _current;

    public AcmeDomains(
        IOptions<AcmeOptions> options,
        IOptionsFactory<AcmeOptions> factory,
        IEnumerable<IOptionsChangeTokenSource<AcmeOptions>> sources,
        ILogger<AcmeDomains> logger)
        : this(options)
    {
        _factory = factory;
        _logger = logger;
        foreach (var source in sources.Where(s => s.Name == Microsoft.Extensions.Options.Options.DefaultName))
            _subscriptions.Add(ChangeToken.OnChange(source.GetChangeToken, Reload));
    }

    /// <summary>Fixed domains, for tests.</summary>
    internal AcmeDomains(IOptions<AcmeOptions> options) => _current = options.Value.Domains.ToArray();

    /// <summary>The domains now. Read once per check or order, so one order never mixes two lists.</summary>
    public IReadOnlyList<string> Current => _current;

    /// <summary>Raised after <see cref="Current"/> changed.</summary>
    public event Action? Changed;

    internal void Reload()
    {
        IReadOnlyList<string> domains;
        try
        {
            domains = _factory!.Create(Microsoft.Extensions.Options.Options.DefaultName).Domains.ToArray();
        }
        catch (OptionsValidationException e)
        {
            Log.ReloadRejected(_logger!, string.Join(" ", e.Failures));
            return;
        }

        if (domains.SequenceEqual(_current, StringComparer.Ordinal))
            return;

        _current = domains;
        Log.DomainsChanged(_logger!, string.Join(", ", domains));
        Changed?.Invoke();
    }

    public void Dispose()
    {
        foreach (var subscription in _subscriptions)
            subscription.Dispose();
    }
}
