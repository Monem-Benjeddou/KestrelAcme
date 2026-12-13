using System.Security.Cryptography.X509Certificates;
using KestrelAcme.Certificates;
using Microsoft.Extensions.Options;

namespace KestrelAcme.Hosting;

/// <summary>
/// Holds the certificates Kestrel serves and picks one per handshake by its server name. Swapping one takes effect on
/// the next handshake.
/// </summary>
internal sealed class CertificateSelector
{
    /// <summary>The id of the certificate for all of <see cref="AcmeOptions.Domains"/>, when they share one.</summary>
    public const string DefaultId = "";

    private readonly TimeProvider _time;
    private readonly object _gate = new();

    // Copy-on-write, so handshakes read without locking.
    private volatile Snapshot _snapshot = new([]);

    public CertificateSelector(IOptions<AcmeOptions> options, TimeProvider time)
    {
        _time = time;
        var domains = options.Value.Domains;
        Placeholder = options.Value.GetFallbackCertificate() is { } fallback
            ? new CertificateBundle(fallback, [], isFallback: true)
            : CertificateFactory.CreateFallback(domains.Count > 0 ? domains.ToList() : ["localhost"], time.GetUtcNow());
    }

    /// <summary>
    /// The self-signed certificate served until a real one exists. It is also set as Kestrel's default HTTPS
    /// certificate, which is how endpoints that configured their own certificate are told apart.
    /// </summary>
    public CertificateBundle Placeholder { get; }

    /// <summary>The first certificate served, for handshakes whose name none covers; the placeholder if there is none.</summary>
    public CertificateBundle Current => _snapshot.Entries is [var first, ..] ? first.Certificate : Placeholder;

    /// <summary>Every certificate served.</summary>
    public IEnumerable<CertificateBundle> All => _snapshot.Entries.Select(e => e.Certificate);

    /// <summary>Raised after a new certificate started being served.</summary>
    public event Action<CertificateBundle>? Changed;

    /// <summary>The certificate with this id, if one is served.</summary>
    public CertificateBundle? Get(string id) => _snapshot.Entries.FirstOrDefault(e => e.Id == id)?.Certificate;

    /// <summary>The certificate covering <paramref name="serverName"/>, or null.</summary>
    public CertificateBundle? Find(string? serverName)
    {
        if (string.IsNullOrEmpty(serverName))
            return null;
        var names = _snapshot.Names;
        if (names.TryGetValue(serverName, out var certificate))
            return certificate;

        // "*.example.com" covers exactly one label: "a.example.com", not "a.b.example.com".
        var dot = serverName.IndexOf('.');
        return dot > 0 && names.TryGetValue("*" + serverName[dot..], out certificate) ? certificate : null;
    }

    /// <summary>What a handshake for <paramref name="serverName"/> gets.</summary>
    public CertificateBundle Select(string? serverName) => Find(serverName) ?? Current;

    /// <summary>Serves <paramref name="certificate"/> as the default certificate.</summary>
    public void Use(CertificateBundle certificate) => Use(DefaultId, certificate);

    /// <summary>Serves <paramref name="certificate"/> under <paramref name="id"/> from the next handshake on, and retires the one it replaces.</summary>
    public void Use(string id, CertificateBundle certificate)
    {
        CertificateBundle? previous;
        lock (_gate)
        {
            var entries = _snapshot.Entries.ToList();
            var index = entries.FindIndex(e => e.Id == id);
            previous = index >= 0 ? entries[index].Certificate : null;
            if (ReferenceEquals(previous, certificate))
                return;
            if (index >= 0)
                entries[index] = new Entry(id, certificate);
            else
                entries.Add(new Entry(id, certificate));
            _snapshot = new Snapshot(entries);
        }
        previous?.Retire(_time);
        Changed?.Invoke(certificate);
    }

    /// <summary>Stops serving the certificate with this id.</summary>
    public void Remove(string id)
    {
        CertificateBundle? removed;
        lock (_gate)
        {
            removed = Get(id);
            if (removed is null)
                return;
            _snapshot = new Snapshot(_snapshot.Entries.Where(e => e.Id != id).ToList());
        }
        removed.Retire(_time);
    }

    public bool IsPlaceholder(X509Certificate? certificate) =>
        certificate is not null && certificate.GetCertHashString() == Placeholder.Leaf.GetCertHashString();

    private sealed record Entry(string Id, CertificateBundle Certificate);

    private sealed class Snapshot
    {
        public Snapshot(IReadOnlyList<Entry> entries)
        {
            Entries = entries;
            foreach (var entry in entries)
                foreach (var name in entry.Certificate.DnsNames)
                    Names.TryAdd(name, entry.Certificate); // the first certificate with a name wins
        }

        public IReadOnlyList<Entry> Entries { get; }

        public Dictionary<string, CertificateBundle> Names { get; } = new(StringComparer.OrdinalIgnoreCase);
    }
}
