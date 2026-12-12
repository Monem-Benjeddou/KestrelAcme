using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using KestrelAcme.Certificates;

namespace KestrelAcme.Storage;

/// <summary>
/// Reads what LettuceEncrypt left behind: its account key and its certificates. It saved certificates in the current
/// user's certificate store (read on Linux and Windows), and also as <c>certs/&lt;thumbprint&gt;.pfx</c> with <c>PersistDataToDirectory</c>; its
/// account as <c>accounts/&lt;CA host&gt;/&lt;path&gt;/&lt;id&gt;.json</c>, whose <c>privateKey</c> is PKCS#8 DER.
/// </summary>
internal static class LettuceEncryptImport
{
    public static string ResolveRoot(string path) => Path.GetFullPath(path, AppContext.BaseDirectory);

    /// <summary>The account key LettuceEncrypt used with <paramref name="directory"/>, as PEM, or <see langword="null"/>.</summary>
    public static string? FindAccountKeyPem(string root, Uri directory)
    {
        var folder = Path.Combine(root, "accounts", directory.Authority, directory.LocalPath.TrimStart('/'));
        if (!Directory.Exists(folder))
            return null;

        foreach (var file in Directory.GetFiles(folder, "*.json").Order(StringComparer.Ordinal))
        {
            using var json = JsonDocument.Parse(File.ReadAllBytes(file));
            if (!json.RootElement.TryGetProperty("privateKey", out var der) || der.ValueKind != JsonValueKind.String)
                continue;

            using var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(der.GetBytesFromBase64(), out _); // throws for an RSA account key
            return key.ExportPkcs8PrivateKeyPem();
        }
        return null;
    }

    /// <summary>
    /// The valid certificate for exactly <paramref name="domains"/> that expires last, with its intermediates, as
    /// PKCS#12; or <see langword="null"/> if there is none.
    /// </summary>
    public static byte[]? FindCertificate(string root, string? pfxPassword, IReadOnlyCollection<string> domains, DateTimeOffset now)
    {
        var candidates = new List<X509Certificate2>();
        try
        {
            var certs = Path.Combine(root, "certs");
            if (Directory.Exists(certs))
            {
                foreach (var file in Directory.GetFiles(certs, "*.pfx"))
                    candidates.Add(LoadPfx(file, pfxPassword)); // a wrong password throws: worth reporting
            }

            // Not on macOS: the store is the login keychain, whose access prompt would hang startup with nobody to answer.
            if (!OperatingSystem.IsMacOS())
            {
                try
                {
                    using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
                    store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                    candidates.AddRange(store.Certificates);
                }
                catch (CryptographicException)
                {
                    // This user has no certificate store, so LettuceEncrypt saved nothing there.
                }
            }

            var wanted = new HashSet<string>(domains, StringComparer.OrdinalIgnoreCase);
            var best = candidates
                .Where(c => c.HasPrivateKey && c.NotAfter.ToUniversalTime() > now.UtcDateTime
                    && wanted.SetEquals(CertificateFactory.GetDnsNames(c)))
                .MaxBy(c => c.NotAfter);
            if (best is null)
                return null;

            // LettuceEncrypt kept the leaf alone; the intermediates come from the chain (downloaded if need be).
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.Build(best);
            var bundle = new X509Certificate2Collection(best);
            foreach (var element in chain.ChainElements.Skip(1))
            {
                if (element.Certificate.SubjectName.RawData.AsSpan().SequenceEqual(element.Certificate.IssuerName.RawData))
                    break; // the root: clients have it
                bundle.Add(element.Certificate);
            }
            return bundle.Export(X509ContentType.Pkcs12);
        }
        finally
        {
            foreach (var certificate in candidates)
                certificate.Dispose();
        }
    }

    private static X509Certificate2 LoadPfx(string path, string? password) =>
#if NET9_0_OR_GREATER
        X509CertificateLoader.LoadPkcs12FromFile(path, password, X509KeyStorageFlags.Exportable);
#else
        new(path, password, X509KeyStorageFlags.Exportable);
#endif
}
