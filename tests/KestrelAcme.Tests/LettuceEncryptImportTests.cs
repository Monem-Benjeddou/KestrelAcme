using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using KestrelAcme.Certificates;
using KestrelAcme.Protocol;
using KestrelAcme.Storage;

namespace KestrelAcme.Tests;

public sealed class LettuceEncryptImportTests : IDisposable
{
    private static readonly Uri Directory = new("https://acme.example/directory");
    private readonly string _root = System.IO.Directory.CreateTempSubdirectory("kestrelacme-lettuce-").FullName;

    [Fact]
    public void Account_key_is_read_from_lettuceencrypts_json()
    {
        using var original = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        WriteAccount(original.ExportPkcs8PrivateKey());

        var pem = LettuceEncryptImport.FindAccountKeyPem(_root, Directory);

        using var imported = AccountKey.FromPem(pem!);
        using var expected = AccountKey.FromPem(original.ExportPkcs8PrivateKeyPem());
        Assert.Equal(expected.Thumbprint, imported.Thumbprint);
    }

    [Fact]
    public void Rsa_account_key_is_refused_so_a_new_account_is_made()
    {
        using var rsa = RSA.Create(2048);
        WriteAccount(rsa.ExportPkcs8PrivateKey());

        Assert.ThrowsAny<CryptographicException>(() => LettuceEncryptImport.FindAccountKeyPem(_root, Directory));
    }

    [Fact]
    public void No_account_folder_means_nothing_to_import()
    {
        Assert.Null(LettuceEncryptImport.FindAccountKeyPem(_root, Directory));
    }

    [Fact]
    public void Certificate_for_the_same_domains_is_imported_in_any_order()
    {
        var now = DateTimeOffset.UtcNow;
        WriteCertificate(["a.lettuce.example", "b.lettuce.example"], now, "secret");

        var pfx = LettuceEncryptImport.FindCertificate(_root, "secret", ["b.lettuce.example", "a.lettuce.example"], now);

        using var bundle = CertificateFactory.FromPfx(pfx!);
        Assert.Equal(["a.lettuce.example", "b.lettuce.example"], bundle.DnsNames);
        Assert.True(bundle.Leaf.HasPrivateKey);
    }

    [Fact]
    public void Certificate_for_other_domains_or_expired_is_not_imported()
    {
        var now = DateTimeOffset.UtcNow;
        WriteCertificate(["a.lettuce.example"], now, password: null);

        Assert.Null(LettuceEncryptImport.FindCertificate(_root, null, ["a.lettuce.example", "b.lettuce.example"], now));
        Assert.Null(LettuceEncryptImport.FindCertificate(_root, null, ["a.lettuce.example"], now.AddDays(30)));
    }

    [Fact]
    public void Wrong_pfx_password_is_reported()
    {
        WriteCertificate(["a.lettuce.example"], DateTimeOffset.UtcNow, "secret");

        Assert.ThrowsAny<CryptographicException>(() =>
            LettuceEncryptImport.FindCertificate(_root, "wrong", ["a.lettuce.example"], DateTimeOffset.UtcNow));
    }

    // As LettuceEncrypt's FileSystemAccountStore writes it.
    private void WriteAccount(byte[] pkcs8)
    {
        var folder = System.IO.Directory.CreateDirectory(Path.Combine(_root, "accounts", "acme.example", "directory"));
        File.WriteAllText(Path.Combine(folder.FullName, "1.json"),
            JsonSerializer.Serialize(new { id = 1, emailAddresses = new[] { "ops@example.com" }, privateKey = pkcs8 }));
    }

    // As LettuceEncrypt's FileSystemCertificateRepository writes it: the leaf alone, named by thumbprint.
    private void WriteCertificate(IReadOnlyList<string> domains, DateTimeOffset now, string? password)
    {
        using var bundle = CertificateFactory.CreateFallback(domains, now);
        var folder = System.IO.Directory.CreateDirectory(Path.Combine(_root, "certs"));
        File.WriteAllBytes(Path.Combine(folder.FullName, bundle.Leaf.Thumbprint + ".pfx"), bundle.Leaf.Export(X509ContentType.Pfx, password));
    }

    public void Dispose() => System.IO.Directory.Delete(_root, recursive: true);
}
