using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace KestrelAcme;

/// <summary>IP address identifiers (RFC 8738): certificates for an address instead of a name.</summary>
internal static class IpAddresses
{
    /// <summary>
    /// The canonical text of an IPv4 address in dotted-quad form, or an IPv6 address with or without brackets
    /// (RFC 5952: lower case, zeros compressed). False for anything else, including the short forms
    /// <see cref="IPAddress.TryParse(string, out IPAddress)"/> accepts, such as "1" for 0.0.0.1.
    /// </summary>
    public static bool TryNormalize(string text, out string canonical)
    {
        canonical = "";
        var bare = text.Length > 2 && text[0] == '[' && text[^1] == ']' ? text[1..^1] : text;
        if (!IPAddress.TryParse(bare, out var address) || bare.Contains('%'))
            return false;
        if (address.AddressFamily == AddressFamily.InterNetwork && bare.Count(c => c == '.') != 3)
            return false;
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && !bare.Contains(':'))
            return false;

        canonical = Canonical(address);
        return true;
    }

    public static bool Is(string name) => TryNormalize(name, out _);

    public static string Canonical(IPAddress address) =>
        (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();

    /// <summary>
    /// The address a TLS-ALPN-01 validation names in SNI (RFC 8738 §6): "4.3.2.1.in-addr.arpa" for 1.2.3.4, or the
    /// 32 reversed nibbles under "ip6.arpa". Null if <paramref name="serverName"/> is not such a name.
    /// </summary>
    public static string? FromReverseName(string serverName)
    {
        const string v4 = ".in-addr.arpa", v6 = ".ip6.arpa";
        if (serverName.EndsWith(v4, StringComparison.OrdinalIgnoreCase))
        {
            var octets = serverName[..^v4.Length].Split('.');
            if (octets.Length != 4 || !octets.All(o => byte.TryParse(o, NumberStyles.None, CultureInfo.InvariantCulture, out _)))
                return null;
            Array.Reverse(octets);
            return TryNormalize(string.Join('.', octets), out var address) ? address : null;
        }

        if (serverName.EndsWith(v6, StringComparison.OrdinalIgnoreCase))
        {
            var nibbles = serverName[..^v6.Length].Split('.');
            if (nibbles.Length != 32 || !nibbles.All(n => n.Length == 1 && char.IsAsciiHexDigit(n[0])))
                return null;
            Array.Reverse(nibbles);
            var hex = string.Concat(nibbles);
            var groups = Enumerable.Range(0, 8).Select(i => hex.Substring(i * 4, 4));
            return TryNormalize(string.Join(':', groups), out var address) ? address : null;
        }

        return null;
    }
}
