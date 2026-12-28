using System.Net;
using System.Net.Sockets;

namespace CorpSec.Shared.Training;

/// <summary>Verificação de pertinência de IP a um prefixo CIDR (IPv4/IPv6).</summary>
public static class NetworkGuard
{
    public static bool IsAllowed(IPAddress? remote, IEnumerable<string> cidrs)
    {
        if (remote is null) return false;
        if (remote.IsIPv4MappedToIPv6) remote = remote.MapToIPv4();
        return cidrs.Any(c => InCidr(remote, c));
    }

    public static bool InCidr(IPAddress address, string cidr)
    {
        var parts = cidr.Split('/', 2);
        if (!IPAddress.TryParse(parts[0], out var network)) return false;
        if (network.AddressFamily != address.AddressFamily) return false;

        var maxBits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = parts.Length == 2 && int.TryParse(parts[1], out var p) ? p : maxBits;
        if (prefix < 0 || prefix > maxBits) return false;

        var a = address.GetAddressBytes();
        var n = network.GetAddressBytes();
        var fullBytes = prefix / 8;
        for (var i = 0; i < fullBytes; i++)
            if (a[i] != n[i]) return false;

        var rem = prefix % 8;
        if (rem == 0) return true;
        var mask = (byte)(0xFF << (8 - rem));
        return (a[fullBytes] & mask) == (n[fullBytes] & mask);
    }
}
