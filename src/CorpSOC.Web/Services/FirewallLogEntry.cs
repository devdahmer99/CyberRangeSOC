using System.Globalization;

namespace CorpSOC.Web.Services;

public sealed record FirewallLogEntry
{
    public required DateTime Timestamp { get; init; }
    public required string Action { get; init; }       // ALLOW | DROP
    public required string Protocol { get; init; }     // TCP | UDP | ICMP | ...
    public required string SourceIp { get; init; }
    public required string DestinationIp { get; init; }
    public string SourcePort { get; init; } = "-";
    public string DestinationPort { get; init; } = "-";
    public string Size { get; init; } = "-";
    public string TcpFlags { get; init; } = "-";
    public string Info { get; init; } = "-";
    public string Path { get; init; } = "-";           // RECEIVE | SEND
    public bool IsSimulated { get; init; }
}

/// <summary>
/// Parser para o formato padrao W3C do Windows Defender Firewall (pfirewall.log):
/// date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path
/// </summary>
public static class FirewallLogParser
{
    public static bool TryParseLine(string line, out FirewallLogEntry? entry, bool isSimulated = false)
    {
        entry = null;
        if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
            return false;

        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 8)
            return false;

        var dateTimeStr = $"{parts[0]} {parts[1]}";
        if (!DateTime.TryParseExact(
                dateTimeStr,
                "yyyy-MM-dd HH:mm:ss",
                CultureInfo.InvariantCulture,
                DateTimeStyles.None,
                out var timestamp))
        {
            return false;
        }

        string Get(int idx) => idx < parts.Length ? parts[idx] : "-";

        entry = new FirewallLogEntry
        {
            Timestamp = timestamp,
            Action = parts[2].ToUpperInvariant(),
            Protocol = parts[3].ToUpperInvariant(),
            SourceIp = parts[4],
            DestinationIp = parts[5],
            SourcePort = parts[6],
            DestinationPort = parts[7],
            Size = Get(8),
            TcpFlags = Get(9),
            Info = Get(15),
            Path = Get(16).ToUpperInvariant(),
            IsSimulated = isSimulated
        };
        return true;
    }

    public static string GetPortLabel(string port) => port switch
    {
        "21" => "21 (FTP)",
        "22" => "22 (SSH)",
        "23" => "23 (Telnet)",
        "25" => "25 (SMTP)",
        "53" => "53 (DNS)",
        "80" => "80 (HTTP)",
        "88" => "88 (Kerberos)",
        "135" => "135 (RPC)",
        "139" => "139 (NetBIOS)",
        "389" => "389 (LDAP)",
        "443" => "443 (HTTPS)",
        "445" => "445 (SMB)",
        "1433" => "1433 (SQL Server)",
        "3306" => "3306 (MySQL)",
        "3389" => "3389 (RDP)",
        "5985" => "5985 (WinRM HTTP)",
        "5986" => "5986 (WinRM HTTPS)",
        "8080" => "8080 (HTTP-Alt)",
        "8443" => "8443 (HTTPS-Alt)",
        _ => port
    };
}
