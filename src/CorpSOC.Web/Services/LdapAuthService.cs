using System.DirectoryServices.Protocols;
using System.Net;
using CorpSOC.Web.Data;

namespace CorpSOC.Web.Services;

public sealed record LdapAuthResult(
    bool Succeeded,
    string? DisplayName,
    string? Email,
    string MappedRole,
    string? Error
);

/// <summary>
/// Provedor de autenticacao LDAP / LDAPS real contra Active Directory.
/// Configuravel via appsettings.json (secao "Ldap") ou variaveis de ambiente Ldap__*.
/// Nunca armazena senhas de dominio no SQLite local.
/// </summary>
public sealed class LdapAuthService(IConfiguration config, ILogger<LdapAuthService> logger)
{
    public bool IsEnabled => config.GetValue<bool>("Ldap:Enabled");

    public LdapAuthResult Authenticate(string username, string password)
    {
        if (!IsEnabled)
            return new LdapAuthResult(false, null, null, AppRoles.ReadOnly, "LDAP desabilitado");

        var server = config["Ldap:Server"];
        var domain = config["Ldap:Domain"] ?? "";
        var baseDn = config["Ldap:BaseDn"] ?? "";
        var port = config.GetValue("Ldap:Port", 636);
        var useSsl = config.GetValue("Ldap:UseSsl", true);

        if (string.IsNullOrWhiteSpace(server))
            return new LdapAuthResult(false, null, null, AppRoles.ReadOnly, "Ldap:Server não configurado");

        var bindUser = username.Contains('@') || username.Contains('\\')
            ? username
            : (string.IsNullOrWhiteSpace(domain) ? username : $"{username}@{domain}");

        try
        {
            var identifier = new LdapDirectoryIdentifier(server, port, false, false);
            using var conn = new LdapConnection(identifier)
            {
                AuthType = AuthType.Basic,
                Timeout = TimeSpan.FromSeconds(5)
            };
            conn.SessionOptions.ProtocolVersion = 3;
            conn.SessionOptions.SecureSocketLayer = useSsl;
            if (config.GetValue("Ldap:AllowInvalidCert", false))
            {
                conn.SessionOptions.VerifyServerCertificate += (_, _) => true;
            }

            conn.Bind(new NetworkCredential(bindUser, password));

            var displayName = username;
            var email = string.IsNullOrWhiteSpace(domain) ? "" : $"{username}@{domain}";
            var groups = new List<string>();

            if (!string.IsNullOrWhiteSpace(baseDn))
            {
                var sam = username.Split('@')[0].Split('\\').Last();
                var escapedSam = EscapeLdapFilter(sam);
                var req = new SearchRequest(
                    baseDn,
                    $"(&(objectClass=user)(sAMAccountName={escapedSam}))",
                    SearchScope.Subtree,
                    "displayName", "mail", "memberOf");
                if (conn.SendRequest(req) is SearchResponse resp && resp.Entries.Count > 0)
                {
                    var entry = resp.Entries[0];
                    if (entry.Attributes.Contains("displayName"))
                        displayName = entry.Attributes["displayName"][0]?.ToString() ?? username;
                    if (entry.Attributes.Contains("mail"))
                        email = entry.Attributes["mail"][0]?.ToString() ?? email;
                    if (entry.Attributes.Contains("memberOf"))
                    {
                        foreach (var g in entry.Attributes["memberOf"])
                            groups.Add(g?.ToString() ?? "");
                    }
                }
            }

            var role = MapRole(groups);
            return new LdapAuthResult(true, displayName, email, role, null);
        }
        catch (LdapException ex)
        {
            logger.LogWarning("Falha LDAP para {User} em {Server}:{Port} — {Msg}", username, server, port, ex.Message);
            return new LdapAuthResult(false, null, null, AppRoles.ReadOnly, ex.Message);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Erro inesperado no bind LDAP para {User}", username);
            return new LdapAuthResult(false, null, null, AppRoles.ReadOnly, ex.Message);
        }
    }

    private string MapRole(List<string> memberOf)
    {
        bool HasGroup(string? key)
        {
            var g = config[key ?? ""];
            if (string.IsNullOrWhiteSpace(g)) return false;
            return memberOf.Any(m => m.Contains(g, StringComparison.OrdinalIgnoreCase));
        }

        if (HasGroup("Ldap:AdminGroup")) return AppRoles.Admin;
        if (HasGroup("Ldap:AnalystL2Group")) return AppRoles.AnalystL2;
        if (HasGroup("Ldap:AnalystL1Group")) return AppRoles.AnalystL1;
        if (HasGroup("Ldap:AuditorGroup")) return AppRoles.Auditor;
        return AppRoles.ReadOnly;
    }

    private static string EscapeLdapFilter(string input) =>
        input.Replace("\\", "\\5c")
             .Replace("*", "\\2a")
             .Replace("(", "\\28")
             .Replace(")", "\\29")
             .Replace("\0", "\\00");
}
