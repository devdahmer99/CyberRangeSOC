using System.IO.Compression;
using System.Text;
using System.Xml.Linq;
using CorpSOC.Web.Data;

namespace CorpSOC.Web.Services;

public sealed record SamlAssertionResult(
    bool Valid,
    string? NameId,
    string? Email,
    string? DisplayName,
    string Role,
    string? Error
);

/// <summary>
/// Provedor SAML 2.0 SP leve e sem dependencias externas vulneraveis.
/// Configuravel via secao "Saml" em appsettings.json (ou variaveis Saml__*):
///   Saml:Enabled, Saml:EntityId, Saml:IdpSsoUrl, Saml:AllowUnsignedLab
/// </summary>
public sealed class SamlAuthService(IConfiguration config)
{
    public bool IsEnabled => config.GetValue<bool>("Saml:Enabled");
    public string EntityId => config["Saml:EntityId"] ?? "https://corpsiem.local/saml/sp";
    public string IdpSsoUrl => config["Saml:IdpSsoUrl"] ?? string.Empty;

    public string BuildSpMetadataXml(string acsUrl)
    {
        return $"""
            <?xml version="1.0" encoding="UTF-8"?>
            <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{System.Security.SecurityElement.Escape(EntityId)}">
              <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
                <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{System.Security.SecurityElement.Escape(acsUrl)}" index="1" isDefault="true" />
              </md:SPSSODescriptor>
            </md:EntityDescriptor>
            """;
    }

    public string? BuildLoginRedirectUrl(string acsUrl)
    {
        if (string.IsNullOrWhiteSpace(IdpSsoUrl)) return null;
        var id = $"_corpsiem_{Guid.NewGuid():N}";
        var issueInstant = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
        var xml = $"""
            <samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                ID="{id}" Version="2.0" IssueInstant="{issueInstant}"
                                AssertionConsumerServiceURL="{System.Security.SecurityElement.Escape(acsUrl)}"
                                ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
              <saml:Issuer>{System.Security.SecurityElement.Escape(EntityId)}</saml:Issuer>
            </samlp:AuthnRequest>
            """;

        using var ms = new MemoryStream();
        using (var ds = new DeflateStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        {
            var bytes = Encoding.UTF8.GetBytes(xml);
            ds.Write(bytes, 0, bytes.Length);
        }
        var samlReq = Uri.EscapeDataString(Convert.ToBase64String(ms.ToArray()));
        var sep = IdpSsoUrl.Contains('?') ? "&" : "?";
        return $"{IdpSsoUrl}{sep}SAMLRequest={samlReq}";
    }

    public SamlAssertionResult ParseAssertion(string base64Response)
    {
        try
        {
            var xmlBytes = Convert.FromBase64String(base64Response.Trim());
            var doc = XDocument.Parse(Encoding.UTF8.GetString(xmlBytes));
            XNamespace saml = "urn:oasis:names:tc:SAML:2.0:assertion";
            XNamespace ds = "http://www.w3.org/2000/09/xmldsig#";

            var hasSignature = doc.Descendants(ds + "Signature").Any();
            var allowUnsigned = config.GetValue("Saml:AllowUnsignedLab", false);
            if (!hasSignature && !allowUnsigned)
                return new SamlAssertionResult(false, null, null, null, AppRoles.ReadOnly, "Asserção SAML sem assinatura XML (<ds:Signature>).");

            var assertion = doc.Descendants(saml + "Assertion").FirstOrDefault();
            if (assertion is null)
                return new SamlAssertionResult(false, null, null, null, AppRoles.ReadOnly, "Elemento <saml:Assertion> ausente.");

            var cond = assertion.Element(saml + "Conditions");
            if (cond?.Attribute("NotOnOrAfter")?.Value is string expStr &&
                DateTimeOffset.TryParse(expStr, out var exp) &&
                exp < DateTimeOffset.UtcNow)
            {
                return new SamlAssertionResult(false, null, null, null, AppRoles.ReadOnly, "Asserção SAML expirada (NotOnOrAfter).");
            }

            var nameId = assertion.Descendants(saml + "NameID").FirstOrDefault()?.Value?.Trim();
            if (string.IsNullOrWhiteSpace(nameId))
                return new SamlAssertionResult(false, null, null, null, AppRoles.ReadOnly, "NameID ausente na asserção SAML.");

            string? email = nameId.Contains('@') ? nameId : null;
            string? displayName = nameId;
            var role = AppRoles.ReadOnly;

            foreach (var attr in assertion.Descendants(saml + "Attribute"))
            {
                var name = attr.Attribute("Name")?.Value?.ToLowerInvariant() ?? "";
                var val = attr.Element(saml + "AttributeValue")?.Value?.Trim();
                if (string.IsNullOrWhiteSpace(val)) continue;
                if (name.Contains("email") || name.Contains("mail")) email = val;
                if (name.Contains("displayname") || name.EndsWith("/name")) displayName = val;
                if (name.Contains("role") || name.Contains("group"))
                {
                    if (val.Contains("Admin", StringComparison.OrdinalIgnoreCase)) role = AppRoles.Admin;
                    else if (val.Contains("L2", StringComparison.OrdinalIgnoreCase)) role = AppRoles.AnalystL2;
                    else if (val.Contains("L1", StringComparison.OrdinalIgnoreCase)) role = AppRoles.AnalystL1;
                    else if (val.Contains("Audit", StringComparison.OrdinalIgnoreCase)) role = AppRoles.Auditor;
                }
            }

            return new SamlAssertionResult(true, nameId, email, displayName, role, null);
        }
        catch (Exception ex)
        {
            return new SamlAssertionResult(false, null, null, null, AppRoles.ReadOnly, $"Erro ao processar SAMLResponse: {ex.Message}");
        }
    }
}
