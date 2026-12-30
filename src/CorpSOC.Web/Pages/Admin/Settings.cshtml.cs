using CorpSOC.Web.Data;
using CorpSOC.Web.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Pages.Admin;

[Authorize(Roles = AppRoles.Admin)]
public sealed class SettingsModel(
    CorpSocDbContext db,
    ApiKeyService apiKeys,
    AuditTrailService audit) : PageModel
{
    public List<ApiKeyRecord> ApiKeys { get; set; } = [];
    public string? StatusMessage { get; set; }
    public string? NewPlaintextKey { get; set; }
    public bool IsError { get; set; }

    [BindProperty] public string OrganizationName { get; set; } = "CorpSec Cyber Range";
    [BindProperty] public string EnginePublicUrl { get; set; } = "http://192.168.10.1:9201";
    [BindProperty] public string RetentionDays { get; set; } = "30";
    [BindProperty] public bool AllowActiveDirectoryAuth { get; set; }
    [BindProperty] public string AdDomainName { get; set; } = "corp.local";
    [BindProperty] public string AdAdminGroup { get; set; } = "GRP_TI";
    [BindProperty] public string AdAnalystGroup { get; set; } = "GRP_SOC";

    [BindProperty] public string NewKeyName { get; set; } = string.Empty;
    [BindProperty] public string NewKeyScope { get; set; } = "agent:ingest";

    public async Task OnGetAsync() => await LoadAsync();

    public async Task<IActionResult> OnPostSaveSettingsAsync()
    {
        var actor = User.Identity?.Name ?? "admin";
        await UpsertSettingAsync("OrganizationName", OrganizationName, actor);
        await UpsertSettingAsync("EnginePublicUrl", EnginePublicUrl, actor);
        await UpsertSettingAsync("RetentionDays", RetentionDays, actor);
        await UpsertSettingAsync("AllowActiveDirectoryAuth", AllowActiveDirectoryAuth ? "true" : "false", actor);
        await UpsertSettingAsync("AdDomainName", AdDomainName, actor);
        await UpsertSettingAsync("AdAdminGroup", AdAdminGroup, actor);
        await UpsertSettingAsync("AdAnalystGroup", AdAnalystGroup, actor);
        await db.SaveChangesAsync();

        await audit.LogAsync(actor, "settings.update", "platform", "Success", $"EngineUrl={EnginePublicUrl}, AD={AllowActiveDirectoryAuth}");
        StatusMessage = "Configurações salvas no SQLite.";
        await LoadAsync();
        return Page();
    }

    public async Task<IActionResult> OnPostCreateKeyAsync()
    {
        var actor = User.Identity?.Name ?? "admin";
        var (rec, plaintext) = await apiKeys.CreateAsync(NewKeyName, NewKeyScope, actor);
        NewPlaintextKey = plaintext;
        StatusMessage = $"Chave '{rec.Name}' criada com sucesso.";
        await audit.LogAsync(actor, "apikey.create", rec.Name, "Success", $"Prefixo={rec.KeyPrefix}");
        await LoadAsync();
        return Page();
    }

    public async Task<IActionResult> OnPostRevokeKeyAsync(int id)
    {
        var actor = User.Identity?.Name ?? "admin";
        var ok = await apiKeys.RevokeAsync(id);
        StatusMessage = ok ? "Chave revogada." : "Chave não encontrada.";
        IsError = !ok;
        await audit.LogAsync(actor, "apikey.revoke", $"id={id}", ok ? "Success" : "Failure", StatusMessage);
        await LoadAsync();
        return Page();
    }

    private async Task UpsertSettingAsync(string key, string value, string actor)
    {
        var item = await db.Settings.FindAsync(key);
        if (item is null)
            db.Settings.Add(new PlatformSetting { Key = key, Value = value ?? "", UpdatedBy = actor, UpdatedAt = DateTimeOffset.UtcNow });
        else
        {
            item.Value = value ?? "";
            item.UpdatedBy = actor;
            item.UpdatedAt = DateTimeOffset.UtcNow;
        }
    }

    private async Task LoadAsync()
    {
        ApiKeys = await apiKeys.ListAsync();
        var map = await db.Settings.ToDictionaryAsync(s => s.Key, s => s.Value);
        if (map.TryGetValue("OrganizationName", out var org)) OrganizationName = org;
        if (map.TryGetValue("EnginePublicUrl", out var url)) EnginePublicUrl = url;
        if (map.TryGetValue("RetentionDays", out var ret)) RetentionDays = ret;
        if (map.TryGetValue("AllowActiveDirectoryAuth", out var ad)) AllowActiveDirectoryAuth = ad == "true";
        if (map.TryGetValue("AdDomainName", out var dom)) AdDomainName = dom;
        if (map.TryGetValue("AdAdminGroup", out var adm)) AdAdminGroup = adm;
        if (map.TryGetValue("AdAnalystGroup", out var ana)) AdAnalystGroup = ana;
    }
}
