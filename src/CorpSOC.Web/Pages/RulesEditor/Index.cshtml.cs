using CorpSOC.Web.Data;
using CorpSOC.Web.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorpSOC.Web.Pages.RulesEditor;

[Authorize(Roles = AppRoles.CanManageRules)]
public sealed class IndexModel(RuleCatalogService rules, SiemEngineClient siem, AuditTrailService audit) : PageModel
{
    public List<RuleFileInfo> Files { get; set; } = [];
    public string RulesDirectory => rules.RulesDirectory;

    [BindProperty] public string? SelectedFileName { get; set; }
    [BindProperty] public string EditorContent { get; set; } = string.Empty;
    [BindProperty] public string NewFileName { get; set; } = string.Empty;
    [BindProperty] public string SampleLogLine { get; set; } = string.Empty;
    [BindProperty] public string SampleSource { get; set; } = "auto";
    [BindProperty] public string SigmaInput { get; set; } = string.Empty;

    public string? StatusMessage { get; set; }
    public string? TestResultJson { get; set; }
    public bool IsError { get; set; }

    public void OnGet(string? file = null)
    {
        Files = rules.ListFiles();
        var target = file ?? Files.FirstOrDefault()?.FileName;
        if (!string.IsNullOrEmpty(target))
        {
            var info = rules.GetFile(target);
            if (info is not null)
            {
                SelectedFileName = info.FileName;
                EditorContent = info.Content;
            }
        }
    }

    public async Task<IActionResult> OnPostSaveAsync()
    {
        var actor = User.Identity?.Name ?? "unknown";
        var (ok, msg, _) = await rules.SaveFileAsync(SelectedFileName ?? "", EditorContent);
        StatusMessage = msg;
        IsError = !ok;
        await audit.LogAsync(actor, "rules.save", SelectedFileName ?? "", ok ? "Success" : "Failure", msg);
        Files = rules.ListFiles();
        return Page();
    }

    public async Task<IActionResult> OnPostCreateAsync()
    {
        var actor = User.Identity?.Name ?? "unknown";
        var name = string.IsNullOrWhiteSpace(NewFileName) ? "custom.yml" : NewFileName.Trim();
        var template = """
            # Nova regra de deteccao CorpSIEM (estilo Sigma)
            id: CSIEM-CUSTOM-001
            name: Regra personalizada de exemplo
            description: Descreva o comportamento monitorado.
            severity: 7
            mitre: [T1059]
            match:
              source: winevent
              event_code: [4688]
              message|contains: ["whoami"]
            response: Verifique se o usuario costuma executar este comando.
            """;

        var (ok, msg, _) = await rules.SaveFileAsync(name, template);
        await audit.LogAsync(actor, "rules.create", name, ok ? "Success" : "Failure", msg);
        return RedirectToPage("/RulesEditor/Index", new { file = name.EndsWith(".yml") || name.EndsWith(".yaml") ? name : name + ".yml" });
    }

    public async Task<IActionResult> OnPostDeleteAsync(string fileName)
    {
        var actor = User.Identity?.Name ?? "unknown";
        var (ok, msg) = await rules.DeleteFileAsync(fileName);
        StatusMessage = ok ? $"Arquivo '{fileName}' removido. {msg}" : msg;
        IsError = !ok;
        await audit.LogAsync(actor, "rules.delete", fileName, ok ? "Success" : "Failure", StatusMessage);
        OnGet();
        return Page();
    }

    public async Task<IActionResult> OnPostReloadAsync()
    {
        var actor = User.Identity?.Name ?? "unknown";
        var (reloaded, msg) = await rules.TryReloadEngineAsync();
        StatusMessage = msg;
        IsError = !reloaded;
        await audit.LogAsync(actor, "rules.reload", "engine", reloaded ? "Success" : "Failure", msg);
        OnGet(SelectedFileName);
        return Page();
    }

    public async Task<IActionResult> OnPostTestAsync()
    {
        Files = rules.ListFiles();
        try
        {
            var (code, body) = await siem.PostJsonRawAsync("/api/v1/rules/test", new
            {
                rule_yaml = EditorContent,
                sample_line = SampleLogLine,
                source = SampleSource
            });
            TestResultJson = body;
            IsError = code is < 200 or >= 300;
            StatusMessage = IsError ? $"Erro no teste (HTTP {code})." : "Teste executado pelo motor Rust.";
        }
        catch (Exception ex)
        {
            IsError = true;
            StatusMessage = $"Motor Rust offline para testar regra: {ex.Message}";
        }
        return Page();
    }

    public async Task<IActionResult> OnPostImportSigmaAsync()
    {
        Files = rules.ListFiles();
        try
        {
            var (code, body) = await siem.PostJsonRawAsync("/api/v1/rules/import-sigma", new { sigma_yaml = SigmaInput });
            if (code is >= 200 and < 300)
            {
                using var doc = System.Text.Json.JsonDocument.Parse(body);
                EditorContent = doc.RootElement.GetProperty("corpsiem_yaml").GetString() ?? "";
                if (string.IsNullOrWhiteSpace(SelectedFileName)) SelectedFileName = "sigma-imported.yml";
                StatusMessage = "Regra Sigma convertida e carregada no editor! Revise e clique em 'Validar YAML, Salvar e Recarregar Motor'.";
                IsError = false;
            }
            else
            {
                IsError = true;
                StatusMessage = $"Falha ao converter Sigma (HTTP {code}): {body}";
            }
        }
        catch (Exception ex)
        {
            IsError = true;
            StatusMessage = $"Motor Rust offline para converter Sigma: {ex.Message}";
        }
        return Page();
    }
}
