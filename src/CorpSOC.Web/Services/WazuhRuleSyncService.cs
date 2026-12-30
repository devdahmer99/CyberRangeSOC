using System.Diagnostics;
using System.Text.Json;

namespace CorpSOC.Web.Services;

public sealed record RuleSyncStatus(
    bool IsRunning,
    string Phase,
    string Message,
    int Percent,
    int ActiveRules,
    int ActiveIocs,
    int ImportedFiles,
    string Mode, // online | offline | idle
    DateTimeOffset? LastSyncAt,
    string? LastError
);

/// <summary>
/// Servico de sincronizacao automatica de regras do Wazuh (XML -> YAML CorpSIEM) e hot-reload
/// no motor Rust, com estado de progresso em tempo real para o loading visual na interface.
/// Em ambientes offline (lab isolado), recarrega de forma transparente os packs locais.
/// </summary>
public sealed class WazuhRuleSyncService(
    ILogger<WazuhRuleSyncService> logger,
    IWebHostEnvironment env,
    IServiceScopeFactory scopeFactory)
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private RuleSyncStatus _status = new(
        IsRunning: false,
        Phase: "idle",
        Message: "Pronto",
        Percent: 100,
        ActiveRules: 0,
        ActiveIocs: 0,
        ImportedFiles: 0,
        Mode: "idle",
        LastSyncAt: null,
        LastError: null
    );

    private static readonly (string FileName, string SourceHint, string OutYaml)[] DefaultWazuhFeeds =
    [
        ("0095-sshd_rules.xml", "syslog", "wazuh-auto-sshd.yml"),
        ("0580-win-security_rules.xml", "winevent", "wazuh-auto-win-security.yml"),
        ("0585-win-application_rules.xml", "winevent", "wazuh-auto-win-application.yml")
    ];

    public RuleSyncStatus GetStatus() => _status;

    public bool TryStartSync(bool allowRemoteFetch = true)
    {
        if (!_gate.Wait(0))
            return false;

        _ = Task.Run(async () =>
        {
            try
            {
                await RunSyncInternalAsync(allowRemoteFetch);
            }
            finally
            {
                _gate.Release();
            }
        });
        return true;
    }

    private void SetStatus(
        bool isRunning,
        string phase,
        string message,
        int percent,
        int? rules = null,
        int? iocs = null,
        int? imported = null,
        string? mode = null,
        string? error = null,
        bool stampFinish = false)
    {
        _status = _status with
        {
            IsRunning = isRunning,
            Phase = phase,
            Message = message,
            Percent = Math.Clamp(percent, 0, 100),
            ActiveRules = rules ?? _status.ActiveRules,
            ActiveIocs = iocs ?? _status.ActiveIocs,
            ImportedFiles = imported ?? _status.ImportedFiles,
            Mode = mode ?? _status.Mode,
            LastSyncAt = stampFinish ? DateTimeOffset.UtcNow : _status.LastSyncAt,
            LastError = error
        };
    }

    private async Task RunSyncInternalAsync(bool allowRemoteFetch)
    {
        var imported = 0;
        var mode = "offline";
        string? lastErr = null;

        try
        {
            using var scope = scopeFactory.CreateScope();
            var ruleCatalog = scope.ServiceProvider.GetRequiredService<RuleCatalogService>();
            var siem = scope.ServiceProvider.GetRequiredService<SiemEngineClient>();

            SetStatus(true, "starting", "Carregando regras...", 15, imported: 0, error: null);
            await Task.Delay(350);

            var scriptPath = FindImporterScript();
            var rulesDir = ruleCatalog.RulesDirectory;
            Directory.CreateDirectory(rulesDir);

            // 1. Converte eventuais XMLs locais colocados em engine/rules/wazuh-xml/
            var localXmlDir = Path.Combine(rulesDir, "wazuh-xml");
            if (scriptPath is not null && Directory.Exists(localXmlDir))
            {
                var xmlFiles = Directory.GetFiles(localXmlDir, "*.xml");
                if (xmlFiles.Length > 0)
                {
                    SetStatus(true, "converting", "Convertendo XML local do Wazuh...", 35);
                    foreach (var xml in xmlFiles)
                    {
                        var outName = "wazuh-local-" + Path.GetFileNameWithoutExtension(xml) + ".yml";
                        var outPath = Path.Combine(rulesDir, outName);
                        var src = xml.Contains("win", StringComparison.OrdinalIgnoreCase) ? "winevent" : "syslog";
                        if (await RunPythonImporterAsync(scriptPath, $"--input \"{xml}\" --source {src} --limit 60 --out \"{outPath}\""))
                            imported++;
                    }
                }
            }

            // 2. Tenta baixar feeds oficiais do Wazuh caso haja internet (timeout curto para nao travar lab offline)
            if (allowRemoteFetch && scriptPath is not null)
            {
                var step = 0;
                foreach (var (fileName, srcHint, outYaml) in DefaultWazuhFeeds)
                {
                    step++;
                    var pct = 35 + step * 18;
                    var outPath = Path.Combine(rulesDir, outYaml);
                    // Evita re-baixar se o arquivo foi atualizado nas ultimas 24h
                    if (File.Exists(outPath) && (DateTime.UtcNow - File.GetLastWriteTimeUtc(outPath)).TotalHours < 24)
                    {
                        imported++;
                        continue;
                    }

                    SetStatus(true, "fetching", $"Carregando regras ({fileName})...", pct);
                    var ok = await RunPythonImporterAsync(
                        scriptPath,
                        $"--fetch {fileName} --source {srcHint} --limit 40 --out \"{outPath}\"",
                        timeoutSeconds: 12);

                    if (ok)
                    {
                        imported++;
                        mode = "online";
                    }
                }
            }

            // 3. Hot-reload no motor Rust
            SetStatus(true, "reloading", "Recarregando regras no motor Rust...", 85, imported: imported, mode: mode);
            var activeRules = 0;
            var activeIocs = 0;

            for (var attempt = 0; attempt < 15; attempt++)
            {
                try
                {
                    var (code, body) = await siem.PostJsonRawAsync("/api/v1/rules/reload", new { });
                    if (code is >= 200 and < 300)
                    {
                        using var doc = JsonDocument.Parse(body);
                        if (doc.RootElement.TryGetProperty("active_rules", out var rEl)) activeRules = rEl.GetInt32();
                        if (doc.RootElement.TryGetProperty("active_iocs", out var iEl)) activeIocs = iEl.GetInt32();
                        break;
                    }
                    lastErr = $"HTTP {code}";
                    await Task.Delay(500);
                }
                catch (Exception ex)
                {
                    lastErr = ex.Message;
                    await Task.Delay(500);
                }
            }

            var finalMsg = activeRules > 0
                ? $"Regras carregadas: {activeRules} regras e {activeIocs} IOCs ativos ({mode})."
                : $"Regras prontas em disco ({mode}). Aguardando motor Rust.";

            SetStatus(
                isRunning: false,
                phase: "done",
                message: finalMsg,
                percent: 100,
                rules: activeRules,
                iocs: activeIocs,
                imported: imported,
                mode: mode,
                error: activeRules > 0 ? null : lastErr,
                stampFinish: true);

            logger.LogInformation("Sincronização de regras finalizada: {Message}", finalMsg);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Erro durante sincronização automática de regras.");
            SetStatus(
                isRunning: false,
                phase: "error",
                message: $"Falha ao carregar regras: {ex.Message}",
                percent: 100,
                error: ex.Message,
                stampFinish: true);
        }
    }

    private string? FindImporterScript()
    {
        var candidates = new[]
        {
            Path.GetFullPath(Path.Combine(env.ContentRootPath, "scripts", "import-wazuh-rules.py")),
            Path.GetFullPath(Path.Combine(env.ContentRootPath, "..", "..", "scripts", "import-wazuh-rules.py")),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "scripts", "import-wazuh-rules.py"))
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    private static async Task<bool> RunPythonImporterAsync(string scriptPath, string args, int timeoutSeconds = 15)
    {
        var pythonBin = OperatingSystem.IsWindows() ? "python" : "python3";
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = pythonBin,
                Arguments = $"\"{scriptPath}\" {args}",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc is null) return false;
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
            await proc.WaitForExitAsync(cts.Token);
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }
}
