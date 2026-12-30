using System.Diagnostics;
using Microsoft.Extensions.Options;

namespace CorpSOC.Web.Services;

/// <summary>
/// Sobe e supervisiona automaticamente o processo Rust `corpsiem-engine` junto com o webserver .NET,
/// permitindo iniciar toda a stack SIEM + XDR com apenas um comando (`dotnet run --project src/CorpSOC.Web`).
/// Se o motor ja estiver rodando externamente na porta configurada, apenas reutiliza a instancia.
/// </summary>
public sealed class RustEngineHostService(
    ILogger<RustEngineHostService> logger,
    IConfiguration config,
    IWebHostEnvironment env,
    IServiceProvider services,
    IOptions<SiemEngineOptions> options) : BackgroundService
{
    private Process? _process;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var autoStart = config.GetValue("CorpSOC:Engine:AutoStart", true);
        if (!autoStart)
        {
            logger.LogInformation("CorpSIEM AutoStart desabilitado por configuração.");
            return;
        }

        var baseUrl = options.Value.BaseUrl.TrimEnd('/');
        if (await IsEngineHealthyAsync(baseUrl, stoppingToken))
        {
            logger.LogInformation("corpsiem-engine já está online em {BaseUrl}. Reutilizando instância existente.", baseUrl);
            await SyncApiKeysAsync(stoppingToken);
            return;
        }

        var binaryPath = FindEngineBinary();
        if (binaryPath is null)
        {
            logger.LogWarning(
                "Binário corpsiem-engine não encontrado. Compile com `cd engine && cargo build --release` ou inicie manualmente.");
            return;
        }

        var engineDir = FindEngineDir();
        var rulesDir = config["CorpSOC:Engine:RulesDir"];
        if (string.IsNullOrWhiteSpace(rulesDir))
            rulesDir = Path.Combine(engineDir, "rules");
        var dataDir = config["CorpSOC:Engine:DataDir"];
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(engineDir, "data");
        var bind = config["CorpSOC:Engine:Bind"] ?? "0.0.0.0:9201";
        var syslogBind = config["CorpSOC:Engine:SyslogBind"] ?? "0.0.0.0:5514";

        var psi = new ProcessStartInfo
        {
            FileName = binaryPath,
            WorkingDirectory = Directory.Exists(engineDir) ? engineDir : env.ContentRootPath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        psi.Environment["CORPSIEM_BIND"] = bind;
        psi.Environment["CORPSIEM_RULES_DIR"] = rulesDir;
        psi.Environment["CORPSIEM_DATA_DIR"] = dataDir;
        psi.Environment["CORPSIEM_SYSLOG_BIND"] = syslogBind;

        var masterKey = options.Value.ApiKey;
        if (string.IsNullOrWhiteSpace(masterKey))
        {
            // Gera chave mestra efemera em memoria para o canal interno Web <-> Rust Engine.
            // Evita 401 Unauthorized no proprio console apos o operador criar chaves de agentes.
            masterKey = $"csiem_int_{Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24))}";
            options.Value.ApiKey = masterKey;
            logger.LogInformation("Chave mestra interna efêmera gerada automaticamente para comunicação Web ↔ Motor Rust.");
        }
        psi.Environment["CORPSIEM_API_KEY"] = masterKey;

        try
        {
            _process = Process.Start(psi);
            if (_process is null)
            {
                logger.LogError("Falha ao iniciar o processo corpsiem-engine ({BinaryPath}).", binaryPath);
                return;
            }

            _process.OutputDataReceived += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data))
                    logger.LogInformation("[RustEngine] {Line}", e.Data);
            };
            _process.ErrorDataReceived += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data))
                    logger.LogWarning("[RustEngine] {Line}", e.Data);
            };
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();

            logger.LogInformation("corpsiem-engine iniciado automaticamente (PID {Pid}) em {Bind} | Syslog {SyslogBind}.",
                _process.Id, bind, syslogBind);

            // Aguarda readiness para sincronizar chaves de API do SQLite
            for (var i = 0; i < 30 && !stoppingToken.IsCancellationRequested; i++)
            {
                if (await IsEngineHealthyAsync(baseUrl, stoppingToken))
                {
                    await SyncApiKeysAsync(stoppingToken);
                    break;
                }
                await Task.Delay(300, stoppingToken);
            }

            await _process.WaitForExitAsync(stoppingToken);
        }
        catch (OperationCanceledException)
        {
            // Encerramento normal
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Erro ao supervisionar corpsiem-engine.");
        }
        finally
        {
            StopChildProcess();
        }
    }

    public override Task StopAsync(CancellationToken cancellationToken)
    {
        StopChildProcess();
        return base.StopAsync(cancellationToken);
    }

    private void StopChildProcess()
    {
        var proc = Interlocked.Exchange(ref _process, null);
        if (proc is null) return;
        try
        {
            if (!proc.HasExited)
            {
                logger.LogInformation("Encerrando corpsiem-engine (PID {Pid})...", proc.Id);
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(3000);
            }
        }
        catch
        {
            // Ignora se ja finalizou
        }
        finally
        {
            proc.Dispose();
        }
    }

    private async Task SyncApiKeysAsync(CancellationToken ct)
    {
        try
        {
            using var scope = services.CreateScope();
            var apiKeys = scope.ServiceProvider.GetRequiredService<ApiKeyService>();
            await apiKeys.SyncToEngineAsync(ct);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Não foi possível sincronizar API Keys com o motor Rust.");
        }
    }

    private static async Task<bool> IsEngineHealthyAsync(string baseUrl, CancellationToken ct)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(1) };
            using var resp = await http.GetAsync($"{baseUrl}/health", ct);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    private string FindEngineDir()
    {
        var candidates = new[]
        {
            Path.GetFullPath(Path.Combine(env.ContentRootPath, "engine")),
            Path.GetFullPath(Path.Combine(env.ContentRootPath, "..", "..", "engine")),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "engine"))
        };
        return candidates.FirstOrDefault(Directory.Exists) ?? candidates[0];
    }

    private string? FindEngineBinary()
    {
        var configured = config["CorpSOC:Engine:BinaryPath"];
        if (!string.IsNullOrWhiteSpace(configured) && File.Exists(configured))
            return Path.GetFullPath(configured);

        var exeName = OperatingSystem.IsWindows() ? "corpsiem-engine.exe" : "corpsiem-engine";
        var engineDir = FindEngineDir();
        var candidates = new[]
        {
            Path.Combine(engineDir, "target", "release", exeName),
            Path.Combine(engineDir, "target", "debug", exeName),
            Path.GetFullPath(Path.Combine(env.ContentRootPath, exeName)),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, exeName))
        };
        return candidates.FirstOrDefault(File.Exists);
    }
}
