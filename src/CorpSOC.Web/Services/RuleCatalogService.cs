using System.Text;
using YamlDotNet.RepresentationModel;

namespace CorpSOC.Web.Services;

public sealed record RuleFileInfo(string FileName, string Content, long SizeBytes, DateTimeOffset LastModified, bool IsCveCatalog);

public sealed class RuleCatalogService(IConfiguration config, IWebHostEnvironment env, SiemEngineClient siem)
{
    public string RulesDirectory
    {
        get
        {
            var configured = config["CorpSOC:Engine:RulesDir"];
            if (!string.IsNullOrWhiteSpace(configured))
                return Path.GetFullPath(configured);

            // Tenta encontrar engine/rules a partir da raiz do repositorio
            var candidates = new[]
            {
                Path.GetFullPath(Path.Combine(env.ContentRootPath, "engine", "rules")),
                Path.GetFullPath(Path.Combine(env.ContentRootPath, "..", "..", "engine", "rules")),
                Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "engine", "rules")),
                Path.GetFullPath(Path.Combine(env.ContentRootPath, "rules")),
                Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "rules"))
            };
            return candidates.FirstOrDefault(Directory.Exists) ?? candidates[0];
        }
    }

    public List<RuleFileInfo> ListFiles()
    {
        var dir = RulesDirectory;
        if (!Directory.Exists(dir)) return [];

        return Directory.GetFiles(dir, "*.yml")
            .Concat(Directory.GetFiles(dir, "*.yaml"))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase)
            .Select(path =>
            {
                var fi = new FileInfo(path);
                var name = fi.Name;
                return new RuleFileInfo(
                    name,
                    File.ReadAllText(path, Encoding.UTF8),
                    fi.Length,
                    fi.LastWriteTimeUtc,
                    name.StartsWith("cve-", StringComparison.OrdinalIgnoreCase));
            })
            .ToList();
    }

    public RuleFileInfo? GetFile(string fileName)
    {
        var safe = SanitizeFileName(fileName);
        if (safe is null) return null;
        var path = Path.Combine(RulesDirectory, safe);
        if (!File.Exists(path)) return null;
        var fi = new FileInfo(path);
        return new RuleFileInfo(
            fi.Name,
            File.ReadAllText(path, Encoding.UTF8),
            fi.Length,
            fi.LastWriteTimeUtc,
            fi.Name.StartsWith("cve-", StringComparison.OrdinalIgnoreCase));
    }

    public static (bool Valid, string? Error) ValidateYaml(string yamlContent)
    {
        if (string.IsNullOrWhiteSpace(yamlContent))
            return (false, "O conteúdo YAML não pode estar vazio.");

        try
        {
            var stream = new YamlStream();
            using var reader = new StringReader(yamlContent);
            stream.Load(reader);
            if (stream.Documents.Count == 0)
                return (false, "Nenhum documento YAML encontrado.");
            return (true, null);
        }
        catch (Exception ex)
        {
            return (false, $"Erro de sintaxe YAML: {ex.Message}");
        }
    }

    public async Task<(bool Ok, string Message, bool ReloadedEngine)> SaveFileAsync(string fileName, string content, CancellationToken ct = default)
    {
        var safe = SanitizeFileName(fileName);
        if (safe is null)
            return (false, "Nome de arquivo inválido. Use apenas letras, números, '-' ou '_' terminando em .yml.", false);

        var (valid, err) = ValidateYaml(content);
        if (!valid)
            return (false, err!, false);

        Directory.CreateDirectory(RulesDirectory);
        var path = Path.Combine(RulesDirectory, safe);
        await File.WriteAllTextAsync(path, content, new UTF8Encoding(false), ct);

        var (reloaded, reloadMsg) = await TryReloadEngineAsync(ct);
        return (true, reloadMsg, reloaded);
    }

    public async Task<(bool Ok, string Message)> DeleteFileAsync(string fileName, CancellationToken ct = default)
    {
        var safe = SanitizeFileName(fileName);
        if (safe is null)
            return (false, "Nome de arquivo inválido.");

        var path = Path.Combine(RulesDirectory, safe);
        if (!File.Exists(path))
            return (false, "Arquivo não encontrado.");

        File.Delete(path);
        var (_, msg) = await TryReloadEngineAsync(ct);
        return (true, msg);
    }

    public async Task<(bool Reloaded, string Message)> TryReloadEngineAsync(CancellationToken ct = default)
    {
        try
        {
            var (status, body) = await siem.PostJsonRawAsync("/api/v1/rules/reload", new { }, ct);
            if (status is >= 200 and < 300)
                return (true, $"Salvo e recarregado no motor Rust ({body}).");
            return (false, $"Arquivo salvo, mas o motor Rust retornou HTTP {status}: {body}");
        }
        catch (Exception ex)
        {
            return (false, $"Arquivo salvo em disco. Motor Rust offline para hot-reload ({ex.Message}).");
        }
    }

    private static string? SanitizeFileName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        var trimmed = Path.GetFileName(name.Trim());
        if (!trimmed.EndsWith(".yml", StringComparison.OrdinalIgnoreCase) &&
            !trimmed.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase))
        {
            trimmed += ".yml";
        }

        if (trimmed.Contains("..") || trimmed.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            return null;

        return trimmed;
    }
}
