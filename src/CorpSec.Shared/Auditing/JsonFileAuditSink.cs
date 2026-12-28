namespace CorpSec.Shared.Auditing;

public interface IAuditSink
{
    Task WriteAsync(AuditEvent evt, CancellationToken ct = default);
}

/// <summary>
/// Grava eventos em arquivo JSONL diário (ex.: C:\CorpSec\logs\corperp\audit-20261228.jsonl).
/// Thread-safe dentro do processo. Diretório deve ter ACL restrita à identidade do App Pool.
/// </summary>
public sealed class JsonFileAuditSink(string directory, string appName) : IAuditSink, IDisposable
{
    private readonly SemaphoreSlim _lock = new(1, 1);

    public async Task WriteAsync(AuditEvent evt, CancellationToken ct = default)
    {
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, $"{appName.ToLowerInvariant()}-audit-{evt.Timestamp:yyyyMMdd}.jsonl");
        await _lock.WaitAsync(ct);
        try
        {
            await File.AppendAllTextAsync(path, evt.ToJsonLine() + Environment.NewLine, ct);
        }
        finally
        {
            _lock.Release();
        }
    }

    public void Dispose() => _lock.Dispose();
}
