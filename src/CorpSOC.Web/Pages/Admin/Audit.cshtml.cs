using CorpSOC.Web.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Pages.Admin;

[Authorize(Roles = AppRoles.CanViewAudit)]
public sealed class AuditModel(CorpSocDbContext db) : PageModel
{
    public const int DefaultPageSize = 25;

    public List<PlatformAuditLog> Logs { get; set; } = [];
    public string? SearchQuery { get; set; }
    public string? OutcomeFilter { get; set; }
    public int PageNumber { get; set; } = 1;
    public int PageSize { get; set; } = DefaultPageSize;
    public int TotalCount { get; set; }
    public int TotalPages => Math.Max(1, (int)Math.Ceiling(TotalCount / (double)PageSize));
    public int OkCount { get; set; }
    public int FailCount { get; set; }

    public async Task OnGetAsync(string? q, string? outcomeFilter, int? pageNum, int? pageSize)
    {
        SearchQuery = q?.Trim();
        OutcomeFilter = outcomeFilter;
        PageSize = pageSize is 15 or 25 or 50 or 100 ? pageSize.Value : DefaultPageSize;
        PageNumber = Math.Max(1, pageNum ?? 1);

        var query = db.AuditLogs.AsNoTracking().AsQueryable();
        if (!string.IsNullOrEmpty(OutcomeFilter))
            query = query.Where(l => l.Outcome == OutcomeFilter);
        if (!string.IsNullOrEmpty(SearchQuery))
        {
            var term = SearchQuery.ToLower();
            query = query.Where(l =>
                l.Actor.ToLower().Contains(term) ||
                l.Action.ToLower().Contains(term) ||
                l.Target.ToLower().Contains(term) ||
                l.Details.ToLower().Contains(term));
        }

        TotalCount = await query.CountAsync();
        OkCount = await db.AuditLogs.AsNoTracking().CountAsync(l => l.Outcome == "Success");
        FailCount = await db.AuditLogs.AsNoTracking().CountAsync(l => l.Outcome != "Success");

        PageNumber = Math.Clamp(PageNumber, 1, TotalPages);
        Logs = await query
            .OrderByDescending(l => l.Id)
            .Skip((PageNumber - 1) * PageSize)
            .Take(PageSize)
            .ToListAsync();
    }
}
