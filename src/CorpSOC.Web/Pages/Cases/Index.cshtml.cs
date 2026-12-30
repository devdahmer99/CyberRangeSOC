using CorpSOC.Web.Data;
using CorpSOC.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Pages.Cases;

public sealed class IndexModel(CorpSocDbContext db, AuditTrailService audit) : PageModel
{
    public const int DefaultPageSize = 15;

    public List<IncidentCase> Cases { get; set; } = [];
    public List<AppUser> Analysts { get; set; } = [];
    public string? StatusFilter { get; set; }
    public string? SeverityFilter { get; set; }
    public string? SearchQuery { get; set; }
    public int PageNumber { get; set; } = 1;
    public int PageSize { get; set; } = DefaultPageSize;
    public int TotalFiltered { get; set; }
    public int TotalPages => Math.Max(1, (int)Math.Ceiling(TotalFiltered / (double)PageSize));
    public int OpenCount { get; set; }
    public int OverdueCount { get; set; }
    public int ClosedCount { get; set; }
    public string? StatusMessage { get; set; }
    public bool IsError { get; set; }

    [BindProperty] public string NewTitle { get; set; } = string.Empty;
    [BindProperty] public string NewDescription { get; set; } = string.Empty;
    [BindProperty] public string NewSeverity { get; set; } = CaseSeverities.High;
    [BindProperty] public string? NewAffectedHost { get; set; }
    [BindProperty] public string? NewPrimaryActor { get; set; }
    [BindProperty] public string? NewMitreTags { get; set; }
    [BindProperty] public string? NewSourceRefId { get; set; }
    [BindProperty] public int? NewAssigneeId { get; set; }

    public async Task OnGetAsync(
        string? statusFilter,
        string? severityFilter,
        string? q,
        int? pageNum,
        int? pageSize,
        string? newTitle,
        string? severity,
        string? host,
        string? actor,
        string? mitre,
        string? refId)
    {
        StatusFilter = statusFilter;
        SeverityFilter = severityFilter;
        SearchQuery = q?.Trim();
        PageSize = pageSize is 10 or 15 or 25 or 50 ? pageSize.Value : DefaultPageSize;
        PageNumber = Math.Max(1, pageNum ?? 1);

        if (!string.IsNullOrWhiteSpace(newTitle)) NewTitle = newTitle;
        if (!string.IsNullOrWhiteSpace(severity)) NewSeverity = severity;
        if (!string.IsNullOrWhiteSpace(host)) NewAffectedHost = host;
        if (!string.IsNullOrWhiteSpace(actor)) NewPrimaryActor = actor;
        if (!string.IsNullOrWhiteSpace(mitre)) NewMitreTags = mitre;
        if (!string.IsNullOrWhiteSpace(refId)) NewSourceRefId = refId;

        await LoadAsync();
    }

    public async Task<IActionResult> OnPostCreateAsync()
    {
        var role = User.FindFirst(System.Security.Claims.ClaimTypes.Role)?.Value ?? "";
        if (!AppRoles.CanManageCases.Split(',').Contains(role))
        {
            StatusMessage = "Seu perfil é somente leitura/auditoria e não pode abrir casos.";
            IsError = true;
            await LoadAsync();
            return Page();
        }

        if (string.IsNullOrWhiteSpace(NewTitle))
        {
            StatusMessage = "Informe um título para o caso.";
            IsError = true;
            await LoadAsync();
            return Page();
        }

        var seq = await db.Cases.CountAsync() + 1;
        var now = DateTimeOffset.UtcNow;
        var actor = User.Identity?.Name ?? "unknown";
        var caseNum = $"CASE-{now.Year}-{seq:D4}";

        var c = new IncidentCase
        {
            CaseNumber = caseNum,
            Title = NewTitle.Trim(),
            Description = NewDescription?.Trim() ?? string.Empty,
            Severity = CaseSeverities.All.Contains(NewSeverity) ? NewSeverity : CaseSeverities.Medium,
            Status = CaseStatuses.Open,
            SourceType = string.IsNullOrWhiteSpace(NewSourceRefId) ? "Manual" : "Incident",
            SourceRefId = NewSourceRefId?.Trim(),
            AffectedHost = NewAffectedHost?.Trim(),
            PrimaryActor = NewPrimaryActor?.Trim(),
            MitreTags = NewMitreTags?.Trim() ?? string.Empty,
            AssigneeUserId = NewAssigneeId,
            CreatedBy = actor,
            CreatedAt = now,
            UpdatedAt = now,
            SlaDueAt = now.Add(CaseSeverities.GetSlaTarget(NewSeverity)),
            History =
            [
                new CaseHistoryEntry
                {
                    Actor = actor,
                    Action = "case.created",
                    Details = $"Caso aberto com severidade {NewSeverity}."
                }
            ]
        };

        db.Cases.Add(c);
        await db.SaveChangesAsync();
        await audit.LogAsync(actor, "case.create", caseNum, "Success", c.Title);
        return RedirectToPage("/Cases/Detail", new { id = c.Id });
    }

    private async Task LoadAsync()
    {
        Analysts = await db.Users.Where(u => u.IsActive).OrderBy(u => u.DisplayName).ToListAsync();

        var all = await db.Cases.Include(c => c.Assignee).OrderByDescending(c => c.Id).ToListAsync();
        var now = DateTimeOffset.UtcNow;
        OpenCount = all.Count(c => c.Status is CaseStatuses.Open or CaseStatuses.Investigating);
        ClosedCount = all.Count(c => c.Status is CaseStatuses.Contained or CaseStatuses.Resolved or CaseStatuses.Closed);
        OverdueCount = all.Count(c => c.Status is not (CaseStatuses.Resolved or CaseStatuses.Closed) && c.SlaDueAt < now);

        var filtered = all
            .Where(c => string.IsNullOrEmpty(StatusFilter) || c.Status == StatusFilter)
            .Where(c => string.IsNullOrEmpty(SeverityFilter) || c.Severity == SeverityFilter)
            .Where(c => string.IsNullOrEmpty(SearchQuery)
                || c.CaseNumber.Contains(SearchQuery, StringComparison.OrdinalIgnoreCase)
                || c.Title.Contains(SearchQuery, StringComparison.OrdinalIgnoreCase)
                || (c.AffectedHost?.Contains(SearchQuery, StringComparison.OrdinalIgnoreCase) ?? false)
                || (c.PrimaryActor?.Contains(SearchQuery, StringComparison.OrdinalIgnoreCase) ?? false)
                || c.MitreTags.Contains(SearchQuery, StringComparison.OrdinalIgnoreCase))
            .ToList();

        TotalFiltered = filtered.Count;
        PageNumber = Math.Clamp(PageNumber, 1, TotalPages);
        Cases = filtered
            .Skip((PageNumber - 1) * PageSize)
            .Take(PageSize)
            .ToList();
    }
}
