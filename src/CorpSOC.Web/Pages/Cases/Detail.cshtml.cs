using CorpSOC.Web.Data;
using CorpSOC.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Pages.Cases;

public sealed class DetailModel(CorpSocDbContext db, AuditTrailService audit) : PageModel
{
    public IncidentCase? Case { get; set; }
    public List<AppUser> Analysts { get; set; } = [];
    public string? StatusMessage { get; set; }
    public bool IsError { get; set; }

    [BindProperty] public string Status { get; set; } = CaseStatuses.Open;
    [BindProperty] public string Severity { get; set; } = CaseSeverities.Medium;
    [BindProperty] public int? AssigneeUserId { get; set; }
    [BindProperty] public string Description { get; set; } = string.Empty;
    [BindProperty] public string NewComment { get; set; } = string.Empty;

    public async Task OnGetAsync(int id) => await LoadAsync(id);

    public async Task<IActionResult> OnPostUpdateAsync(int id)
    {
        if (!CanEdit())
        {
            StatusMessage = "Permissão insuficiente para editar casos.";
            IsError = true;
            await LoadAsync(id);
            return Page();
        }

        var c = await db.Cases.Include(x => x.History).FirstOrDefaultAsync(x => x.Id == id);
        if (c is null) return NotFound();

        var actor = User.Identity?.Name ?? "unknown";
        var changes = new List<string>();
        if (c.Status != Status && CaseStatuses.All.Contains(Status))
        {
            changes.Add($"Status: {c.Status} → {Status}");
            c.Status = Status;
            c.ClosedAt = Status is CaseStatuses.Resolved or CaseStatuses.Closed ? DateTimeOffset.UtcNow : null;
        }
        if (c.Severity != Severity && CaseSeverities.All.Contains(Severity))
        {
            changes.Add($"Severidade: {c.Severity} → {Severity}");
            c.Severity = Severity;
            c.SlaDueAt = c.CreatedAt.Add(CaseSeverities.GetSlaTarget(Severity));
        }
        if (c.AssigneeUserId != AssigneeUserId)
        {
            var newName = AssigneeUserId.HasValue
                ? (await db.Users.FindAsync(AssigneeUserId.Value))?.DisplayName ?? "?"
                : "Não atribuído";
            changes.Add($"Responsável → {newName}");
            c.AssigneeUserId = AssigneeUserId;
        }
        if (c.Description != (Description ?? string.Empty))
        {
            c.Description = Description ?? string.Empty;
            changes.Add("Descrição atualizada");
        }

        if (changes.Count > 0)
        {
            c.UpdatedAt = DateTimeOffset.UtcNow;
            var summary = string.Join("; ", changes);
            db.CaseHistory.Add(new CaseHistoryEntry
            {
                CaseId = c.Id,
                Actor = actor,
                Action = "case.updated",
                Details = summary
            });
            await db.SaveChangesAsync();
            await audit.LogAsync(actor, "case.update", c.CaseNumber, "Success", summary);
            StatusMessage = $"Alterações salvas: {summary}";
        }
        else
        {
            StatusMessage = "Nenhuma alteração detectada.";
        }

        await LoadAsync(id);
        return Page();
    }

    public async Task<IActionResult> OnPostCommentAsync(int id)
    {
        if (!CanEdit())
        {
            StatusMessage = "Permissão insuficiente para comentar em casos.";
            IsError = true;
            await LoadAsync(id);
            return Page();
        }

        if (string.IsNullOrWhiteSpace(NewComment))
        {
            await LoadAsync(id);
            return Page();
        }

        var c = await db.Cases.FirstOrDefaultAsync(x => x.Id == id);
        if (c is null) return NotFound();

        var actor = User.Identity?.Name ?? "unknown";
        db.CaseComments.Add(new CaseComment
        {
            CaseId = c.Id,
            Author = actor,
            Content = NewComment.Trim()
        });
        db.CaseHistory.Add(new CaseHistoryEntry
        {
            CaseId = c.Id,
            Actor = actor,
            Action = "case.comment",
            Details = "Nova nota de investigação adicionada."
        });
        c.UpdatedAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync();
        await audit.LogAsync(actor, "case.comment", c.CaseNumber, "Success", "Nota adicionada.");

        NewComment = string.Empty;
        StatusMessage = "Nota adicionada ao caso.";
        await LoadAsync(id);
        return Page();
    }

    private bool CanEdit()
    {
        var role = User.FindFirst(System.Security.Claims.ClaimTypes.Role)?.Value ?? "";
        return AppRoles.CanManageCases.Split(',').Contains(role);
    }

    private async Task LoadAsync(int id)
    {
        Analysts = await db.Users.Where(u => u.IsActive).OrderBy(u => u.DisplayName).ToListAsync();
        Case = await db.Cases
            .Include(x => x.Assignee)
            .Include(x => x.Comments)
            .Include(x => x.History)
            .FirstOrDefaultAsync(x => x.Id == id);
        if (Case is not null)
        {
            Status = Case.Status;
            Severity = Case.Severity;
            AssigneeUserId = Case.AssigneeUserId;
            Description = Case.Description;
        }
    }
}
