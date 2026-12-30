using System.Text;
using CorpSOC.Web.Data;
using CorpSOC.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Pages.Reports;

public sealed class IndexModel(
    CorpSocDbContext db,
    SiemEngineClient siem,
    AuditTrailService audit) : PageModel
{
    public string OrganizationName { get; set; } = "CorpSec Cyber Range";
    public DateTimeOffset GeneratedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<IncidentCase> Cases { get; set; } = [];
    public int OpenCases { get; set; }
    public SiemOverviewResponse? Overview { get; set; }

    public async Task OnGetAsync()
    {
        var org = await db.Settings.FindAsync("OrganizationName");
        if (org is not null) OrganizationName = org.Value;

        Cases = await db.Cases.Include(c => c.Assignee).OrderByDescending(c => c.Id).ToListAsync();
        OpenCases = Cases.Count(c => c.Status is CaseStatuses.Open or CaseStatuses.Investigating);
        Overview = await siem.GetOverviewAsync(null, null, null, null, null, 1440, 20);
    }

    public async Task<IActionResult> OnGetExportCasesCsvAsync()
    {
        var cases = await db.Cases.Include(c => c.Assignee).OrderByDescending(c => c.Id).ToListAsync();
        var sb = new StringBuilder();
        sb.AppendLine("case_number,severity,status,host,actor,mitre,assignee,created_at,sla_due_at,title");
        foreach (var c in cases)
        {
            var title = c.Title.Replace('"', '\'');
            sb.AppendLine($"{c.CaseNumber},{c.Severity},{c.Status},{c.AffectedHost},{c.PrimaryActor},\"{c.MitreTags}\",\"{c.Assignee?.DisplayName}\",{c.CreatedAt:o},{c.SlaDueAt:o},\"{title}\"");
        }
        await audit.LogAsync(User.Identity?.Name ?? "unknown", "report.export_csv", "cases", "Success", $"{cases.Count} casos exportados.");
        return File(Encoding.UTF8.GetBytes(sb.ToString()), "text/csv; charset=utf-8", $"corpsiem-cases-{DateTime.Now:yyyyMMdd}.csv");
    }
}
