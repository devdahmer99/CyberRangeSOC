using CorpSOC.Web.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Pages.Admin;

[Authorize(Roles = AppRoles.CanViewAudit)]
public sealed class AuditModel(CorpSocDbContext db) : PageModel
{
    public List<PlatformAuditLog> Logs { get; set; } = [];

    public async Task OnGetAsync()
    {
        Logs = await db.AuditLogs
            .OrderByDescending(l => l.Id)
            .Take(250)
            .ToListAsync();
    }
}
