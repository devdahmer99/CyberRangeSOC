using CorpSOC.Web.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorpSOC.Web.Pages.Account;

public sealed class LogoutModel(AuditTrailService audit) : PageModel
{
    public async Task<IActionResult> OnPostAsync()
    {
        var user = User.Identity?.Name ?? "unknown";
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        await audit.LogAsync(user, "auth.logout", "web", "Success", "Sessão encerrada pelo usuário.");
        return RedirectToPage("/Account/Login");
    }

    public Task<IActionResult> OnGetAsync() => OnPostAsync();
}
