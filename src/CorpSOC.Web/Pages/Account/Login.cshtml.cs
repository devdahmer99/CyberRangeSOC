using System.Security.Claims;
using CorpSOC.Web.Data;
using CorpSOC.Web.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Pages.Account;

[AllowAnonymous]
public sealed class LoginModel(
    CorpSocDbContext db,
    IPasswordHasher<AppUser> hasher,
    AuditTrailService audit) : PageModel
{
    [BindProperty] public string Username { get; set; } = string.Empty;
    [BindProperty] public string Password { get; set; } = string.Empty;
    [BindProperty] public bool RememberMe { get; set; }
    public string? ErrorMessage { get; set; }

    public IActionResult OnGet()
    {
        if (User.Identity?.IsAuthenticated == true)
            return RedirectToPage("/Index");
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string? returnUrl = null)
    {
        var uname = Username.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(uname) || string.IsNullOrEmpty(Password))
        {
            ErrorMessage = "Informe usuário e senha.";
            return Page();
        }

        var user = await db.Users.FirstOrDefaultAsync(u => u.Username.ToLower() == uname);
        if (user is null || !user.IsActive)
        {
            await audit.LogAsync(uname, "auth.login", "web", "Denied", "Usuário inexistente ou desativado.");
            ErrorMessage = "Credenciais inválidas.";
            return Page();
        }

        var verify = hasher.VerifyHashedPassword(user, user.PasswordHash, Password);
        if (verify == PasswordVerificationResult.Failed)
        {
            await audit.LogAsync(user.Username, "auth.login", "web", "Failure", "Senha incorreta.");
            ErrorMessage = "Credenciais inválidas.";
            return Page();
        }

        if (verify == PasswordVerificationResult.SuccessRehashNeeded)
        {
            user.PasswordHash = hasher.HashPassword(user, Password);
        }
        user.LastLoginAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync();

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(ClaimTypes.Name, user.Username),
            new("display_name", user.DisplayName),
            new(ClaimTypes.Email, user.Email),
            new(ClaimTypes.Role, user.Role)
        };
        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var props = new AuthenticationProperties
        {
            IsPersistent = RememberMe,
            ExpiresUtc = DateTimeOffset.UtcNow.AddHours(RememberMe ? 8 : 2)
        };

        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity), props);
        await audit.LogAsync(user.Username, "auth.login", "web", "Success", $"Login realizado com perfil {user.Role}.");

        if (user.MustChangePassword)
            return RedirectToPage("/Account/Profile", new { firstLogin = true });

        if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl))
            return LocalRedirect(returnUrl);

        return RedirectToPage("/Index");
    }
}
