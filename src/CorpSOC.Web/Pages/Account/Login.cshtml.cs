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
    LdapAuthService ldap,
    AuditTrailService audit) : PageModel
{
    private const int MaxFailedAttempts = 5;
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

    [BindProperty] public string Username { get; set; } = string.Empty;
    [BindProperty] public string Password { get; set; } = string.Empty;
    [BindProperty] public string? TotpCode { get; set; }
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

        // Fluxo LDAP / Active Directory (quando Ldap:Enabled = true)
        if (ldap.IsEnabled && (user is null || user.IsDomainAccount))
        {
            var adResult = ldap.Authenticate(Username.Trim(), Password);
            if (!adResult.Succeeded)
            {
                await audit.LogAsync(uname, "auth.ldap_failed", "ad", "Denied", adResult.Error ?? "Bind LDAP rejeitado.");
                ErrorMessage = "Credenciais de domínio inválidas.";
                return Page();
            }

            if (user is null)
            {
                user = new AppUser
                {
                    Username = uname,
                    DisplayName = adResult.DisplayName ?? uname,
                    Email = adResult.Email ?? string.Empty,
                    Role = adResult.MappedRole,
                    PasswordHash = "LDAP_MANAGED",
                    IsActive = true,
                    IsDomainAccount = true
                };
                db.Users.Add(user);
            }
            else
            {
                user.DisplayName = adResult.DisplayName ?? user.DisplayName;
                user.Email = adResult.Email ?? user.Email;
                user.Role = adResult.MappedRole;
            }
            await db.SaveChangesAsync();
            await audit.LogAsync(user.Username, "auth.ldap_login", "ad", "Success", $"Bind AD OK -> role {user.Role}.");
        }
        else
        {
            if (user is null || !user.IsActive)
            {
                await audit.LogAsync(uname, "auth.login", "web", "Denied", "Usuário inexistente ou desativado.");
                ErrorMessage = "Credenciais inválidas.";
                return Page();
            }

            if (user.LockoutUntil.HasValue && user.LockoutUntil.Value > DateTimeOffset.UtcNow)
            {
                var mins = Math.Max(1, (int)Math.Ceiling((user.LockoutUntil.Value - DateTimeOffset.UtcNow).TotalMinutes));
                await audit.LogAsync(user.Username, "auth.login_blocked", "web", "Denied", $"Conta bloqueada por {mins} min.");
                ErrorMessage = $"Conta temporariamente bloqueada por excesso de tentativas. Tente novamente em {mins} minuto(s).";
                return Page();
            }

            var verify = hasher.VerifyHashedPassword(user, user.PasswordHash, Password);
            if (verify == PasswordVerificationResult.Failed)
            {
                user.FailedLoginCount++;
                if (user.FailedLoginCount >= MaxFailedAttempts)
                {
                    user.LockoutUntil = DateTimeOffset.UtcNow.Add(LockoutDuration);
                    user.FailedLoginCount = 0;
                    await db.SaveChangesAsync();
                    await audit.LogAsync(user.Username, "auth.lockout", "web", "Denied", $"Conta bloqueada por {LockoutDuration.TotalMinutes} min após {MaxFailedAttempts} falhas.");
                    ErrorMessage = $"Conta bloqueada por {LockoutDuration.TotalMinutes} minutos após {MaxFailedAttempts} tentativas inválidas.";
                    return Page();
                }

                await db.SaveChangesAsync();
                await audit.LogAsync(user.Username, "auth.login", "web", "Failure", $"Senha incorreta ({user.FailedLoginCount}/{MaxFailedAttempts}).");
                ErrorMessage = "Credenciais inválidas.";
                return Page();
            }

            if (verify == PasswordVerificationResult.SuccessRehashNeeded)
            {
                user.PasswordHash = hasher.HashPassword(user, Password);
            }
        }

        if (user.TotpEnabled && !string.IsNullOrWhiteSpace(user.TotpSecret))
        {
            if (!TotpService.VerifyCode(user.TotpSecret, TotpCode))
            {
                user.FailedLoginCount++;
                await db.SaveChangesAsync();
                await audit.LogAsync(user.Username, "auth.mfa_failed", "web", "Denied", "Código TOTP inválido ou ausente.");
                ErrorMessage = "Código MFA (6 dígitos) inválido ou ausente.";
                return Page();
            }
        }

        user.FailedLoginCount = 0;
        user.LockoutUntil = null;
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
