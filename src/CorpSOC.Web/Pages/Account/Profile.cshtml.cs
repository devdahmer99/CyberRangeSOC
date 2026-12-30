using CorpSOC.Web.Data;
using CorpSOC.Web.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Pages.Account;

public sealed class ProfileModel(
    CorpSocDbContext db,
    IPasswordHasher<AppUser> hasher,
    AuditTrailService audit) : PageModel
{
    public AppUser? CurrentUser { get; set; }
    public bool FirstLogin { get; set; }
    public string? StatusMessage { get; set; }
    public bool IsError { get; set; }

    [BindProperty] public string CurrentPassword { get; set; } = string.Empty;
    [BindProperty] public string NewPassword { get; set; } = string.Empty;
    [BindProperty] public string ConfirmPassword { get; set; } = string.Empty;

    public async Task OnGetAsync(bool firstLogin = false)
    {
        FirstLogin = firstLogin;
        var uname = User.Identity?.Name ?? "";
        CurrentUser = await db.Users.FirstOrDefaultAsync(u => u.Username == uname);
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var uname = User.Identity?.Name ?? "";
        CurrentUser = await db.Users.FirstOrDefaultAsync(u => u.Username == uname);
        if (CurrentUser is null) return RedirectToPage("/Account/Login");

        if (hasher.VerifyHashedPassword(CurrentUser, CurrentUser.PasswordHash, CurrentPassword) == PasswordVerificationResult.Failed)
        {
            StatusMessage = "Senha atual incorreta.";
            IsError = true;
            return Page();
        }
        if (NewPassword.Length < 8 || NewPassword != ConfirmPassword)
        {
            StatusMessage = "A nova senha deve ter pelo menos 8 caracteres e coincidir com a confirmação.";
            IsError = true;
            return Page();
        }

        CurrentUser.PasswordHash = hasher.HashPassword(CurrentUser, NewPassword);
        CurrentUser.MustChangePassword = false;
        await db.SaveChangesAsync();

        await audit.LogAsync(uname, "auth.password_change", uname, "Success", "Senha alterada pelo próprio usuário.");
        StatusMessage = "Senha atualizada com sucesso.";
        IsError = false;
        return Page();
    }
}
