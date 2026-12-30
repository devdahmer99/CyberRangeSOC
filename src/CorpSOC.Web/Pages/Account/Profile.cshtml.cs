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

    [BindProperty] public string? PendingTotpSecret { get; set; }
    [BindProperty] public string? TotpVerifyCode { get; set; }
    public string? PendingTotpUri { get; set; }

    public async Task OnGetAsync(bool firstLogin = false)
    {
        FirstLogin = firstLogin;
        await LoadUserAsync();
    }

    public async Task<IActionResult> OnPostAsync() => await OnPostChangePasswordAsync();

    public async Task<IActionResult> OnPostChangePasswordAsync()
    {
        await LoadUserAsync();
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

        await audit.LogAsync(CurrentUser.Username, "auth.password_change", CurrentUser.Username, "Success", "Senha alterada pelo próprio usuário.");
        StatusMessage = "Senha atualizada com sucesso.";
        IsError = false;
        return Page();
    }

    public async Task<IActionResult> OnPostStartMfaAsync()
    {
        await LoadUserAsync();
        if (CurrentUser is null) return RedirectToPage("/Account/Login");

        PendingTotpSecret = TotpService.GenerateSecret();
        PendingTotpUri = TotpService.BuildProvisioningUri("CorpSIEM", CurrentUser.Username, PendingTotpSecret);
        return Page();
    }

    public async Task<IActionResult> OnPostEnableMfaAsync()
    {
        await LoadUserAsync();
        if (CurrentUser is null) return RedirectToPage("/Account/Login");

        if (string.IsNullOrWhiteSpace(PendingTotpSecret))
        {
            StatusMessage = "Gere uma nova chave MFA primeiro.";
            IsError = true;
            return Page();
        }

        if (!TotpService.VerifyCode(PendingTotpSecret, TotpVerifyCode))
        {
            PendingTotpUri = TotpService.BuildProvisioningUri("CorpSIEM", CurrentUser.Username, PendingTotpSecret);
            StatusMessage = "Código de 6 dígitos inválido. Confira o horário do dispositivo e tente novamente.";
            IsError = true;
            return Page();
        }

        CurrentUser.TotpSecret = PendingTotpSecret;
        CurrentUser.TotpEnabled = true;
        await db.SaveChangesAsync();
        await audit.LogAsync(CurrentUser.Username, "auth.mfa_enabled", CurrentUser.Username, "Success", "MFA (TOTP) ativado.");

        PendingTotpSecret = null;
        PendingTotpUri = null;
        StatusMessage = "MFA (TOTP) ativado com sucesso! Será solicitado no próximo login.";
        IsError = false;
        return Page();
    }

    public async Task<IActionResult> OnPostDisableMfaAsync()
    {
        await LoadUserAsync();
        if (CurrentUser is null) return RedirectToPage("/Account/Login");

        CurrentUser.TotpEnabled = false;
        CurrentUser.TotpSecret = null;
        await db.SaveChangesAsync();
        await audit.LogAsync(CurrentUser.Username, "auth.mfa_disabled", CurrentUser.Username, "Success", "MFA (TOTP) desativado.");

        StatusMessage = "MFA desativado.";
        IsError = false;
        return Page();
    }

    private async Task LoadUserAsync()
    {
        var uname = User.Identity?.Name ?? "";
        CurrentUser = await db.Users.FirstOrDefaultAsync(u => u.Username == uname);
    }
}
