using CorpSOC.Web.Data;
using CorpSOC.Web.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace CorpSOC.Web.Pages.Admin;

[Authorize(Roles = AppRoles.Admin)]
public sealed class UsersModel(
    CorpSocDbContext db,
    IPasswordHasher<AppUser> hasher,
    AuditTrailService audit) : PageModel
{
    public List<AppUser> Users { get; set; } = [];
    public string? StatusMessage { get; set; }
    public bool IsError { get; set; }

    [BindProperty] public string NewUsername { get; set; } = string.Empty;
    [BindProperty] public string NewDisplayName { get; set; } = string.Empty;
    [BindProperty] public string NewEmail { get; set; } = string.Empty;
    [BindProperty] public string NewRole { get; set; } = AppRoles.AnalystL1;
    [BindProperty] public string NewPassword { get; set; } = string.Empty;

    public async Task OnGetAsync() => Users = await db.Users.OrderBy(u => u.Username).ToListAsync();

    public async Task<IActionResult> OnPostCreateAsync()
    {
        var uname = NewUsername.Trim().ToLowerInvariant();
        if (await db.Users.AnyAsync(u => u.Username.ToLower() == uname))
        {
            StatusMessage = $"O usuário '{uname}' já existe.";
            IsError = true;
            await OnGetAsync();
            return Page();
        }
        if (NewPassword.Length < 8)
        {
            StatusMessage = "A senha deve ter no mínimo 8 caracteres.";
            IsError = true;
            await OnGetAsync();
            return Page();
        }

        var user = new AppUser
        {
            Username = uname,
            DisplayName = NewDisplayName.Trim(),
            Email = NewEmail.Trim(),
            Role = AppRoles.All.Contains(NewRole) ? NewRole : AppRoles.ReadOnly,
            PasswordHash = string.Empty,
            IsActive = true
        };
        user.PasswordHash = hasher.HashPassword(user, NewPassword);
        db.Users.Add(user);
        await db.SaveChangesAsync();

        await audit.LogAsync(User.Identity?.Name ?? "admin", "user.create", uname, "Success", $"Criado com perfil {user.Role}.");
        StatusMessage = $"Usuário '{uname}' criado com sucesso.";
        await OnGetAsync();
        return Page();
    }

    public async Task<IActionResult> OnPostChangeRoleAsync(int userId, string role)
    {
        var u = await db.Users.FindAsync(userId);
        if (u is not null && AppRoles.All.Contains(role))
        {
            var old = u.Role;
            u.Role = role;
            await db.SaveChangesAsync();
            await audit.LogAsync(User.Identity?.Name ?? "admin", "user.role_change", u.Username, "Success", $"{old} → {role}");
            StatusMessage = $"Perfil de '{u.Username}' alterado para {role}.";
        }
        await OnGetAsync();
        return Page();
    }

    public async Task<IActionResult> OnPostToggleActiveAsync(int userId)
    {
        var u = await db.Users.FindAsync(userId);
        if (u is not null)
        {
            if (u.Username == User.Identity?.Name && u.IsActive)
            {
                StatusMessage = "Você não pode desativar a própria conta logada.";
                IsError = true;
            }
            else
            {
                u.IsActive = !u.IsActive;
                await db.SaveChangesAsync();
                await audit.LogAsync(User.Identity?.Name ?? "admin", "user.toggle_active", u.Username, "Success", $"IsActive={u.IsActive}");
                StatusMessage = $"Usuário '{u.Username}' agora está {(u.IsActive ? "ATIVO" : "INATIVO")}.";
            }
        }
        await OnGetAsync();
        return Page();
    }
}
