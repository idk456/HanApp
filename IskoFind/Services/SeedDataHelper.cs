using IskoFind.Data;
using IskoFind.Models.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace IskoFind.Services;

/// <summary>
/// Idempotent startup seeding and role reconciliation for local/test accounts.
/// Ensures designated admin accounts retain Admin role and standard test accounts
/// remain Student-only without creating duplicate user or student-number records.
/// </summary>
public static class SeedDataHelper
{
    public const string PrimaryAdminEmail = "testemail@iskolarngbayan.pup.edu.ph";
    public const string SecondaryStandardEmail = "claimant.test@iskolarngbayan.pup.edu.ph";

    public static async Task ReconcileAndSeedAsync(
        ApplicationDbContext dbContext,
        UserManager<ApplicationUser> userManager,
        RoleManager<IdentityRole> roleManager,
        IConfiguration configuration,
        bool isDevelopment,
        ILogger? logger = null)
    {
        await PupAuthHelper.EnsureRolesExistAsync(roleManager);

        if (isDevelopment)
        {
            var primaryEmail = configuration["HanappSeed:Email"];
            var primaryPassword = configuration["HanappSeed:Password"];
            if (!string.IsNullOrWhiteSpace(primaryEmail) &&
                !string.IsNullOrWhiteSpace(primaryPassword))
            {
                var configuredAdmin = bool.TryParse(
                    configuration["HanappSeed:MakeAdmin"],
                    out var enabled) && enabled;

                var makeAdmin = configuredAdmin ||
                    string.Equals(primaryEmail.Trim(), PrimaryAdminEmail, StringComparison.OrdinalIgnoreCase);

                await EnsureSeededUserAsync(
                    dbContext,
                    userManager,
                    primaryEmail.Trim(),
                    primaryPassword,
                    configuration["HanappSeed:FullName"],
                    configuration["HanappSeed:StudentNumber"],
                    makeAdmin: makeAdmin,
                    logger: logger);
            }

            var secondaryEmail = configuration["HanappSeed:SecondaryUser:Email"];
            var secondaryPassword = configuration["HanappSeed:SecondaryUser:Password"];
            if (!string.IsNullOrWhiteSpace(secondaryEmail) &&
                !string.IsNullOrWhiteSpace(secondaryPassword))
            {
                await EnsureSeededUserAsync(
                    dbContext,
                    userManager,
                    secondaryEmail.Trim(),
                    secondaryPassword,
                    configuration["HanappSeed:SecondaryUser:FullName"],
                    configuration["HanappSeed:SecondaryUser:StudentNumber"],
                    makeAdmin: false,
                    logger: logger);
            }
        }

        // Always reconcile existing HanAppDb accounts in any environment so accidental
        // role downgrades/escalations are corrected cleanly without duplicates.
        await ReconcileExistingUserRolesAsync(userManager, PrimaryAdminEmail, shouldBeAdmin: true, logger);
        await ReconcileExistingUserRolesAsync(userManager, SecondaryStandardEmail, shouldBeAdmin: false, logger);
    }

    private static async Task EnsureSeededUserAsync(
        ApplicationDbContext dbContext,
        UserManager<ApplicationUser> userManager,
        string email,
        string password,
        string? fullName,
        string? studentNumber,
        bool makeAdmin,
        ILogger? logger)
    {
        var user = await userManager.FindByEmailAsync(email);

        if (user == null)
        {
            var resolvedName = string.IsNullOrWhiteSpace(fullName) ? email : fullName.Trim();
            var normalizedStudentNumber = string.IsNullOrWhiteSpace(studentNumber) ? null : studentNumber.Trim();

            if (!string.IsNullOrEmpty(normalizedStudentNumber))
            {
                var studentNumberTaken = await dbContext.Users
                    .AsNoTracking()
                    .AnyAsync(u => u.StudentNumber == normalizedStudentNumber);

                if (studentNumberTaken)
                {
                    normalizedStudentNumber = null;
                }
            }

            user = new ApplicationUser
            {
                UserName = email,
                Email = email,
                EmailConfirmed = true,
                FullName = resolvedName,
                StudentNumber = normalizedStudentNumber,
                Campus = "PUP Sta. Mesa (Main Campus)",
                College = "Polytechnic University of the Philippines",
                ProgramYear = "PUP Iskolar",
                AvatarUrl = $"https://api.dicebear.com/7.x/avataaars/svg?seed={Uri.EscapeDataString(resolvedName)}",
                IsSuspended = false,
                CreatedAt = DateTime.UtcNow
            };

            var createResult = await userManager.CreateAsync(user, password);
            if (!createResult.Succeeded)
            {
                throw new InvalidOperationException(string.Join(
                    "; ",
                    createResult.Errors.Select(e => e.Description)));
            }

            logger?.LogInformation("Created seeded local account: {Email}", email);
        }
        else
        {
            var updated = false;

            if (!user.EmailConfirmed)
            {
                user.EmailConfirmed = true;
                updated = true;
            }

            if (user.IsSuspended)
            {
                user.IsSuspended = false;
                updated = true;
            }

            if (updated)
            {
                await userManager.UpdateAsync(user);
            }

            if (!await userManager.HasPasswordAsync(user))
            {
                var pwdResult = await userManager.AddPasswordAsync(user, password);
                if (!pwdResult.Succeeded)
                {
                    throw new InvalidOperationException(string.Join(
                        "; ",
                        pwdResult.Errors.Select(e => e.Description)));
                }

                logger?.LogInformation("Added local password to existing account: {Email}", email);
            }
        }

        await EnsureRolesForUserAsync(userManager, user, makeAdmin, logger);
    }

    private static async Task ReconcileExistingUserRolesAsync(
        UserManager<ApplicationUser> userManager,
        string email,
        bool shouldBeAdmin,
        ILogger? logger)
    {
        var user = await userManager.FindByEmailAsync(email);
        if (user == null)
        {
            return;
        }

        await EnsureRolesForUserAsync(userManager, user, shouldBeAdmin, logger);
    }

    private static async Task EnsureRolesForUserAsync(
        UserManager<ApplicationUser> userManager,
        ApplicationUser user,
        bool shouldBeAdmin,
        ILogger? logger)
    {
        if (!await userManager.IsInRoleAsync(user, PupAuthHelper.RoleStudent))
        {
            var res = await userManager.AddToRoleAsync(user, PupAuthHelper.RoleStudent);
            if (!res.Succeeded)
            {
                throw new InvalidOperationException(string.Join("; ", res.Errors.Select(e => e.Description)));
            }
        }

        var currentlyAdmin = await userManager.IsInRoleAsync(user, PupAuthHelper.RoleAdmin);
        if (shouldBeAdmin && !currentlyAdmin)
        {
            var res = await userManager.AddToRoleAsync(user, PupAuthHelper.RoleAdmin);
            if (!res.Succeeded)
            {
                throw new InvalidOperationException(string.Join("; ", res.Errors.Select(e => e.Description)));
            }

            logger?.LogInformation("Ensured Admin role for {Email}", user.Email);
        }
        else if (!shouldBeAdmin && currentlyAdmin)
        {
            var res = await userManager.RemoveFromRoleAsync(user, PupAuthHelper.RoleAdmin);
            if (!res.Succeeded)
            {
                throw new InvalidOperationException(string.Join("; ", res.Errors.Select(e => e.Description)));
            }

            logger?.LogInformation("Removed Admin role from standard user {Email}", user.Email);
        }
    }
}
