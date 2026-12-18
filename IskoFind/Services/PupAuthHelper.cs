using System.Globalization;
using System.Security.Claims;
using IskoFind.Data;
using IskoFind.Models.Entities;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace IskoFind.Services
{
    /// <summary>
    /// Shared claim-extraction, PUP institutional domain validation, Microsoft Entra ID
    /// persistent user provisioning, and cookie/session principal helpers.
    /// </summary>
    public static class PupAuthHelper
    {
        public const string SessionKeyUserId = "IskoFind_UserId";
        public const string SessionKeyViewMode = "IskoFind_ViewMode";
        public const string ViewModeStudent = "student";
        public const string ViewModeAdmin = "admin";
        public const string PupStudentDomain = "@iskolarngbayan.pup.edu.ph";
        public const string PlaceholderClientId = "00000000-0000-0000-0000-000000000000";

        public const string RoleStudent = "Student";
        public const string RoleAdmin = "Admin";

        private static readonly string[] EmailClaimTypes =
        {
            "preferred_username",
            "upn",
            "email",
            System.Security.Claims.ClaimTypes.Email,
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
            System.Security.Claims.ClaimTypes.Upn,
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
            "unique_name"
        };

        private static readonly string[] ObjectIdClaimTypes =
        {
            "oid",
            "http://schemas.microsoft.com/identity/claims/objectidentifier"
        };

        private static readonly string[] TenantIdClaimTypes =
        {
            "tid",
            "http://schemas.microsoft.com/identity/claims/tenantid"
        };

        public static bool IsAzureAdConfigured(IConfiguration configuration)
        {
            var clientId = configuration["AzureAd:ClientId"]?.Trim();
            return !string.IsNullOrWhiteSpace(clientId)
                   && !clientId.Equals(PlaceholderClientId, StringComparison.OrdinalIgnoreCase)
                   && !clientId.StartsWith("YOUR_", StringComparison.OrdinalIgnoreCase);
        }

        public static string? ExtractEmail(ClaimsPrincipal? principal)
        {
            if (principal == null) return null;

            foreach (var claimType in EmailClaimTypes)
            {
                var value = principal.FindFirst(claimType)?.Value?.Trim();
                if (!string.IsNullOrWhiteSpace(value) && value.Contains('@'))
                {
                    return value;
                }
            }

            var nameValue = principal.FindFirst(System.Security.Claims.ClaimTypes.Name)?.Value?.Trim();
            if (!string.IsNullOrWhiteSpace(nameValue) && nameValue.Contains('@'))
            {
                return nameValue;
            }

            return null;
        }

        public static string? ExtractEntraObjectId(ClaimsPrincipal? principal)
        {
            if (principal == null) return null;

            foreach (var claimType in ObjectIdClaimTypes)
            {
                var value = principal.FindFirst(claimType)?.Value?.Trim();
                if (!string.IsNullOrWhiteSpace(value))
                {
                    return value;
                }
            }

            return null;
        }

        public static string? ExtractEntraTenantId(ClaimsPrincipal? principal)
        {
            if (principal == null) return null;

            foreach (var claimType in TenantIdClaimTypes)
            {
                var value = principal.FindFirst(claimType)?.Value?.Trim();
                if (!string.IsNullOrWhiteSpace(value))
                {
                    return value;
                }
            }

            return null;
        }

        public static string ExtractDisplayName(ClaimsPrincipal? principal, string email)
        {
            var rawName = principal?.FindFirst("name")?.Value?.Trim()
                          ?? principal?.FindFirst(System.Security.Claims.ClaimTypes.Name)?.Value?.Trim()
                          ?? principal?.FindFirst("given_name")?.Value?.Trim();

            if (!string.IsNullOrWhiteSpace(rawName) && !rawName.Contains('@'))
            {
                return rawName;
            }

            var localPart = email.Split('@')[0].Replace('.', ' ').Replace('_', ' ').Replace('-', ' ');
            return string.IsNullOrWhiteSpace(localPart)
                ? "PUP Iskolar"
                : CultureInfo.CurrentCulture.TextInfo.ToTitleCase(localPart.ToLowerInvariant());
        }

        public static bool IsValidPupStudentEmail(string? email)
        {
            if (string.IsNullOrWhiteSpace(email)) return false;
            var trimmed = email.Trim();
            var atIndex = trimmed.IndexOf('@');
            return atIndex > 0
                   && atIndex == trimmed.LastIndexOf('@')
                   && !trimmed.Contains(' ')
                   && trimmed.EndsWith(PupStudentDomain, StringComparison.OrdinalIgnoreCase);
        }

        public static string NormalizeItemType(string? rawType)
        {
            if (string.Equals(rawType, "missing", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(rawType, "lost", StringComparison.OrdinalIgnoreCase))
            {
                return "lost";
            }

            return "found";
        }

        public static bool IsStudentPreviewMode(HttpContext? httpContext)
        {
            var session = httpContext?.Features.Get<ISessionFeature>()?.Session;
            if (session == null) return false;

            var mode = session.GetString(SessionKeyViewMode);
            return string.Equals(mode, ViewModeStudent, StringComparison.OrdinalIgnoreCase);
        }

        public static async Task<bool> IsEffectiveAdminViewAsync(
            HttpContext? httpContext,
            UserManager<ApplicationUser> userManager,
            ApplicationUser? user)
        {
            if (user == null || user.IsSuspended) return false;
            var isRealAdmin = await userManager.IsInRoleAsync(user, RoleAdmin);
            if (!isRealAdmin) return false;

            return !IsStudentPreviewMode(httpContext);
        }

        public static async Task EnsureRolesExistAsync(RoleManager<IdentityRole> roleManager)
        {
            if (!await roleManager.RoleExistsAsync(RoleStudent))
            {
                await roleManager.CreateAsync(new IdentityRole(RoleStudent));
            }

            if (!await roleManager.RoleExistsAsync(RoleAdmin))
            {
                await roleManager.CreateAsync(new IdentityRole(RoleAdmin));
            }
        }

        public static async Task<ApplicationUser?> FindOrCreateEntraUserAsync(
            ApplicationDbContext dbContext,
            UserManager<ApplicationUser> userManager,
            RoleManager<IdentityRole> roleManager,
            string email,
            string? displayName = null,
            string? entraObjectId = null,
            string? entraTenantId = null)
        {
            var normalizedEmail = email.Trim();
            var normalizedOid = string.IsNullOrWhiteSpace(entraObjectId) ? null : entraObjectId.Trim();
            var normalizedTid = string.IsNullOrWhiteSpace(entraTenantId) ? null : entraTenantId.Trim();

            if (string.IsNullOrEmpty(normalizedOid) || !IsValidPupStudentEmail(normalizedEmail))
            {
                return null;
            }

            var existingByOid = await dbContext.Users
                .FirstOrDefaultAsync(u => u.EntraObjectId == normalizedOid);

            if (existingByOid != null)
            {
                if (existingByOid.IsSuspended)
                {
                    return null;
                }

                if (!string.IsNullOrEmpty(existingByOid.EntraTenantId) &&
                    !string.IsNullOrEmpty(normalizedTid) &&
                    !string.Equals(existingByOid.EntraTenantId, normalizedTid, StringComparison.OrdinalIgnoreCase))
                {
                    return null;
                }

                var updated = false;

                if (string.IsNullOrEmpty(existingByOid.EntraTenantId) && !string.IsNullOrEmpty(normalizedTid))
                {
                    existingByOid.EntraTenantId = normalizedTid;
                    updated = true;
                }

                if (!string.Equals(existingByOid.Email, normalizedEmail, StringComparison.OrdinalIgnoreCase))
                {
                    var emailOwner = await userManager.FindByEmailAsync(normalizedEmail);
                    if (emailOwner != null && emailOwner.Id != existingByOid.Id)
                    {
                        return null;
                    }

                    existingByOid.Email = normalizedEmail;
                    existingByOid.UserName = normalizedEmail;
                    existingByOid.NormalizedEmail = normalizedEmail.ToUpperInvariant();
                    existingByOid.NormalizedUserName = normalizedEmail.ToUpperInvariant();
                    existingByOid.SecurityStamp = Guid.NewGuid().ToString();
                    updated = true;
                }

                if (!string.IsNullOrWhiteSpace(displayName) && string.IsNullOrWhiteSpace(existingByOid.FullName))
                {
                    existingByOid.FullName = displayName.Trim();
                    updated = true;
                }

                if (!existingByOid.EmailConfirmed)
                {
                    existingByOid.EmailConfirmed = true;
                    updated = true;
                }

                if (updated)
                {
                    await dbContext.SaveChangesAsync();
                }

                return existingByOid;
            }

            var existingByEmail = await userManager.FindByEmailAsync(normalizedEmail);
            if (existingByEmail != null)
            {
                if (existingByEmail.IsSuspended)
                {
                    return null;
                }

                // Never link an external identity if the account is already bound to a different Entra object ID or tenant.
                if (!string.IsNullOrEmpty(existingByEmail.EntraObjectId) &&
                    !string.Equals(existingByEmail.EntraObjectId, normalizedOid, StringComparison.Ordinal))
                {
                    return null;
                }

                if (!string.IsNullOrEmpty(existingByEmail.EntraTenantId) &&
                    !string.IsNullOrEmpty(normalizedTid) &&
                    !string.Equals(existingByEmail.EntraTenantId, normalizedTid, StringComparison.OrdinalIgnoreCase))
                {
                    return null;
                }

                // Do not auto-link an external Entra token to an existing verified local password account solely by email.
                if (existingByEmail.EmailConfirmed && !string.IsNullOrEmpty(existingByEmail.PasswordHash))
                {
                    return null;
                }

                // Unverified local account pre-registration: clear the unverified local password and bind Entra identity.
                if (!existingByEmail.EmailConfirmed && !string.IsNullOrEmpty(existingByEmail.PasswordHash))
                {
                    existingByEmail.PasswordHash = null;
                }

                existingByEmail.EntraObjectId = normalizedOid;
                if (!string.IsNullOrEmpty(normalizedTid))
                {
                    existingByEmail.EntraTenantId = normalizedTid;
                }
                existingByEmail.EmailConfirmed = true;
                existingByEmail.SecurityStamp = Guid.NewGuid().ToString();
                if (!string.IsNullOrWhiteSpace(displayName) && string.IsNullOrWhiteSpace(existingByEmail.FullName))
                {
                    existingByEmail.FullName = displayName.Trim();
                }

                await dbContext.SaveChangesAsync();
                return existingByEmail;
            }

            if (!IsValidPupStudentEmail(normalizedEmail))
            {
                return null;
            }

            await EnsureRolesExistAsync(roleManager);

            var resolvedName = string.IsNullOrWhiteSpace(displayName)
                ? ExtractDisplayName(null, normalizedEmail)
                : displayName.Trim();

            var created = new ApplicationUser
            {
                UserName = normalizedEmail,
                Email = normalizedEmail,
                EmailConfirmed = true,
                FullName = resolvedName,
                EntraObjectId = normalizedOid,
                EntraTenantId = normalizedTid,
                Campus = "PUP Sta. Mesa (Main Campus)",
                College = "Polytechnic University of the Philippines",
                ProgramYear = "PUP Iskolar",
                AvatarUrl = $"https://api.dicebear.com/7.x/avataaars/svg?seed={Uri.EscapeDataString(resolvedName)}",
                IsSuspended = false,
                CreatedAt = DateTime.UtcNow
            };

            var createResult = await userManager.CreateAsync(created);
            if (!createResult.Succeeded)
            {
                return null;
            }

            await userManager.AddToRoleAsync(created, RoleStudent);
            return created;
        }

        public static async Task<ClaimsPrincipal> BuildCookiePrincipalAsync(
            UserManager<ApplicationUser> userManager,
            ApplicationUser user)
        {
            var roles = await userManager.GetRolesAsync(user);

            var claims = new List<System.Security.Claims.Claim>
            {
                new(System.Security.Claims.ClaimTypes.NameIdentifier, user.Id),
                new(System.Security.Claims.ClaimTypes.Name, user.FullName),
                new(System.Security.Claims.ClaimTypes.Email, user.Email ?? string.Empty),
                new("preferred_username", user.Email ?? string.Empty)
            };

            if (!string.IsNullOrWhiteSpace(user.EntraObjectId))
            {
                claims.Add(new System.Security.Claims.Claim("oid", user.EntraObjectId));
            }

            if (!string.IsNullOrWhiteSpace(user.SecurityStamp))
            {
                claims.Add(new System.Security.Claims.Claim("AspNet.Identity.SecurityStamp", user.SecurityStamp));
            }

            foreach (var role in roles)
            {
                claims.Add(new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Role, role));
            }

            if (roles.Count == 0)
            {
                claims.Add(new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Role, RoleStudent));
            }

            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            return new ClaimsPrincipal(identity);
        }

        public static async Task<ApplicationUser?> ResolveCurrentUserAsync(
            HttpContext httpContext,
            ClaimsPrincipal? principal,
            ApplicationDbContext dbContext,
            UserManager<ApplicationUser> userManager,
            RoleManager<IdentityRole> roleManager)
        {
            if (principal?.Identity?.IsAuthenticated != true)
            {
                httpContext.Session.Remove(SessionKeyUserId);
                return null;
            }

            var nameId = principal.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value;
            if (!string.IsNullOrWhiteSpace(nameId))
            {
                var cookieUser = await dbContext.Users
                    .FirstOrDefaultAsync(u => u.Id == nameId);

                if (cookieUser != null)
                {
                    if (cookieUser.IsSuspended)
                    {
                        httpContext.Session.Remove(SessionKeyUserId);
                        return null;
                    }

                    httpContext.Session.SetString(SessionKeyUserId, cookieUser.Id);
                    return cookieUser;
                }
            }

            var oid = ExtractEntraObjectId(principal);
            var claimEmail = ExtractEmail(principal);

            if (!string.IsNullOrWhiteSpace(oid) || !string.IsNullOrWhiteSpace(claimEmail))
            {
                ApplicationUser? user = null;

                if (!string.IsNullOrWhiteSpace(oid))
                {
                    user = await dbContext.Users
                        .FirstOrDefaultAsync(u => u.EntraObjectId == oid);
                }

                if (user == null && !string.IsNullOrWhiteSpace(claimEmail) && IsValidPupStudentEmail(claimEmail))
                {
                    var displayName = ExtractDisplayName(principal, claimEmail);
                    var tid = ExtractEntraTenantId(principal);
                    user = await FindOrCreateEntraUserAsync(
                        dbContext,
                        userManager,
                        roleManager,
                        claimEmail,
                        displayName,
                        oid,
                        tid);
                }

                if (user != null)
                {
                    if (user.IsSuspended)
                    {
                        httpContext.Session.Remove(SessionKeyUserId);
                        return null;
                    }

                    httpContext.Session.SetString(SessionKeyUserId, user.Id);
                    return user;
                }
            }

            httpContext.Session.Remove(SessionKeyUserId);
            return null;
        }
    }
}