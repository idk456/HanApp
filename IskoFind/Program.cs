using System.Security.Claims;
using IskoFind.Data;
using IskoFind.Models.Entities;
using IskoFind.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using SecurityClaim = System.Security.Claims.Claim;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();
builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(options =>
{
    options.IdleTimeout = TimeSpan.FromHours(2);
    options.Cookie.HttpOnly = true;
    options.Cookie.IsEssential = true;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.Cookie.SecurePolicy = builder.Environment.IsDevelopment()
        ? CookieSecurePolicy.SameAsRequest
        : CookieSecurePolicy.Always;
});

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? throw new InvalidOperationException("Connection string 'DefaultConnection' not found.");

builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlServer(
        connectionString,
        sqlOptions => sqlOptions.EnableRetryOnFailure(
            maxRetryCount: 5,
            maxRetryDelay: TimeSpan.FromSeconds(10),
            errorNumbersToAdd: null)));

builder.Services.AddIdentityCore<ApplicationUser>(options =>
{
    options.User.RequireUniqueEmail = true;
    options.Password.RequiredLength = 6;
    options.Password.RequireNonAlphanumeric = false;
    options.Password.RequireUppercase = false;
})
    .AddRoles<IdentityRole>()
    .AddEntityFrameworkStores<ApplicationDbContext>()
    .AddDefaultTokenProviders();

var azureAd = builder.Configuration.GetSection("AzureAd");
var instance = (azureAd["Instance"] ?? "https://login.microsoftonline.com/").TrimEnd('/');
var tenantId = string.IsNullOrWhiteSpace(azureAd["TenantId"]) ? "common" : azureAd["TenantId"]!.Trim();
var clientId = string.IsNullOrWhiteSpace(azureAd["ClientId"])
    ? PupAuthHelper.PlaceholderClientId
    : azureAd["ClientId"]!.Trim();
var clientSecret = azureAd["ClientSecret"]?.Trim();
var callbackPath = string.IsNullOrWhiteSpace(azureAd["CallbackPath"]) ? "/signin-oidc" : azureAd["CallbackPath"]!.Trim();

builder.Services.AddAuthentication(options =>
{
    options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
})
.AddCookie(options =>
{
    options.LoginPath = "/";
    options.AccessDeniedPath = "/Account/AccessDenied";
    options.Cookie.HttpOnly = true;
    options.Cookie.IsEssential = true;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.Cookie.SecurePolicy = builder.Environment.IsDevelopment()
        ? CookieSecurePolicy.SameAsRequest
        : CookieSecurePolicy.Always;
    options.ExpireTimeSpan = TimeSpan.FromHours(2);
    options.SlidingExpiration = true;

    options.Events = new CookieAuthenticationEvents
    {
        OnValidatePrincipal = async context =>
        {
            var userId = context.Principal?.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrWhiteSpace(userId))
            {
                context.RejectPrincipal();
                return;
            }

            var dbContext = context.HttpContext.RequestServices.GetRequiredService<ApplicationDbContext>();
            var userState = await dbContext.Users
                .AsNoTracking()
                .Where(u => u.Id == userId)
                .Select(u => new { u.IsSuspended, u.SecurityStamp })
                .FirstOrDefaultAsync();

            var cookieStamp = context.Principal?.FindFirstValue("AspNet.Identity.SecurityStamp");
            var stampMismatch = !string.IsNullOrWhiteSpace(userState?.SecurityStamp) &&
                                !string.Equals(cookieStamp, userState.SecurityStamp, StringComparison.Ordinal);

            if (userState == null || userState.IsSuspended || stampMismatch)
            {
                context.RejectPrincipal();
                context.HttpContext.Session.Remove(PupAuthHelper.SessionKeyUserId);
                await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            }
        }
    };
})
.AddOpenIdConnect(OpenIdConnectDefaults.AuthenticationScheme, options =>
{
    options.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.Authority = $"{instance}/{tenantId}/v2.0";
    options.ClientId = clientId;
    if (!string.IsNullOrWhiteSpace(clientSecret))
    {
        options.ClientSecret = clientSecret;
        options.ResponseType = OpenIdConnectResponseType.Code;
    }
    else
    {
        options.ResponseType = OpenIdConnectResponseType.IdToken;
    }

    options.CallbackPath = callbackPath;
    options.SaveTokens = true;
    options.GetClaimsFromUserInfoEndpoint = false;
    options.MapInboundClaims = false;

    options.Scope.Clear();
    options.Scope.Add("openid");
    options.Scope.Add("profile");
    options.Scope.Add("email");

    var allowedTenants = azureAd.GetSection("AllowedTenantIds").Get<string[]>()
        ?.Where(t => !string.IsNullOrWhiteSpace(t))
        .Select(t => t.Trim())
        .ToHashSet(StringComparer.OrdinalIgnoreCase)
        ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    options.TokenValidationParameters.NameClaimType = "name";
    options.TokenValidationParameters.RoleClaimType = ClaimTypes.Role;
    options.TokenValidationParameters.ValidateIssuer = true;
    if (tenantId.Equals("common", StringComparison.OrdinalIgnoreCase) ||
        tenantId.Equals("organizations", StringComparison.OrdinalIgnoreCase))
    {
        options.TokenValidationParameters.IssuerValidator = (issuer, securityToken, validationParameters) =>
        {
            string? tid = securityToken switch
            {
                JsonWebToken jwt when jwt.TryGetPayloadValue<string>("tid", out var t) => t,
                System.IdentityModel.Tokens.Jwt.JwtSecurityToken jwtSec => jwtSec.Claims.FirstOrDefault(c => c.Type == "tid")?.Value,
                _ => null
            };

            if (string.IsNullOrWhiteSpace(tid) || !Guid.TryParse(tid, out _))
            {
                throw new SecurityTokenInvalidIssuerException("Token is missing a valid Entra tenant identifier (tid).");
            }

            if (allowedTenants.Count > 0 && !allowedTenants.Contains(tid))
            {
                throw new SecurityTokenInvalidIssuerException("Token tenant is not in the configured AllowedTenantIds list.");
            }

            var expectedIssuer = $"{instance}/{tid}/v2.0";
            if (!string.Equals(issuer?.TrimEnd('/'), expectedIssuer.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
            {
                throw new SecurityTokenInvalidIssuerException($"Token issuer '{issuer}' does not match expected Entra tenant issuer.");
            }

            return issuer!;
        };
    }

    options.Events = new OpenIdConnectEvents
    {
        OnTokenValidated = async context =>
        {
            var services = context.HttpContext.RequestServices;
            var logger = services
                .GetRequiredService<ILoggerFactory>()
                .CreateLogger("MicrosoftOidc");
            var tempDataFactory = services
                .GetRequiredService<ITempDataDictionaryFactory>();

            var entraTenantId = PupAuthHelper.ExtractEntraTenantId(context.Principal);
            if (string.IsNullOrWhiteSpace(entraTenantId) ||
                (!tenantId.Equals("common", StringComparison.OrdinalIgnoreCase) &&
                 !tenantId.Equals("organizations", StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(entraTenantId, tenantId, StringComparison.OrdinalIgnoreCase)) ||
                (allowedTenants.Count > 0 && !allowedTenants.Contains(entraTenantId)))
            {
                logger.LogWarning("Rejected Microsoft sign-in for unauthorized Entra tenant: {TenantId}", entraTenantId ?? "(none)");
                var tempData = tempDataFactory.GetTempData(context.HttpContext);
                tempData["ToastError"] = "Access denied: Your Microsoft Entra tenant is not authorized.";
                tempData.Save();
                context.Fail("Unauthorized Entra tenant.");
                return;
            }

            var email = PupAuthHelper.ExtractEmail(context.Principal);
            if (!PupAuthHelper.IsValidPupStudentEmail(email))
            {
                var rejectedEmail = string.IsNullOrWhiteSpace(email) ? "(no email claim returned)" : email;
                logger.LogWarning("Rejected Microsoft sign-in for non-PUP email: {Email}", rejectedEmail);

                var tempData = tempDataFactory.GetTempData(context.HttpContext);
                tempData["ToastError"] = "Access denied: Only official @iskolarngbayan.pup.edu.ph accounts are allowed.";
                tempData.Save();

                context.Fail("Only @iskolarngbayan.pup.edu.ph accounts are allowed.");
                return;
            }

            var dbContext = services.GetRequiredService<ApplicationDbContext>();
            var userManager = services.GetRequiredService<UserManager<ApplicationUser>>();
            var roleManager = services.GetRequiredService<RoleManager<IdentityRole>>();

            var displayName = PupAuthHelper.ExtractDisplayName(context.Principal, email!);
            var entraObjectId = PupAuthHelper.ExtractEntraObjectId(context.Principal);

            var user = await PupAuthHelper.FindOrCreateEntraUserAsync(
                dbContext,
                userManager,
                roleManager,
                email!,
                displayName,
                entraObjectId,
                entraTenantId);

            if (user == null)
            {
                logger.LogError("Failed to provision or resolve database user for PUP email {Email}.", email);

                var tempData = tempDataFactory.GetTempData(context.HttpContext);
                tempData["ToastError"] = "Unable to complete account sign-in. Please try again.";
                tempData.Save();

                context.Fail("Unable to provision user account.");
                return;
            }

            if (user.IsSuspended)
            {
                logger.LogWarning("Rejected Microsoft sign-in for suspended account {Email}.", user.Email);

                var tempData = tempDataFactory.GetTempData(context.HttpContext);
                tempData["ToastError"] = "This account is currently suspended by OSAS Moderation.";
                tempData.Save();

                context.Fail("Account is suspended.");
                return;
            }

            // Normalize claims on the cookie principal so NameIdentifier and Role claims match ASP.NET Core Identity
            if (context.Principal?.Identity is ClaimsIdentity identity)
            {
                var existingNameId = identity.FindFirst(ClaimTypes.NameIdentifier);
                if (existingNameId != null)
                {
                    identity.RemoveClaim(existingNameId);
                }
                identity.AddClaim(new SecurityClaim(ClaimTypes.NameIdentifier, user.Id));

                if (!identity.HasClaim(c => c.Type == ClaimTypes.Email))
                    identity.AddClaim(new SecurityClaim(ClaimTypes.Email, user.Email ?? email!));

                if (!identity.HasClaim(c => c.Type == ClaimTypes.Name))
                    identity.AddClaim(new SecurityClaim(ClaimTypes.Name, user.FullName));

                if (!string.IsNullOrWhiteSpace(user.EntraObjectId) && !identity.HasClaim(c => c.Type == "oid"))
                    identity.AddClaim(new SecurityClaim("oid", user.EntraObjectId));

                if (!string.IsNullOrWhiteSpace(user.SecurityStamp) &&
                    !identity.HasClaim(c => c.Type == "AspNet.Identity.SecurityStamp"))
                {
                    identity.AddClaim(new SecurityClaim("AspNet.Identity.SecurityStamp", user.SecurityStamp));
                }

                var roles = await userManager.GetRolesAsync(user);
                foreach (var role in roles)
                {
                    if (!identity.HasClaim(c => c.Type == ClaimTypes.Role && c.Value == role))
                    {
                        identity.AddClaim(new SecurityClaim(ClaimTypes.Role, role));
                    }
                }
            }

            context.HttpContext.Session.SetString(PupAuthHelper.SessionKeyUserId, user.Id);

            var successTempData = tempDataFactory.GetTempData(context.HttpContext);
            successTempData["ToastSuccess"] = $"Mabuhay, {user.FullName}!";
            successTempData.Save();

            logger.LogInformation("Microsoft sign-in succeeded for PUP account {Email}.", user.Email);
        },
        OnAuthenticationFailed = context =>
        {
            var logger = context.HttpContext.RequestServices
                .GetRequiredService<ILoggerFactory>()
                .CreateLogger("MicrosoftOidc");
            var tempDataFactory = context.HttpContext.RequestServices
                .GetRequiredService<ITempDataDictionaryFactory>();

            logger.LogError(context.Exception, "Microsoft OpenID Connect authentication failed.");
            var tempData = tempDataFactory.GetTempData(context.HttpContext);
            tempData["ToastError"] = "Microsoft sign-in failed. Please try again or use your PUP account.";
            tempData.Save();

            context.HandleResponse();
            context.Response.Redirect("/");
            return Task.CompletedTask;
        },
        OnRemoteFailure = context =>
        {
            var logger = context.HttpContext.RequestServices
                .GetRequiredService<ILoggerFactory>()
                .CreateLogger("MicrosoftOidc");
            var tempDataFactory = context.HttpContext.RequestServices
                .GetRequiredService<ITempDataDictionaryFactory>();

            var reason = context.Failure?.Message ?? "Microsoft authentication failed or was cancelled.";
            logger.LogWarning(context.Failure, "Microsoft OpenID Connect remote failure: {Reason}", reason);

            var tempData = tempDataFactory.GetTempData(context.HttpContext);
            if (tempData["ToastError"] == null)
            {
                tempData["ToastError"] = "Microsoft sign-in could not be completed. Please try again.";
                tempData.Save();
            }

            context.HandleResponse();
            context.Response.Redirect("/");
            return Task.CompletedTask;
        }
    };
});

var app = builder.Build();
// Development-only local account seeding
if (app.Environment.IsDevelopment())
{
    await SeedLocalAccountsAsync(app.Services, builder.Configuration);
}
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
// Block direct anonymous static access to legacy student ID proof uploads.
app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/uploads/claims", StringComparison.OrdinalIgnoreCase))
    {
        context.Response.StatusCode = StatusCodes.Status404NotFound;
        return;
    }

    await next();
});
app.UseStaticFiles();
app.UseRouting();

app.UseSession();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();

static async Task SeedLocalAccountsAsync(
    IServiceProvider services,
    IConfiguration configuration)
{
    using var scope = services.CreateScope();

    var userManager = scope.ServiceProvider
        .GetRequiredService<UserManager<ApplicationUser>>();

    var roleManager = scope.ServiceProvider
        .GetRequiredService<RoleManager<IdentityRole>>();

    // Ensure Student and Admin roles exist.
    await PupAuthHelper.EnsureRolesExistAsync(roleManager);

    var primaryEmail = configuration["HanappSeed:Email"];
    var primaryPassword = configuration["HanappSeed:Password"];
    if (!string.IsNullOrWhiteSpace(primaryEmail) &&
        !string.IsNullOrWhiteSpace(primaryPassword))
    {
        var makeAdmin = bool.TryParse(
            configuration["HanappSeed:MakeAdmin"],
            out var enabled) && enabled;

        await SeedSingleLocalAccountAsync(
            userManager,
            primaryEmail,
            primaryPassword,
            configuration["HanappSeed:FullName"],
            configuration["HanappSeed:StudentNumber"],
            makeAdmin: makeAdmin);
    }

    var secondaryEmail = configuration["HanappSeed:SecondaryUser:Email"];
    var secondaryPassword = configuration["HanappSeed:SecondaryUser:Password"];
    if (!string.IsNullOrWhiteSpace(secondaryEmail) &&
        !string.IsNullOrWhiteSpace(secondaryPassword))
    {
        await SeedSingleLocalAccountAsync(
            userManager,
            secondaryEmail,
            secondaryPassword,
            configuration["HanappSeed:SecondaryUser:FullName"],
            configuration["HanappSeed:SecondaryUser:StudentNumber"],
            makeAdmin: false);
    }

    Console.WriteLine("Local account seeding completed.");
}

static async Task SeedSingleLocalAccountAsync(
    UserManager<ApplicationUser> userManager,
    string email,
    string password,
    string? fullName,
    string? studentNumber,
    bool makeAdmin)
{
    var user = await userManager.FindByEmailAsync(email);

    if (user == null)
    {
        var resolvedName = string.IsNullOrWhiteSpace(fullName) ? email : fullName.Trim();
        user = new ApplicationUser
        {
            UserName = email,
            Email = email,
            EmailConfirmed = true,
            FullName = resolvedName,
            StudentNumber = string.IsNullOrWhiteSpace(studentNumber) ? null : studentNumber.Trim(),
            Campus = "PUP Sta. Mesa (Main Campus)",
            College = "Polytechnic University of the Philippines",
            ProgramYear = "PUP Iskolar",
            AvatarUrl = $"https://api.dicebear.com/7.x/avataaars/svg?seed={Uri.EscapeDataString(resolvedName)}",
            IsSuspended = false,
            CreatedAt = DateTime.UtcNow
        };

        var result = await userManager.CreateAsync(user, password);
        if (!result.Succeeded)
        {
            throw new Exception(string.Join(
                "; ",
                result.Errors.Select(e => e.Description)));
        }

        Console.WriteLine($"Created local account: {email}");
    }
    else if (!await userManager.HasPasswordAsync(user))
    {
        var result = await userManager.AddPasswordAsync(user, password);
        if (!result.Succeeded)
        {
            throw new Exception(string.Join(
                "; ",
                result.Errors.Select(e => e.Description)));
        }

        Console.WriteLine($"Added local password to: {email}");
    }

    // Always ensure the standard Student role.
    if (!await userManager.IsInRoleAsync(user, PupAuthHelper.RoleStudent))
    {
        var result = await userManager.AddToRoleAsync(user, PupAuthHelper.RoleStudent);
        if (!result.Succeeded)
        {
            throw new Exception(string.Join(
                "; ",
                result.Errors.Select(e => e.Description)));
        }
    }

    var currentlyAdmin = await userManager.IsInRoleAsync(user, PupAuthHelper.RoleAdmin);
    if (makeAdmin && !currentlyAdmin)
    {
        var result = await userManager.AddToRoleAsync(user, PupAuthHelper.RoleAdmin);
        if (!result.Succeeded)
        {
            throw new Exception(string.Join(
                "; ",
                result.Errors.Select(e => e.Description)));
        }

        Console.WriteLine($"Granted development Admin role to: {email}");
    }
    else if (!makeAdmin && currentlyAdmin)
    {
        var result = await userManager.RemoveFromRoleAsync(user, PupAuthHelper.RoleAdmin);
        if (!result.Succeeded)
        {
            throw new Exception(string.Join(
                "; ",
                result.Errors.Select(e => e.Description)));
        }

        Console.WriteLine($"Ensured standard non-moderator permissions for: {email}");
    }
}
