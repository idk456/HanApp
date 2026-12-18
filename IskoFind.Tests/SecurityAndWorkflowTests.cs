using System.Text;
using IskoFind.Controllers;
using IskoFind.Models;
using IskoFind.Models.Entities;
using IskoFind.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.Metadata.Profiles.Exif;
using SixLabors.ImageSharp.PixelFormats;
using ClaimEntity = IskoFind.Models.Entities.Claim;

namespace IskoFind.Tests;

public class SecurityAndWorkflowTests
{
    private static IFormFile CreateFormFile(string fileName, string contentType, byte[] bytes)
    {
        var stream = new MemoryStream(bytes);
        return new FormFile(stream, 0, bytes.Length, "file", fileName)
        {
            Headers = new HeaderDictionary(),
            ContentType = contentType
        };
    }

    private static byte[] CreateValidPngBytes(int width = 10, int height = 10, bool withExif = false)
    {
        using var img = new Image<Rgba32>(width, height);
        if (withExif)
        {
            var exif = new ExifProfile();
            exif.SetValue(ExifTag.Software, "SensitiveTestCamera");
            img.Metadata.ExifProfile = exif;
        }
        using var ms = new MemoryStream();
        img.SaveAsPng(ms);
        return ms.ToArray();
    }

    [Fact]
    public async Task FileUploadHelper_RejectsSpoofedAndMalformedImages_AcceptsAndReencodesValidPng()
    {
        // 1. Spoofed HTML disguised as .jpg
        var htmlBytes = Encoding.UTF8.GetBytes("<html><script>alert(1)</script></html>");
        var spoofed = CreateFormFile("evil.jpg", "image/jpeg", htmlBytes);
        var (spoofOk, spoofErr, _) = await FileUploadHelper.ValidateImageAsync(spoofed);
        Assert.False(spoofOk);
        Assert.NotNull(spoofErr);

        // 2. Valid PNG magic bytes followed by corrupted/malformed body
        var malformedPngBytes = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0xFF, 0xFF };
        var malformedPng = CreateFormFile("corrupt.png", "image/png", malformedPngBytes);
        var (malformedOk, malformedErr, _) = await FileUploadHelper.ValidateImageAsync(malformedPng);
        Assert.False(malformedOk);
        Assert.NotNull(malformedErr);

        // 3. Real decodable PNG with EXIF metadata
        var validPngBytes = CreateValidPngBytes(16, 16, withExif: true);
        var validPng = CreateFormFile("id.png", "image/png", validPngBytes);
        var (pngOk, pngErr, ext) = await FileUploadHelper.ValidateImageAsync(validPng);
        Assert.True(pngOk);
        Assert.Null(pngErr);
        Assert.Equal(".png", ext);
    }

    [Fact]
    public async Task FileUploadHelper_StoresReencodedClaimProofOutsideWebRoot_StripsMetadata_AndBlocksTraversal()
    {
        using var env = new TestEnvironment();
        var validPngBytes = CreateValidPngBytes(16, 16, withExif: true);
        var validPng = CreateFormFile("id.png", "image/png", validPngBytes);

        var stored = await FileUploadHelper.SavePrivateClaimProofAsync(env.WebHostEnvironment, validPng, ".png");
        Assert.StartsWith(FileUploadHelper.PrivateClaimPrefix, stored);

        var (resolvedPath, contentType) = FileUploadHelper.ResolveClaimProofFile(env.WebHostEnvironment, stored);
        Assert.NotNull(resolvedPath);
        Assert.Equal("image/png", contentType);
        Assert.DoesNotContain("wwwroot", resolvedPath!, StringComparison.OrdinalIgnoreCase);

        // Verify EXIF metadata was stripped on re-encode
        using (var savedImg = await Image.LoadAsync(resolvedPath!))
        {
            Assert.Null(savedImg.Metadata.ExifProfile);
        }

        var (traversalPath, _) = FileUploadHelper.ResolveClaimProofFile(
            env.WebHostEnvironment,
            "private:claims/../../appsettings.json");
        Assert.Null(traversalPath);
    }

    [Fact]
    public async Task PupAuthHelper_AccountLinking_PreventsPreHijack_VerifiedLocalTakeover_AndOidTenantMismatch()
    {
        using var env = new TestEnvironment();

        // 1. Unverified local account -> Entra link clears unverified password
        var unverifiedLocal = await env.CreateUserAsync(
            "unverified@iskolarngbayan.pup.edu.ph",
            "Unverified Student",
            studentNumber: "2023-00001-MN-0",
            emailConfirmed: false,
            password: "TempPassword123");

        var linked = await PupAuthHelper.FindOrCreateEntraUserAsync(
            env.DbContext,
            env.UserManager,
            env.RoleManager,
            "unverified@iskolarngbayan.pup.edu.ph",
            "Unverified Student",
            entraObjectId: "oid-12345",
            entraTenantId: "tid-99999");

        Assert.NotNull(linked);
        Assert.True(linked!.EmailConfirmed);
        Assert.Null(linked.PasswordHash);

        // 2. Mismatched OID for same email -> rejected
        var oidMismatch = await PupAuthHelper.FindOrCreateEntraUserAsync(
            env.DbContext,
            env.UserManager,
            env.RoleManager,
            "unverified@iskolarngbayan.pup.edu.ph",
            "Attacker",
            entraObjectId: "oid-attacker",
            entraTenantId: "tid-99999");
        Assert.Null(oidMismatch);

        // 3. Mismatched Tenant ID for same OID -> rejected
        var tidMismatch = await PupAuthHelper.FindOrCreateEntraUserAsync(
            env.DbContext,
            env.UserManager,
            env.RoleManager,
            "unverified@iskolarngbayan.pup.edu.ph",
            "Unverified Student",
            entraObjectId: "oid-12345",
            entraTenantId: "tid-other");
        Assert.Null(tidMismatch);

        // 4. Verified local password account (e.g. seeded Admin) -> NOT auto-linked by email alone
        await env.CreateUserAsync(
            "verifiedadmin@iskolarngbayan.pup.edu.ph",
            "Verified Admin",
            emailConfirmed: true,
            isAdmin: true,
            password: "AdminPassword123");

        var takeoverAttempt = await PupAuthHelper.FindOrCreateEntraUserAsync(
            env.DbContext,
            env.UserManager,
            env.RoleManager,
            "verifiedadmin@iskolarngbayan.pup.edu.ph",
            "External User",
            entraObjectId: "oid-external",
            entraTenantId: "tid-99999");
        Assert.Null(takeoverAttempt);

        // 5. Unauthenticated principal with session key set must NOT resolve a user
        var controller = new HomeController(
            env.DbContext,
            env.UserManager,
            env.RoleManager,
            env.WebHostEnvironment,
            env.Configuration,
            NullLogger<HomeController>.Instance);
        TestEnvironment.AttachHttpContext(controller, null);
        controller.HttpContext.Session.SetString(PupAuthHelper.SessionKeyUserId, linked.Id);

        var resolved = await PupAuthHelper.ResolveCurrentUserAsync(
            controller.HttpContext,
            controller.HttpContext.User,
            env.DbContext,
            env.UserManager,
            env.RoleManager);
        Assert.Null(resolved);
    }

    [Fact]
    public async Task HomeController_Index_DashboardCountsAndRecentlyAdded_ReflectDatabaseState()
    {
        using var env = new TestEnvironment();
        var owner = await env.CreateUserAsync("owner@iskolarngbayan.pup.edu.ph", "Owner");
        var controller = new HomeController(
            env.DbContext,
            env.UserManager,
            env.RoleManager,
            env.WebHostEnvironment,
            env.Configuration,
            NullLogger<HomeController>.Instance);

        // 1. Empty database (logged out)
        TestEnvironment.AttachHttpContext(controller, null);
        var emptyView = Assert.IsType<ViewResult>(await controller.Index());
        var emptyVm = Assert.IsType<DashboardViewModel>(emptyView.Model);
        Assert.Equal(0, emptyVm.FoundItemsCount);
        Assert.Equal(0, emptyVm.LostItemsCount);
        Assert.Equal(0, emptyVm.TotalVisibleItemsCount);
        Assert.Equal(0, emptyVm.ReunitedItemsCount);
        Assert.Empty(emptyVm.RecentItems);

        // 2. Add found, lost, hidden, and reunited items
        var now = DateTime.UtcNow;
        var foundItem = new Item
        {
            UserId = owner.Id,
            ItemType = "found",
            Title = "foundtest",
            Category = "Others",
            Description = "Found near Main",
            IdentifyingFeatures = "Blue tag",
            Location = "Main Building",
            DateOccurred = now,
            CreatedAt = now.AddMinutes(-10),
            Status = "Found",
            ModerationStatus = "Active"
        };
        var lostItem = new Item
        {
            UserId = owner.Id,
            ItemType = "lost",
            Title = "Black Wallet",
            Category = "Others",
            Description = "Lost at CEA",
            IdentifyingFeatures = "Leather",
            Location = "CEA",
            DateOccurred = now,
            CreatedAt = now.AddMinutes(-5),
            Status = "Lost",
            ModerationStatus = "Active"
        };
        var reunitedItem = new Item
        {
            UserId = owner.Id,
            ItemType = "found",
            Title = "Returned Keys",
            Category = "Others",
            Description = "Returned",
            IdentifyingFeatures = "Keychain",
            Location = "Lagoon",
            DateOccurred = now,
            CreatedAt = now.AddMinutes(-1),
            Status = "Reunited",
            ModerationStatus = "Archived"
        };
        var hiddenItem = new Item
        {
            UserId = owner.Id,
            ItemType = "lost",
            Title = "Hidden Draft",
            Category = "Others",
            Description = "Hidden",
            IdentifyingFeatures = "Secret",
            Location = "COC",
            DateOccurred = now,
            CreatedAt = now,
            Status = "Lost",
            ModerationStatus = "Archived",
            IsHidden = true
        };

        env.DbContext.Items.AddRange(foundItem, lostItem, reunitedItem, hiddenItem);
        await env.DbContext.SaveChangesAsync();

        // 3. Logged-in user on "lost" tab: counts must still reflect ALL visible items, not just the filtered tab
        TestEnvironment.AttachHttpContext(controller, owner);
        var lostTabView = Assert.IsType<ViewResult>(await controller.Index(tab: "lost"));
        var lostTabVm = Assert.IsType<DashboardViewModel>(lostTabView.Model);

        Assert.Single(lostTabVm.Items); // filtered feed shows only the 1 visible lost item
        Assert.Equal(1, lostTabVm.FoundItemsCount);
        Assert.Equal(1, lostTabVm.LostItemsCount);
        Assert.Equal(2, lostTabVm.TotalVisibleItemsCount);
        Assert.Equal(1, lostTabVm.ReunitedItemsCount);

        // Recently Added must exclude hiddenItem and reunitedItem, ordered newest-first
        Assert.Equal(2, lostTabVm.RecentItems.Count);
        Assert.Equal("Black Wallet", lostTabVm.RecentItems[0].Title);
        Assert.Equal("foundtest", lostTabVm.RecentItems[1].Title);

        // 4. Delete reunitedItem -> counts and RecentItems update immediately
        env.DbContext.Items.Remove(reunitedItem);
        await env.DbContext.SaveChangesAsync();

        TestEnvironment.AttachHttpContext(controller, null); // logged-out check
        var afterDeleteView = Assert.IsType<ViewResult>(await controller.Index());
        var afterDeleteVm = Assert.IsType<DashboardViewModel>(afterDeleteView.Model);
        Assert.Equal(1, afterDeleteVm.FoundItemsCount);
        Assert.Equal(1, afterDeleteVm.LostItemsCount);
        Assert.Equal(2, afterDeleteVm.TotalVisibleItemsCount);
        Assert.Equal(0, afterDeleteVm.ReunitedItemsCount);
        Assert.Equal(2, afterDeleteVm.RecentItems.Count);
    }

    [Fact]
    public async Task HomeController_Register_SetsEmailConfirmedFalse_AndLoginRejectsUnconfirmed()
    {
        using var env = new TestEnvironment();
        var controller = new HomeController(
            env.DbContext,
            env.UserManager,
            env.RoleManager,
            env.WebHostEnvironment,
            env.Configuration,
            NullLogger<HomeController>.Instance);
        TestEnvironment.AttachHttpContext(controller, null);

        await controller.Register(new RegisterUserInputModel
        {
            FullName = "Juan Dela Cruz",
            StudentNumber = "2023-11111-MN-0",
            Email = "juan@iskolarngbayan.pup.edu.ph",
            Password = "Password123"
        });

        var created = await env.UserManager.FindByEmailAsync("juan@iskolarngbayan.pup.edu.ph");
        Assert.NotNull(created);
        Assert.False(created!.EmailConfirmed);

        await controller.Login("juan@iskolarngbayan.pup.edu.ph", "Password123");
        Assert.Contains("not been verified", controller.TempData["ToastError"]?.ToString() ?? string.Empty);
    }

    [Fact]
    public async Task MessagesController_EnforcesIdentityVerification_Privacy_AndTwoStepHandover()
    {
        using var env = new TestEnvironment();
        var finder = await env.CreateUserAsync("finder@iskolarngbayan.pup.edu.ph", "Finder", "2023-00001-MN-0");
        var claimant = await env.CreateUserAsync("claimant@iskolarngbayan.pup.edu.ph", "Claimant", "2023-00002-MN-0");
        var outsider = await env.CreateUserAsync("outsider@iskolarngbayan.pup.edu.ph", "Outsider", "2023-00003-MN-0");

        var item = new Item
        {
            UserId = finder.Id,
            ItemType = "found",
            Title = "Scientific Calculator",
            Category = "Electronics",
            Description = "Casio fx-991ES",
            IdentifyingFeatures = "Initials JDC",
            Location = "Main Building",
            DateOccurred = DateTime.UtcNow,
            Status = "Found",
            ModerationStatus = "Active"
        };
        env.DbContext.Items.Add(item);
        await env.DbContext.SaveChangesAsync();

        var msgCtrl = new MessagesController(env.DbContext, env.UserManager, env.RoleManager, env.WebHostEnvironment);

        // Claimant starts thread -> must NOT pre-populate SubmittedPupIdNumber/Name from profile
        TestEnvironment.AttachHttpContext(msgCtrl, claimant);
        await msgCtrl.StartThread(item.ItemId);
        await msgCtrl.StartThread(item.ItemId); // duplicate prevented
        Assert.Equal(1, await env.DbContext.Conversations.CountAsync());

        var conv = await env.DbContext.Conversations.FirstAsync();
        var claim = await env.DbContext.Claims.FirstAsync();
        Assert.Null(claim.SubmittedPupIdNumber);
        Assert.Null(claim.SubmittedPupIdName);

        // Finder cannot verify ID before claimant submits ID verification
        TestEnvironment.AttachHttpContext(msgCtrl, finder);
        await msgCtrl.VerifyHandover(conv.ConversationId, "Verified");
        await env.DbContext.Entry(conv).ReloadAsync();
        Assert.Equal("Awaiting ID Check", conv.HandoverStatus);

        // Claimant submits ID verification -> system message must NOT expose full student ID number
        TestEnvironment.AttachHttpContext(msgCtrl, claimant);
        var proofFile = CreateFormFile("id.png", "image/png", CreateValidPngBytes());
        await msgCtrl.SubmitIdVerification(conv.ConversationId, "2023-00002-MN-0", "Claimant", proofFile);

        var sysMessages = await env.DbContext.Messages
            .Where(m => m.ConversationId == conv.ConversationId && m.IsSystemMessage)
            .ToListAsync();
        Assert.DoesNotContain(sysMessages, m => m.MessageContent.Contains("2023-00002-MN-0", StringComparison.Ordinal));

        // Claimant still cannot self-approve or skip to Completed
        await msgCtrl.VerifyHandover(conv.ConversationId, "Completed");
        await env.DbContext.Entry(conv).ReloadAsync();
        Assert.Equal("Awaiting ID Check", conv.HandoverStatus);

        // Outsider cannot fetch private ProofImage
        TestEnvironment.AttachHttpContext(msgCtrl, outsider);
        var proofResult = await msgCtrl.ProofImage(claim.ClaimId);
        Assert.IsType<ForbidResult>(proofResult);

        // Finder verifies ID -> Verified
        TestEnvironment.AttachHttpContext(msgCtrl, finder);
        await msgCtrl.VerifyHandover(conv.ConversationId, "Verified");
        await env.DbContext.Entry(conv).ReloadAsync();
        await env.DbContext.Entry(claim).ReloadAsync();
        Assert.Equal("Verified", conv.HandoverStatus);
        Assert.Equal("Approved", claim.Status);

        // Claimant completes handover -> Completed & Item Reunited
        TestEnvironment.AttachHttpContext(msgCtrl, claimant);
        await msgCtrl.VerifyHandover(conv.ConversationId, "Completed");
        await env.DbContext.Entry(conv).ReloadAsync();
        await env.DbContext.Entry(item).ReloadAsync();
        Assert.Equal("Completed", conv.HandoverStatus);
        Assert.Equal("Reunited", item.Status);
        Assert.Equal("Archived", item.ModerationStatus);
    }

    [Fact]
    public async Task AdminController_ResolveClaim_RequiresSubmittedPupIdBeforeApproval()
    {
        using var env = new TestEnvironment();
        var admin = await env.CreateUserAsync("admin@iskolarngbayan.pup.edu.ph", "OSAS Admin", isAdmin: true);
        var finder = await env.CreateUserAsync("finder2@iskolarngbayan.pup.edu.ph", "Finder Two");
        var claimant = await env.CreateUserAsync("claimant2@iskolarngbayan.pup.edu.ph", "Claimant Two");

        var item = new Item
        {
            UserId = finder.Id,
            ItemType = "found",
            Title = "Student ID",
            Category = "IDs/Cards",
            Description = "PUP ID",
            IdentifyingFeatures = "Lanyard",
            Location = "CEA",
            DateOccurred = DateTime.UtcNow,
            Status = "Pending Claim",
            ModerationStatus = "Pending Verification"
        };
        env.DbContext.Items.Add(item);
        await env.DbContext.SaveChangesAsync();

        var claim = new ClaimEntity
        {
            ItemId = item.ItemId,
            ClaimantId = claimant.Id,
            FinderId = finder.Id,
            Explanation = "Mine",
            UniqueDetails = "Lanyard",
            LostDateLocation = "CEA",
            Status = "Disputed",
            IsDisputed = true
        };
        env.DbContext.Claims.Add(claim);
        await env.DbContext.SaveChangesAsync();

        var adminCtrl = new AdminController(env.DbContext, env.UserManager, env.RoleManager, env.WebHostEnvironment);
        TestEnvironment.AttachHttpContext(adminCtrl, admin, isAdmin: true);

        await adminCtrl.ResolveClaim(claim.ClaimId, "Approve");
        await env.DbContext.Entry(claim).ReloadAsync();
        Assert.Equal("Disputed", claim.Status);

        claim.SubmittedPupIdNumber = "2023-99999-MN-0";
        claim.SubmittedPupIdName = "Claimant Two";
        await env.DbContext.SaveChangesAsync();

        await adminCtrl.ResolveClaim(claim.ClaimId, "Approve");
        await env.DbContext.Entry(claim).ReloadAsync();
        Assert.Equal("Approved", claim.Status);
        Assert.True(claim.IdVerifiedMatch);
    }

    [Fact]
    public void LoginView_RemovesUnsupportedWithoutLoginCta_PreservesLoginAndMicrosoftSignIn()
    {
        var viewPath = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory,
            "..", "..", "..", "..", "IskoFind", "Views", "Home", "Index.cshtml"));
        Assert.True(File.Exists(viewPath), $"Expected view at {viewPath}");

        var content = File.ReadAllText(viewPath);
        Assert.DoesNotContain("Report Lost Item without Login", content, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Sign in with Microsoft", content, StringComparison.Ordinal);
        Assert.Contains("asp-action=\"Login\"", content, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HomeController_Index_HidesReunitedItemsFromPublicAndActiveFeeds_PreservesReunitedCountAndAdminView()
    {
        using var env = new TestEnvironment();
        var poster = await env.CreateUserAsync("poster@iskolarngbayan.pup.edu.ph", "Poster Iskolar");
        var admin = await env.CreateUserAsync("admin@iskolarngbayan.pup.edu.ph", "Admin User", isAdmin: true);

        env.DbContext.Items.AddRange(
            new Item
            {
                UserId = poster.Id,
                ItemType = "found",
                Title = "Active Umbrella",
                Category = "Personal",
                Description = "Blue folding umbrella",
                IdentifyingFeatures = "Sticker on handle",
                Location = "Main Building",
                DateOccurred = DateTime.UtcNow,
                Status = "Open",
                ModerationStatus = "Active"
            },
            new Item
            {
                UserId = poster.Id,
                ItemType = "lost",
                Title = "Active Calculator",
                Category = "Electronics",
                Description = "Casio scientific calculator",
                IdentifyingFeatures = "Initials on back",
                Location = "CEA",
                DateOccurred = DateTime.UtcNow,
                Status = "Open",
                ModerationStatus = "Active"
            },
            new Item
            {
                UserId = poster.Id,
                ItemType = "found",
                Title = "Reunited Wallet",
                Category = "Wallets",
                Description = "Brown leather wallet",
                IdentifyingFeatures = "PUP ID inside",
                Location = "Lagoon",
                DateOccurred = DateTime.UtcNow,
                Status = "Reunited",
                ModerationStatus = "Active"
            },
            new Item
            {
                UserId = poster.Id,
                ItemType = "lost",
                Title = "Returned Keys",
                Category = "Keys",
                Description = "Keychain with 2 keys",
                IdentifyingFeatures = "Maroon lanyard",
                Location = "Main Gate",
                DateOccurred = DateTime.UtcNow,
                Status = "Successfully Returned",
                ModerationStatus = "Active"
            });
        await env.DbContext.SaveChangesAsync();

        var homeCtrl = new HomeController(
            env.DbContext,
            env.UserManager,
            env.RoleManager,
            env.WebHostEnvironment,
            env.Configuration,
            NullLogger<HomeController>.Instance);
        TestEnvironment.AttachHttpContext(homeCtrl, user: null);

        foreach (var tab in new[] { "all", "lost", "found", "reunited" })
        {
            var res = await homeCtrl.Index(tab: tab);
            var view = Assert.IsType<ViewResult>(res);
            var vm = Assert.IsType<DashboardViewModel>(view.Model);

            Assert.DoesNotContain(vm.Items, i => i.Status is "Reunited" or "Successfully Returned");
            Assert.DoesNotContain(vm.RecentItems, i => i.Status is "Reunited" or "Successfully Returned");
            Assert.Equal(2, vm.ReunitedItemsCount);
            Assert.Equal(1, vm.LostItemsCount);
            Assert.Equal(1, vm.FoundItemsCount);
            Assert.Equal(2, vm.TotalVisibleItemsCount);
        }

        // Admin console still retains reunited items for history and audit.
        var adminCtrl = new AdminController(env.DbContext, env.UserManager, env.RoleManager, env.WebHostEnvironment);
        TestEnvironment.AttachHttpContext(adminCtrl, admin, isAdmin: true);
        var adminRes = await adminCtrl.Index();
        var adminView = Assert.IsType<ViewResult>(adminRes);
        var adminVm = Assert.IsType<AdminDashboardViewModel>(adminView.Model);

        Assert.Equal(4, adminVm.AllItems.Count);
        Assert.Equal(2, adminVm.ReunitedItemsCount);
    }

    [Fact]
    public async Task StandardNonModeratorUser_CannotAccessAdminOrEscalateRole_AndProfileViewHidesToggle()
    {
        using var env = new TestEnvironment();
        var standardUser = await env.CreateUserAsync(
            "claimant.test@iskolarngbayan.pup.edu.ph",
            "Juan Dela Cruz (Test Claimant)",
            studentNumber: "2023-00002-MN-0",
            isAdmin: false,
            password: "TestClaimant123!");

        Assert.True(await env.UserManager.IsInRoleAsync(standardUser, PupAuthHelper.RoleStudent));
        Assert.False(await env.UserManager.IsInRoleAsync(standardUser, PupAuthHelper.RoleAdmin));

        // 1. AdminController has [Authorize(Roles = RoleAdmin)] and rejects non-admin access.
        var authAttr = typeof(AdminController)
            .GetCustomAttributes(typeof(Microsoft.AspNetCore.Authorization.AuthorizeAttribute), inherit: true)
            .Cast<Microsoft.AspNetCore.Authorization.AuthorizeAttribute>()
            .FirstOrDefault();
        Assert.NotNull(authAttr);
        Assert.Equal(PupAuthHelper.RoleAdmin, authAttr!.Roles);

        var adminCtrl = new AdminController(env.DbContext, env.UserManager, env.RoleManager, env.WebHostEnvironment);
        TestEnvironment.AttachHttpContext(adminCtrl, standardUser, isAdmin: false);
        var adminIndexRes = await adminCtrl.Index();
        var redirect = Assert.IsType<RedirectToActionResult>(adminIndexRes);
        Assert.Equal("Index", redirect.ActionName);
        Assert.Equal("Home", redirect.ControllerName);

        // 2. ProfileController.ToggleModeratorRole forbids non-admin escalation even in Development.
        var profileCtrl = new ProfileController(env.DbContext, env.UserManager, env.RoleManager, env.WebHostEnvironment);
        TestEnvironment.AttachHttpContext(profileCtrl, standardUser, isAdmin: false);
        var toggleRes = await profileCtrl.ToggleModeratorRole();
        Assert.IsType<ForbidResult>(toggleRes);
        Assert.False(await env.UserManager.IsInRoleAsync(standardUser, PupAuthHelper.RoleAdmin));

        // 3. Profile view hides the moderator switcher from non-admin users.
        var profileViewPath = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory,
            "..", "..", "..", "..", "IskoFind", "Views", "Profile", "Index.cshtml"));
        var profileContent = File.ReadAllText(profileViewPath);
        Assert.DoesNotContain("Enable Moderator View", profileContent, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LogoAndFaviconAssets_ExistWithTransparentBackground()
    {
        var wwwroot = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory,
            "..", "..", "..", "..", "IskoFind", "wwwroot"));

        var logoPath = Path.Combine(wwwroot, "images", "hanapp-logo.png");
        var faviconPngPath = Path.Combine(wwwroot, "images", "hanapp-favicon.png");
        var faviconIcoPath = Path.Combine(wwwroot, "favicon.ico");

        Assert.True(File.Exists(logoPath));
        Assert.True(File.Exists(faviconPngPath));
        Assert.True(File.Exists(faviconIcoPath));
        Assert.True(new FileInfo(faviconIcoPath).Length > 0);

        using var logo = await Image.LoadAsync<Rgba32>(logoPath);
        Assert.Equal(0, logo[0, 0].A);
        Assert.Equal(0, logo[logo.Width - 1, 0].A);

        using var fav = await Image.LoadAsync<Rgba32>(faviconPngPath);
        Assert.Equal(0, fav[0, 0].A);
    }

    [Fact]
    public async Task MessagesController_StartThread_ClaimAndFoundButtons_CreateThreadParticipantsAndClaim_AndReuseExisting()
    {
        using var env = new TestEnvironment();
        var poster = await env.CreateUserAsync("poster.claim@iskolarngbayan.pup.edu.ph", "Poster Student");
        var actor = await env.CreateUserAsync("actor.claim@iskolarngbayan.pup.edu.ph", "Actor Student");

        var foundItem = new Item
        {
            UserId = poster.Id,
            ItemType = "found",
            Title = "Found Umbrella",
            Category = "Personal",
            Description = "Black umbrella",
            IdentifyingFeatures = "Wooden handle",
            Location = "Main Building",
            DateOccurred = DateTime.UtcNow,
            Status = "Found",
            ModerationStatus = "Active"
        };
        var lostItem = new Item
        {
            UserId = poster.Id,
            ItemType = "lost",
            Title = "Lost Calculator",
            Category = "Electronics",
            Description = "Scientific calculator",
            IdentifyingFeatures = "PUP sticker",
            Location = "CEA",
            DateOccurred = DateTime.UtcNow,
            Status = "Lost",
            ModerationStatus = "Active"
        };
        env.DbContext.Items.AddRange(foundItem, lostItem);
        await env.DbContext.SaveChangesAsync();

        var msgCtrl = new MessagesController(env.DbContext, env.UserManager, env.RoleManager, env.WebHostEnvironment);
        TestEnvironment.AttachHttpContext(msgCtrl, actor);

        // 1. Click "Claim" on a found item
        var claimRes = await msgCtrl.StartThread(foundItem.ItemId);
        var claimRedirect = Assert.IsType<RedirectToActionResult>(claimRes);
        Assert.Equal("Index", claimRedirect.ActionName);
        var claimConvId = Assert.IsType<int>(claimRedirect.RouteValues!["id"]);

        var claimConv = await env.DbContext.Conversations
            .Include(c => c.Participants)
            .Include(c => c.Claims)
            .FirstOrDefaultAsync(c => c.ConversationId == claimConvId);
        Assert.NotNull(claimConv);
        Assert.Equal(2, claimConv!.Participants.Count);
        var claimRecord = Assert.Single(claimConv.Claims);
        Assert.Equal(actor.Id, claimRecord.ClaimantId);
        Assert.Equal(poster.Id, claimRecord.FinderId);

        // 2. Click "Claim" a second time -> reuses existing thread without creating duplicates
        var repeatRes = await msgCtrl.StartThread(foundItem.ItemId);
        var repeatRedirect = Assert.IsType<RedirectToActionResult>(repeatRes);
        Assert.Equal(claimConvId, Assert.IsType<int>(repeatRedirect.RouteValues!["id"]));
        Assert.Equal(1, await env.DbContext.Conversations.CountAsync(c => c.ItemId == foundItem.ItemId));

        // 3. Click "Found" on a lost item
        var foundRes = await msgCtrl.StartThread(lostItem.ItemId);
        var foundRedirect = Assert.IsType<RedirectToActionResult>(foundRes);
        Assert.Equal("Index", foundRedirect.ActionName);
        var foundConvId = Assert.IsType<int>(foundRedirect.RouteValues!["id"]);

        var foundConv = await env.DbContext.Conversations
            .Include(c => c.Participants)
            .Include(c => c.Claims)
            .FirstOrDefaultAsync(c => c.ConversationId == foundConvId);
        Assert.NotNull(foundConv);
        Assert.Equal(2, foundConv!.Participants.Count);
        var foundRecord = Assert.Single(foundConv.Claims);
        Assert.Equal(poster.Id, foundRecord.ClaimantId);
        Assert.Equal(actor.Id, foundRecord.FinderId);
    }

    [Fact]
    public async Task SeedDataHelper_RestoresPrimaryAdminRole_KeepsClaimantStudentOnly_AndAvoidsDuplicates()
    {
        using var env = new TestEnvironment();

        // Simulate existing HanAppDb accounts:
        // 1) testemail accidentally downgraded (isAdmin: false)
        // 2) claimant.test accidentally given Admin (isAdmin: true)
        var primary = await env.CreateUserAsync(
            SeedDataHelper.PrimaryAdminEmail,
            "Primary Admin",
            studentNumber: "2023-00001-MN-0",
            isAdmin: false,
            password: "PrimaryPassword123!");

        var claimant = await env.CreateUserAsync(
            SeedDataHelper.SecondaryStandardEmail,
            "Juan Dela Cruz (Test Claimant)",
            studentNumber: "2023-00002-MN-0",
            isAdmin: true,
            password: "TestClaimant123!");

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["HanappSeed:Email"] = SeedDataHelper.PrimaryAdminEmail,
                ["HanappSeed:Password"] = "PrimaryPassword123!",
                ["HanappSeed:MakeAdmin"] = "false", // Even if omitted/false, PrimaryAdminEmail must stay Admin
                ["HanappSeed:SecondaryUser:Email"] = SeedDataHelper.SecondaryStandardEmail,
                ["HanappSeed:SecondaryUser:Password"] = "TestClaimant123!",
                ["HanappSeed:SecondaryUser:FullName"] = "Juan Dela Cruz (Test Claimant)",
                ["HanappSeed:SecondaryUser:StudentNumber"] = "2023-00002-MN-0"
            })
            .Build();

        // Run twice to ensure idempotency and no duplicates
        await SeedDataHelper.ReconcileAndSeedAsync(
            env.DbContext, env.UserManager, env.RoleManager, config, isDevelopment: true);
        await SeedDataHelper.ReconcileAndSeedAsync(
            env.DbContext, env.UserManager, env.RoleManager, config, isDevelopment: false);

        Assert.Equal(1, await env.DbContext.Users.CountAsync(u => u.Email == SeedDataHelper.PrimaryAdminEmail));
        Assert.Equal(1, await env.DbContext.Users.CountAsync(u => u.Email == SeedDataHelper.SecondaryStandardEmail));

        Assert.True(await env.UserManager.IsInRoleAsync(primary, PupAuthHelper.RoleAdmin));
        Assert.True(await env.UserManager.IsInRoleAsync(primary, PupAuthHelper.RoleStudent));

        Assert.False(await env.UserManager.IsInRoleAsync(claimant, PupAuthHelper.RoleAdmin));
        Assert.True(await env.UserManager.IsInRoleAsync(claimant, PupAuthHelper.RoleStudent));

        // Verify navbar partial gates Admin Console behind isAdmin
        var navbarPath = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory,
            "..", "..", "..", "..", "IskoFind", "Views", "Shared", "_AppNavbar.cshtml"));
        var navbarContent = File.ReadAllText(navbarPath);
        Assert.Contains("@if (isAdmin)", navbarContent, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ProfileController_ToggleModeratorRole_ReversiblySwitchesSessionViewMode_WhileKeepingDbAdminRoleIntact()
    {
        using var env = new TestEnvironment();
        var adminUser = await env.CreateUserAsync(
            "admin.toggle@iskolarngbayan.pup.edu.ph",
            "Admin User",
            studentNumber: "2023-00003-MN-0",
            isAdmin: true,
            password: "AdminPassword123!");

        var profileCtrl = new ProfileController(env.DbContext, env.UserManager, env.RoleManager, env.WebHostEnvironment);
        TestEnvironment.AttachHttpContext(profileCtrl, adminUser, isAdmin: true);

        // 1. Admin switches to Student view -> persisted in Session, DB Admin role remains intact
        var toStudent = await profileCtrl.ToggleModeratorRole();
        var redirect1 = Assert.IsType<RedirectToActionResult>(toStudent);
        Assert.Equal(nameof(ProfileController.Index), redirect1.ActionName);
        Assert.True(PupAuthHelper.IsStudentPreviewMode(profileCtrl.HttpContext));
        Assert.True(await env.UserManager.IsInRoleAsync(adminUser, PupAuthHelper.RoleAdmin));
        Assert.False(await PupAuthHelper.IsEffectiveAdminViewAsync(profileCtrl.HttpContext, env.UserManager, adminUser));

        // 2. While in Student preview mode, AdminController is blocked for that session
        var adminCtrl = new AdminController(env.DbContext, env.UserManager, env.RoleManager, env.WebHostEnvironment);
        adminCtrl.ControllerContext = new ControllerContext { HttpContext = profileCtrl.HttpContext };
        adminCtrl.TempData = profileCtrl.TempData;
        adminCtrl.Url = profileCtrl.Url;
        var blockedAdminRes = await adminCtrl.Index();
        var blockedRedirect = Assert.IsType<RedirectToActionResult>(blockedAdminRes);
        Assert.Equal("Home", blockedRedirect.ControllerName);

        // 3. Admin switches back to Admin view -> effective Admin view and AdminController access restored
        var toAdmin = await profileCtrl.ToggleModeratorRole();
        var redirect2 = Assert.IsType<RedirectToActionResult>(toAdmin);
        Assert.Equal(nameof(ProfileController.Index), redirect2.ActionName);
        Assert.False(PupAuthHelper.IsStudentPreviewMode(profileCtrl.HttpContext));
        Assert.True(await PupAuthHelper.IsEffectiveAdminViewAsync(profileCtrl.HttpContext, env.UserManager, adminUser));

        var allowedAdminRes = await adminCtrl.Index();
        Assert.IsType<ViewResult>(allowedAdminRes);
    }
}
