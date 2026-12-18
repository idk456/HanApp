
using IskoFind.Data;
using IskoFind.Models;
using IskoFind.Models.Entities;
using IskoFind.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace IskoFind.Controllers
{
    public class ProfileController : Controller
    {
        private readonly ApplicationDbContext _dbContext;
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly RoleManager<IdentityRole> _roleManager;
        private readonly IWebHostEnvironment _environment;

        public ProfileController(
            ApplicationDbContext dbContext,
            UserManager<ApplicationUser> userManager,
            RoleManager<IdentityRole> roleManager,
            IWebHostEnvironment environment)
        {
            _dbContext = dbContext;
            _userManager = userManager;
            _roleManager = roleManager;
            _environment = environment;
        }

        private Task<ApplicationUser?> GetCurrentUserAsync() =>
            PupAuthHelper.ResolveCurrentUserAsync(
                HttpContext,
                User,
                _dbContext,
                _userManager,
                _roleManager);

        [HttpGet]
        public async Task<IActionResult> Index(string tab = "posts")
        {
            var user = await GetCurrentUserAsync();

            if (user == null)
            {
                TempData["ToastError"] =
                    "Please sign in with your PUP email to view your Profile.";

                return RedirectToAction("Index", "Home");
            }

            var myPosts = await _dbContext.Items
                .AsNoTracking()
                .Include(i => i.Images)
                .Where(i => i.UserId == user.Id)
                .OrderByDescending(i => i.CreatedAt)
                .ToListAsync();

            var activePosts = myPosts
                .Where(i =>
                    i.Status != "Reunited" &&
                    i.Status != "Successfully Returned")
                .ToList();

            var resolvedHandovers = await _dbContext.Items
                .AsNoTracking()
                .Include(i => i.Images)
                .Where(i =>
                    (i.UserId == user.Id ||
                     i.Claims.Any(c =>
                         c.ClaimantId == user.Id &&
                         c.Status == "Approved")) &&
                    (i.Status == "Reunited" ||
                     i.Status == "Successfully Returned"))
                .OrderByDescending(i => i.CreatedAt)
                .ToListAsync();

            var claimHistory = await _dbContext.Claims
                .AsNoTracking()
                .Include(c => c.Item)
                .Include(c => c.Claimant)
                .Include(c => c.Finder)
                .Where(c =>
                    c.ClaimantId == user.Id ||
                    c.FinderId == user.Id)
                .OrderByDescending(c => c.CreatedAt)
                .ToListAsync();

            var warnings = await _dbContext.UserWarnings
                .AsNoTracking()
                .Where(w => w.UserId == user.Id)
                .OrderByDescending(w => w.CreatedAt)
                .ToListAsync();

            var unreadCount = await _dbContext.ConversationParticipants
                .CountAsync(cp =>
                    cp.UserId == user.Id &&
                    cp.HasUnread);

            var vm = new ProfileViewModel
            {
                CurrentUser = user,
                ActivePosts = activePosts,
                ClaimHistory = claimHistory,
                ResolvedHandovers = resolvedHandovers,
                UserWarnings = warnings,
                TotalClaimedItems = claimHistory.Count(
                    c => c.ClaimantId == user.Id),
                TotalFoundItems = myPosts.Count(
                    i => PupAuthHelper.NormalizeItemType(i.ItemType) == "found"),
                ActiveSubTab = tab,
                UnreadMessagesCount = unreadCount,
                IsModerator = await _userManager.IsInRoleAsync(
                    user, PupAuthHelper.RoleAdmin)
            };

            return View(vm);
        }

        // DEVELOPMENT-ONLY moderator role toggle.
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ToggleModeratorRole()
        {
            // Never expose this functionality in production.
            if (!_environment.IsDevelopment())
            {
                return NotFound();
            }

            var user = await GetCurrentUserAsync();

            if (user == null)
            {
                return RedirectToAction("Index", "Home");
            }

            await PupAuthHelper.EnsureRolesExistAsync(_roleManager);

            var isModerator = await _userManager.IsInRoleAsync(
                user, PupAuthHelper.RoleAdmin);

            // Standard users must never be able to self-escalate to Admin/Moderator.
            if (!isModerator)
            {
                return Forbid();
            }

            var result = await _userManager.RemoveFromRoleAsync(
                user, PupAuthHelper.RoleAdmin);

            if (!result.Succeeded)
            {
                TempData["ToastError"] = string.Join(
                    "; ",
                    result.Errors.Select(e => e.Description));
            }
            else
            {
                // Rebuild the authentication principal using the updated database roles.
                var updatedPrincipal =
                    await PupAuthHelper.BuildCookiePrincipalAsync(
                        _userManager,
                        user);

                // Replace the existing authentication cookie.
                await HttpContext.SignInAsync(
                    CookieAuthenticationDefaults.AuthenticationScheme,
                    updatedPrincipal,
                    new AuthenticationProperties
                    {
                        IsPersistent = false,
                        AllowRefresh = true
                    });

                TempData["ToastSuccess"] = "Moderator privileges removed.";
            }

            return RedirectToAction(nameof(Index));
        }
    }
}
