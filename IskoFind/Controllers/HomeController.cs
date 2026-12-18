using System.Globalization;
using IskoFind.Data;
using IskoFind.Models;
using IskoFind.Models.Entities;
using IskoFind.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace IskoFind.Controllers
{
    public class HomeController : Controller
    {
        private readonly ApplicationDbContext _dbContext;
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly RoleManager<IdentityRole> _roleManager;
        private readonly IWebHostEnvironment _environment;
        private readonly IConfiguration _configuration;
        private readonly ILogger<HomeController> _logger;

        public HomeController(
            ApplicationDbContext dbContext,
            UserManager<ApplicationUser> userManager,
            RoleManager<IdentityRole> roleManager,
            IWebHostEnvironment environment,
            IConfiguration configuration,
            ILogger<HomeController> logger)
        {
            _dbContext = dbContext;
            _userManager = userManager;
            _roleManager = roleManager;
            _environment = environment;
            _configuration = configuration;
            _logger = logger;
        }

        private Task<ApplicationUser?> GetCurrentUserAsync() =>
            PupAuthHelper.ResolveCurrentUserAsync(
                HttpContext,
                User,
                _dbContext,
                _userManager,
                _roleManager);

        private async Task<int> GetUnreadCountAsync(string? userId)
        {
            if (string.IsNullOrEmpty(userId)) return 0;

            return await _dbContext.ConversationParticipants
                .CountAsync(cp => cp.UserId == userId && cp.HasUnread);
        }

        private async Task<List<string>> GetActiveLocationsAsync()
        {
            var dbLocations = await _dbContext.CampusLocations
                .AsNoTracking()
                .Where(l => l.IsActive)
                .OrderBy(l => l.LocationName)
                .Select(l => l.LocationName)
                .Distinct()
                .ToListAsync();

            return dbLocations.Count > 0
                ? dbLocations
                : IskoFindConstants.DefaultPupLocations.ToList();
        }

        [HttpGet]
        public async Task<IActionResult> Index(
            string tab = "all",
            string search = "",
            string category = "all",
            string location = "all",
            string date = "")
        {
            var user = await GetCurrentUserAsync();

            IQueryable<Item> query = _dbContext.Items
                .AsNoTracking()
                .Include(i => i.Images)
                .Include(i => i.User)
                .Where(i => !i.IsHidden &&
                            i.Status != "Reunited" &&
                            i.Status != "Successfully Returned");

            if (tab == "lost" || tab == "missing")
            {
                query = query.Where(i => i.ItemType == "lost");
                tab = "lost";
            }
            else if (tab == "found")
            {
                query = query.Where(i => i.ItemType == "found");
            }
            else
            {
                tab = "all";
            }

            if (!string.IsNullOrWhiteSpace(search))
            {
                var term = search.Trim();
                query = query.Where(i =>
                    i.Title.Contains(term) ||
                    i.Description.Contains(term) ||
                    i.IdentifyingFeatures.Contains(term) ||
                    i.Location.Contains(term));
            }

            if (!string.IsNullOrWhiteSpace(category) && category != "all")
            {
                var cat = category.Trim();
                query = query.Where(i => i.Category == cat);
            }

            if (!string.IsNullOrWhiteSpace(location) && location != "all")
            {
                var loc = location.Trim();
                query = query.Where(i => i.Location == loc);
            }

            if (!string.IsNullOrWhiteSpace(date) &&
                DateTime.TryParseExact(date.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsedDate))
            {
                var dayStart = DateTime.SpecifyKind(parsedDate.Date, DateTimeKind.Utc);
                var dayEnd = dayStart.AddDays(1);
                query = query.Where(i => i.DateOccurred >= dayStart && i.DateOccurred < dayEnd);
            }

            var items = await query
                .OrderByDescending(i => i.CreatedAt)
                .ToListAsync();

            var visibleItemsBase = _dbContext.Items
                .AsNoTracking()
                .Where(i => !i.IsHidden);

            var activeItemsBase = visibleItemsBase
                .Where(i => i.Status != "Reunited" && i.Status != "Successfully Returned");

            var totalVisibleItemsCount = await activeItemsBase.CountAsync();
            var lostItemsCount = await activeItemsBase
                .CountAsync(i => i.ItemType == "lost" || i.ItemType == "missing");
            var foundItemsCount = await activeItemsBase
                .CountAsync(i => i.ItemType != "lost" && i.ItemType != "missing");
            var reunitedItemsCount = await visibleItemsBase
                .CountAsync(i => i.Status == "Reunited" || i.Status == "Successfully Returned");

            var recentItems = await activeItemsBase
                .Include(i => i.Images)
                .Include(i => i.User)
                .OrderByDescending(i => i.CreatedAt)
                .Take(12)
                .ToListAsync();

            var savedItemIds = new HashSet<int>();
            var claims = new List<Claim>();
            var conversations = new List<Conversation>();
            var isModerator = false;

            if (user != null)
            {
                var favoriteIds = await _dbContext.Favorites
                    .AsNoTracking()
                    .Where(f => f.UserId == user.Id)
                    .Select(f => f.ItemId)
                    .ToListAsync();
                savedItemIds = favoriteIds.ToHashSet();

                claims = await _dbContext.Claims
                    .AsNoTracking()
                    .Where(c => c.ClaimantId == user.Id || c.FinderId == user.Id)
                    .OrderByDescending(c => c.CreatedAt)
                    .ToListAsync();

                conversations = await _dbContext.Conversations
                    .AsNoTracking()
                    .Include(c => c.Participants)
                    .Where(c => c.Participants.Any(p => p.UserId == user.Id))
                    .OrderByDescending(c => c.CreatedAt)
                    .ToListAsync();

                isModerator = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user);
            }

            var vm = new DashboardViewModel
            {
                CurrentUser = user,
                Items = items,
                RecentItems = recentItems,
                Claims = claims,
                Conversations = conversations,
                SavedItemIds = savedItemIds,
                CampusLocations = await GetActiveLocationsAsync(),
                ActiveTab = tab,
                SearchQuery = search,
                CategoryFilter = category,
                LocationFilter = location,
                DateFilter = date,
                ReunitedItemsCount = reunitedItemsCount,
                FoundItemsCount = foundItemsCount,
                LostItemsCount = lostItemsCount,
                TotalVisibleItemsCount = totalVisibleItemsCount,
                UnreadMessagesCount = await GetUnreadCountAsync(user?.Id),
                AzureAdConfigured = PupAuthHelper.IsAzureAdConfigured(_configuration),
                IsModerator = isModerator
            };

            return View(vm);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(string email, string password)
        {
            var identifier = email?.Trim() ?? string.Empty;

            if (string.IsNullOrWhiteSpace(identifier))
            {
                const string msg = "Please enter your PUP WebMail or Student Number.";
                TempData["ToastError"] = msg;
                TempData["LoginError"] = msg;
                return RedirectToAction("Index");
            }

            if (string.IsNullOrWhiteSpace(password))
            {
                const string msg = "Please enter your password.";
                TempData["ToastError"] = msg;
                TempData["LoginError"] = msg;
                return RedirectToAction("Index");
            }

            ApplicationUser? user;
            if (identifier.Contains('@'))
            {
                if (!PupAuthHelper.IsValidPupStudentEmail(identifier))
                {
                    _logger.LogWarning("Rejected login attempt for non-@iskolarngbayan.pup.edu.ph email: {Email}", identifier);
                    const string msg = "Only official @iskolarngbayan.pup.edu.ph email accounts are allowed.";
                    TempData["ToastError"] = msg;
                    TempData["LoginError"] = msg;
                    return RedirectToAction("Index");
                }

                user = await _userManager.FindByEmailAsync(identifier);
            }
            else
            {
                user = await _dbContext.Users
                    .FirstOrDefaultAsync(u => u.StudentNumber == identifier);
            }

            if (user == null)
            {
                _logger.LogWarning("Rejected login attempt for unknown identifier: {Identifier}", identifier);
                const string msg = "No account found. Sign in with Microsoft Entra ID or register with your @iskolarngbayan.pup.edu.ph WebMail.";
                TempData["ToastError"] = msg;
                TempData["LoginError"] = msg;
                return RedirectToAction("Index");
            }

            if (user.IsSuspended)
            {
                const string msg = "This account is currently suspended by OSAS Moderation.";
                TempData["ToastError"] = msg;
                TempData["LoginError"] = msg;
                return RedirectToAction("Index");
            }

            if (string.IsNullOrEmpty(user.PasswordHash))
            {
                const string msg = "This account is linked to Microsoft Entra ID. Please use 'Sign in with Microsoft'.";
                TempData["ToastError"] = msg;
                TempData["LoginError"] = msg;
                return RedirectToAction("Index");
            }

            var passwordValid = await _userManager.CheckPasswordAsync(user, password);
            if (!passwordValid)
            {
                const string msg = "Invalid credentials. Please check your password or sign in with Microsoft.";
                TempData["ToastError"] = msg;
                TempData["LoginError"] = msg;
                return RedirectToAction("Index");
            }

            if (!user.EmailConfirmed)
            {
                const string msg = "Your PUP WebMail has not been verified yet. Please use 'Sign in with Microsoft' for verified institutional access.";
                TempData["ToastError"] = msg;
                TempData["LoginError"] = msg;
                return RedirectToAction("Index");
            }

            var principal = await PupAuthHelper.BuildCookiePrincipalAsync(_userManager, user);
            await HttpContext.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                principal,
                new AuthenticationProperties { IsPersistent = false });

            HttpContext.Session.SetString(PupAuthHelper.SessionKeyUserId, user.Id);
            TempData["ToastSuccess"] = $"Mabuhay, {user.FullName}!";
            return RedirectToAction("Index");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Register(RegisterUserInputModel model)
        {
            var trimmedEmail = model.Email?.Trim() ?? string.Empty;
            if (!PupAuthHelper.IsValidPupStudentEmail(trimmedEmail))
            {
                TempData["ToastError"] = "Please use an official PUP institutional email (@iskolarngbayan.pup.edu.ph).";
                return RedirectToAction("Index");
            }

            if (!ModelState.IsValid)
            {
                var firstError = ModelState.Values
                    .SelectMany(v => v.Errors)
                    .Select(e => e.ErrorMessage)
                    .FirstOrDefault() ?? "Please complete all required registration fields.";
                TempData["ToastError"] = firstError;
                return RedirectToAction("Index");
            }

            var existingByEmail = await _userManager.FindByEmailAsync(trimmedEmail);
            if (existingByEmail != null)
            {
                TempData["ToastError"] = "An account with that PUP WebMail already exists. Please sign in.";
                return RedirectToAction("Index");
            }

            var trimmedStudentNumber = model.StudentNumber.Trim();
            var studentNumberTaken = await _dbContext.Users
                .AnyAsync(u => u.StudentNumber == trimmedStudentNumber);
            if (studentNumberTaken)
            {
                TempData["ToastError"] = "That Student Number is already registered to another account.";
                return RedirectToAction("Index");
            }

            await PupAuthHelper.EnsureRolesExistAsync(_roleManager);

            var fullName = model.FullName.Trim();
            var user = new ApplicationUser
            {
                UserName = trimmedEmail,
                Email = trimmedEmail,
                EmailConfirmed = false,
                FullName = fullName,
                StudentNumber = trimmedStudentNumber,
                Campus = string.IsNullOrWhiteSpace(model.Campus) ? "PUP Sta. Mesa (Main Campus)" : model.Campus.Trim(),
                College = model.College?.Trim(),
                ProgramYear = model.ProgramYear?.Trim(),
                AvatarUrl = $"https://api.dicebear.com/7.x/avataaars/svg?seed={Uri.EscapeDataString(fullName)}",
                IsSuspended = false,
                CreatedAt = DateTime.UtcNow
            };

            var createResult = await _userManager.CreateAsync(user, model.Password);
            if (!createResult.Succeeded)
            {
                TempData["ToastError"] = createResult.Errors.FirstOrDefault()?.Description
                    ?? "Registration failed. Please check your password requirements.";
                return RedirectToAction("Index");
            }

            await _userManager.AddToRoleAsync(user, PupAuthHelper.RoleStudent);

            TempData["ToastSuccess"] = "Account created, pending PUP WebMail verification. Please use 'Sign in with Microsoft' to verify and sign in immediately.";
            return RedirectToAction("Index");
        }

        public async Task<IActionResult> Logout()
        {
            HttpContext.Session.Remove(PupAuthHelper.SessionKeyUserId);
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            TempData["ToastSuccess"] = "Logged out safely.";
            return RedirectToAction("Index");
        }

        [HttpGet]
        public async Task<IActionResult> Favorites()
        {
            var user = await GetCurrentUserAsync();
            if (user == null)
            {
                TempData["ToastError"] = "Please sign in with your PUP email to view Favorites.";
                return RedirectToAction("Index");
            }

            var savedItems = await _dbContext.Favorites
                .AsNoTracking()
                .Where(f => f.UserId == user.Id && !f.Item.IsHidden)
                .Include(f => f.Item)
                    .ThenInclude(i => i.Images)
                .Include(f => f.Item)
                    .ThenInclude(i => i.User)
                .OrderByDescending(f => f.Item.CreatedAt)
                .Select(f => f.Item)
                .ToListAsync();

            var vm = new DashboardViewModel
            {
                CurrentUser = user,
                Items = savedItems,
                SavedItemIds = savedItems.Select(i => i.ItemId).ToHashSet(),
                CampusLocations = await GetActiveLocationsAsync(),
                UnreadMessagesCount = await GetUnreadCountAsync(user.Id),
                IsModerator = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user)
            };

            return View(vm);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ToggleBookmark(int itemId, string? returnUrl = null)
        {
            var user = await GetCurrentUserAsync();
            if (user == null) return RedirectToAction("Index");

            var existingFavorite = await _dbContext.Favorites
                .FirstOrDefaultAsync(f => f.UserId == user.Id && f.ItemId == itemId);

            if (existingFavorite != null)
            {
                _dbContext.Favorites.Remove(existingFavorite);
                await _dbContext.SaveChangesAsync();
                TempData["ToastSuccess"] = "Removed post from Favorites.";
            }
            else
            {
                var itemExists = await _dbContext.Items.AnyAsync(i => i.ItemId == itemId && !i.IsHidden);
                if (itemExists)
                {
                    _dbContext.Favorites.Add(new Favorite
                    {
                        UserId = user.Id,
                        ItemId = itemId,
                        CreatedAt = DateTime.UtcNow
                    });
                    try
                    {
                        await _dbContext.SaveChangesAsync();
                        TempData["ToastSuccess"] = "Saved post to Favorites!";
                    }
                    catch (DbUpdateException)
                    {
                        // Concurrent duplicate bookmark insert; treat as already saved.
                        TempData["ToastSuccess"] = "Saved post to Favorites!";
                    }
                }
            }

            if (!string.IsNullOrWhiteSpace(returnUrl) && Url.IsLocalUrl(returnUrl))
                return Redirect(returnUrl);

            return RedirectToAction("Index");
        }

        [HttpGet]
        public async Task<IActionResult> Create(string type = "lost")
        {
            var user = await GetCurrentUserAsync();
            if (user == null)
            {
                TempData["ToastError"] = "Please sign in first to create a report.";
                return RedirectToAction("Index");
            }

            var phNow = DateTime.UtcNow.AddHours(8);
            var vm = new CreatePostViewModel
            {
                CurrentUser = user,
                Item = new Item
                {
                    ItemType = PupAuthHelper.NormalizeItemType(type),
                    Campus = user.Campus ?? "PUP Sta. Mesa (Main Campus)"
                },
                Date = phNow.ToString("yyyy-MM-dd"),
                Time = phNow.ToString("HH:mm"),
                CampusLocations = await GetActiveLocationsAsync(),
                UnreadMessagesCount = await GetUnreadCountAsync(user.Id),
                IsModerator = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user)
            };

            return View(vm);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Create(CreatePostViewModel vm, IFormFile? photoFile)
        {
            var user = await GetCurrentUserAsync();
            if (user == null)
            {
                TempData["ToastError"] = "Please sign in first to publish a report.";
                return RedirectToAction("Index");
            }

            var item = vm.Item ?? new Item();
            if (string.IsNullOrWhiteSpace(item.Description) && !string.IsNullOrWhiteSpace(item.IdentifyingFeatures))
            {
                item.Description = item.IdentifyingFeatures.Trim();
            }

            var activeLocations = await GetActiveLocationsAsync();
            var trimmedCategory = item.Category?.Trim() ?? string.Empty;
            var trimmedLocation = item.Location?.Trim() ?? string.Empty;

            ModelState.Clear();
            if (string.IsNullOrWhiteSpace(item.Title))
                ModelState.AddModelError("Item.Title", "Item Name is required.");
            if (string.IsNullOrWhiteSpace(trimmedCategory) ||
                !IskoFindConstants.Categories.Contains(trimmedCategory, StringComparer.OrdinalIgnoreCase))
                ModelState.AddModelError("Item.Category", "Please select a valid item category.");
            if (string.IsNullOrWhiteSpace(trimmedLocation) ||
                !activeLocations.Contains(trimmedLocation, StringComparer.OrdinalIgnoreCase))
                ModelState.AddModelError("Item.Location", "Please select a valid campus location.");
            DateTime parsedDate = default;
            TimeSpan parsedTime = default;
            if (string.IsNullOrWhiteSpace(vm.Date) ||
                !DateTime.TryParseExact(vm.Date.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out parsedDate))
                ModelState.AddModelError("Date", "Please enter a valid date (YYYY-MM-DD).");
            if (string.IsNullOrWhiteSpace(vm.Time) ||
                !TimeSpan.TryParse(vm.Time.Trim(), CultureInfo.InvariantCulture, out parsedTime))
                ModelState.AddModelError("Time", "Please enter a valid time.");
            if (string.IsNullOrWhiteSpace(item.IdentifyingFeatures))
                ModelState.AddModelError("Item.IdentifyingFeatures", "Identifying Features are required.");

            string? validatedExt = null;
            if (photoFile != null && photoFile.Length > 0)
            {
                var (isValid, errorMsg, ext) = await FileUploadHelper.ValidateImageAsync(photoFile);
                if (!isValid)
                {
                    ModelState.AddModelError("photoFile", errorMsg ?? "Invalid image upload.");
                }
                else
                {
                    validatedExt = ext;
                }
            }

            if (!ModelState.IsValid)
            {
                vm.CurrentUser = user;
                vm.CampusLocations = activeLocations;
                vm.UnreadMessagesCount = await GetUnreadCountAsync(user.Id);
                vm.IsModerator = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user);
                TempData["ToastError"] = "Please fill in all required fields with valid values before submitting.";
                return View(vm);
            }

            string? savedRelativeImagePath = null;
            if (photoFile != null && photoFile.Length > 0 && !string.IsNullOrEmpty(validatedExt))
            {
                savedRelativeImagePath = await FileUploadHelper.SavePublicItemImageAsync(_environment, photoFile, validatedExt);
            }

            var canonicalCategory = IskoFindConstants.Categories.First(c => string.Equals(c, trimmedCategory, StringComparison.OrdinalIgnoreCase));
            var canonicalLocation = activeLocations.First(l => string.Equals(l, trimmedLocation, StringComparison.OrdinalIgnoreCase));
            var normalizedType = PupAuthHelper.NormalizeItemType(item.ItemType);

            var entity = new Item
            {
                UserId = user.Id,
                ItemType = normalizedType,
                Title = item.Title.Trim(),
                Category = canonicalCategory,
                Description = item.Description.Trim(),
                IdentifyingFeatures = item.IdentifyingFeatures.Trim(),
                DateOccurred = DateTime.SpecifyKind(parsedDate.Date.Add(parsedTime), DateTimeKind.Utc),
                Campus = string.IsNullOrWhiteSpace(item.Campus) ? "PUP Sta. Mesa (Main Campus)" : item.Campus.Trim(),
                Location = canonicalLocation,
                SpecificSpot = string.IsNullOrWhiteSpace(item.SpecificSpot) ? null : item.SpecificSpot.Trim(),
                CurrentCustody = string.IsNullOrWhiteSpace(item.CurrentCustody) ? "With Poster" : item.CurrentCustody.Trim(),
                SecretDetail = string.IsNullOrWhiteSpace(item.SecretDetail) ? null : item.SecretDetail.Trim(),
                BlurSensitive = item.BlurSensitive,
                Status = normalizedType == "found" ? "Found" : "Lost",
                ModerationStatus = "Active",
                IsHidden = false,
                CreatedAt = DateTime.UtcNow
            };

            if (!string.IsNullOrEmpty(savedRelativeImagePath))
            {
                entity.Images.Add(new ItemImage
                {
                    ImagePath = savedRelativeImagePath,
                    UploadedAt = DateTime.UtcNow
                });
            }

            try
            {
                _dbContext.Items.Add(entity);
                await _dbContext.SaveChangesAsync();
            }
            catch
            {
                if (!string.IsNullOrEmpty(savedRelativeImagePath))
                {
                    FileUploadHelper.DeleteStoredFile(_environment, savedRelativeImagePath);
                }
                throw;
            }

            TempData["ToastSuccess"] = $"{(entity.ItemType == "found" ? "Found" : "Lost")} item report published to the feed!";
            return RedirectToAction("Index", new { tab = entity.ItemType });
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> FlagItem(int itemId, string reason = "Suspicious post flagged by student", string? description = null)
        {
            var user = await GetCurrentUserAsync();
            if (user == null) return RedirectToAction("Index");

            var item = await _dbContext.Items.FirstOrDefaultAsync(i => i.ItemId == itemId && !i.IsHidden);
            if (item != null)
            {
                var alreadyReported = await _dbContext.Reports.AnyAsync(r =>
                    r.ItemId == item.ItemId &&
                    r.ReporterId == user.Id &&
                    r.Status == "Pending");

                if (alreadyReported)
                {
                    TempData["ToastSuccess"] = "You have already flagged this listing for OSAS Moderator review.";
                    return RedirectToAction("Index");
                }

                var normalizedReason = string.IsNullOrWhiteSpace(reason)
                    ? "Suspicious post flagged by student"
                    : reason.Trim();
                if (normalizedReason.Length > 150) normalizedReason = normalizedReason[..150];

                var normalizedDescription = string.IsNullOrWhiteSpace(description) ? null : description.Trim();
                if (normalizedDescription != null && normalizedDescription.Length > 1000)
                {
                    normalizedDescription = normalizedDescription[..1000];
                }

                _dbContext.Reports.Add(new Report
                {
                    ItemId = item.ItemId,
                    ReporterId = user.Id,
                    Reason = normalizedReason,
                    Description = normalizedDescription,
                    Status = "Pending",
                    CreatedAt = DateTime.UtcNow
                });

                item.ModerationStatus = "Flagged";
                item.FlagReason = normalizedReason;
                item.UpdatedAt = DateTime.UtcNow;

                await _dbContext.SaveChangesAsync();
                TempData["ToastSuccess"] = "Report flagged for OSAS Moderator review.";
            }

            return RedirectToAction("Index");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> MarkReturned(int itemId)
        {
            var user = await GetCurrentUserAsync();
            if (user == null) return RedirectToAction("Index");

            var item = await _dbContext.Items
                .Include(i => i.Claims)
                .FirstOrDefaultAsync(i => i.ItemId == itemId);

            if (item == null)
            {
                TempData["ToastError"] = "Item post was not found.";
                return RedirectToAction("Index");
            }

            var isAdmin = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user);
            var isOwnerOrParty = item.UserId == user.Id ||
                                 item.Claims.Any(c => (c.ClaimantId == user.Id || c.FinderId == user.Id) && c.Status == "Approved");

            if (!isAdmin && !isOwnerOrParty)
            {
                TempData["ToastError"] = "You are not authorized to mark this item as reunited.";
                return RedirectToAction("Index");
            }

            if (item.Status is "Reunited" or "Successfully Returned")
            {
                TempData["ToastSuccess"] = "This item is already marked as Reunited.";
                return RedirectToAction("Index");
            }

            if (!isAdmin && item.Claims.Any(c => c.IsDisputed || c.Status == "Disputed"))
            {
                TempData["ToastError"] = "This listing has an active dispute and must be resolved by OSAS Moderation.";
                return RedirectToAction("Index");
            }

            item.Status = "Reunited";
            item.ModerationStatus = "Archived";
            item.UpdatedAt = DateTime.UtcNow;

            await _dbContext.SaveChangesAsync();
            TempData["ToastSuccess"] = "Item marked as Reunited!";
            return RedirectToAction("Index");
        }
    }
}