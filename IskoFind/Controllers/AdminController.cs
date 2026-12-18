using IskoFind.Data;
using IskoFind.Models;
using IskoFind.Models.Entities;
using IskoFind.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace IskoFind.Controllers
{
    [Authorize(Roles = PupAuthHelper.RoleAdmin)]
    public class AdminController : Controller
    {
        private readonly ApplicationDbContext _dbContext;
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly RoleManager<IdentityRole> _roleManager;
        private readonly IWebHostEnvironment _environment;

        public AdminController(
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

        private async Task<ApplicationUser?> GetCurrentAdminAsync()
        {
            var user = await PupAuthHelper.ResolveCurrentUserAsync(
                HttpContext,
                User,
                _dbContext,
                _userManager,
                _roleManager);

            if (user == null || user.IsSuspended) return null;

            var isEffectiveAdmin = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user);
            return isEffectiveAdmin ? user : null;
        }

        private async Task<int> GetUnreadCountAsync(string userId)
        {
            return await _dbContext.ConversationParticipants
                .CountAsync(cp => cp.UserId == userId && cp.HasUnread);
        }

        [HttpGet]
        public async Task<IActionResult> Index(string status = "all")
        {
            var admin = await GetCurrentAdminAsync();
            if (admin == null)
            {
                TempData["ToastError"] = "OSAS Moderator authorization required.";
                return RedirectToAction("Index", "Home");
            }

            IQueryable<Item> query = _dbContext.Items
                .AsNoTracking()
                .Include(i => i.Images)
                .Include(i => i.User)
                .Include(i => i.Reports);

            if (!string.IsNullOrWhiteSpace(status) && status != "all")
            {
                var filter = status.Trim();
                query = query.Where(i => i.ModerationStatus == filter);
            }

            var vm = new AdminDashboardViewModel
            {
                CurrentUser = admin,
                AllItems = await query.OrderByDescending(i => i.CreatedAt).ToListAsync(),
                StatusFilter = status,
                ActivePostsCount = await _dbContext.Items.CountAsync(i => i.ModerationStatus == "Active" && !i.IsHidden),
                PendingClaimsCount = await _dbContext.Claims.CountAsync(c => c.Status == "Pending" || c.Status == "Disputed"),
                FlaggedReportsCount = await _dbContext.Items.CountAsync(i => i.ModerationStatus == "Flagged"),
                ReunitedItemsCount = await _dbContext.Items.CountAsync(i => i.Status == "Reunited" || i.Status == "Successfully Returned"),
                UnreadMessagesCount = await GetUnreadCountAsync(admin.Id),
                IsModerator = true
            };

            return View(vm);
        }

        // Full moderator review page for one listing, including all photos and reports.
        [HttpGet]
        public async Task<IActionResult> Details(int itemId)
        {
            var admin = await GetCurrentAdminAsync();
            if (admin == null)
            {
                TempData["ToastError"] = "OSAS Moderator authorization required.";
                return RedirectToAction("Index", "Home");
            }

            var item = await _dbContext.Items
                .AsNoTracking()
                .Include(i => i.Images)
                .Include(i => i.User)
                .Include(i => i.Reports)
                    .ThenInclude(r => r.Reporter)
                .FirstOrDefaultAsync(i => i.ItemId == itemId);

            if (item == null)
            {
                TempData["ToastError"] = "The requested listing could not be found.";
                return RedirectToAction(nameof(Index));
            }

            ViewData["NavUser"] = admin;
            ViewData["ActiveNav"] = "admin";
            ViewData["IsAdmin"] = true;
            ViewData["UnreadCount"] = await GetUnreadCountAsync(admin.Id);

            return View(item);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ApprovePost(int itemId)
        {
            var admin = await GetCurrentAdminAsync();
            if (admin == null) return RedirectToAction("Index", "Home");

            var item = await _dbContext.Items
                .Include(i => i.Reports)
                .FirstOrDefaultAsync(i => i.ItemId == itemId);

            if (item != null)
            {
                item.ModerationStatus = "Active";
                item.IsHidden = false;
                item.FlagReason = null;
                item.UpdatedAt = DateTime.UtcNow;

                foreach (var report in item.Reports.Where(r => r.Status == "Pending"))
                {
                    report.Status = "Dismissed";
                    report.ReviewedByUserId = admin.Id;
                    report.ResolvedAt = DateTime.UtcNow;
                }

                _dbContext.Notifications.Add(new Notification
                {
                    UserId = item.UserId,
                    Type = "Moderation",
                    Title = "Post Approved",
                    Message = $"Your listing '{item.Title}' was approved by OSAS Moderation.",
                    ReferenceType = "Item",
                    ReferenceId = item.ItemId,
                    IsRead = false,
                    CreatedAt = DateTime.UtcNow
                });

                await _dbContext.SaveChangesAsync();
                TempData["ToastSuccess"] = $"Approved '{item.Title}'.";
            }

            return RedirectToAction("Index");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> EditPost(
            int itemId,
            string title,
            string category,
            string description,
            string? identifyingFeatures,
            string itemType,
            DateTime? dateOccurred,
            string campus,
            string location,
            string? specificSpot,
            string? currentCustody,
            string? secretDetail,
            bool blurSensitive,
            string status,
            string moderationStatus,
            IFormFile? photoFile,
            bool removePhoto = false)
        {
            var admin = await GetCurrentAdminAsync();
            if (admin == null) return RedirectToAction("Index", "Home");

            var item = await _dbContext.Items
                .Include(i => i.Images)
                .FirstOrDefaultAsync(i => i.ItemId == itemId);

            if (item == null)
            {
                TempData["ToastError"] = "The listing could not be found.";
                return RedirectToAction(nameof(Index));
            }

            if (string.IsNullOrWhiteSpace(title) ||
                string.IsNullOrWhiteSpace(category) ||
                string.IsNullOrWhiteSpace(description) ||
                string.IsNullOrWhiteSpace(location))
            {
                TempData["ToastError"] = "Title, category, description, and location are required.";
                return RedirectToAction(nameof(Details), new { itemId });
            }

            var normalizedType = string.IsNullOrWhiteSpace(itemType)
                ? string.Empty
                : itemType.Trim().ToLowerInvariant();

            if (normalizedType is not ("found" or "lost" or "missing"))
            {
                TempData["ToastError"] = "Choose either a lost or found listing type.";
                return RedirectToAction(nameof(Details), new { itemId });
            }

            var allowedStatuses = new[]
            {
                "Lost", "Missing", "Found", "Unclaimed", "Pending Claim",
                "Reunited", "Successfully Returned"
            };
            var allowedModerationStatuses = new[]
            {
                "Active", "Pending Verification", "Flagged", "Archived"
            };

            var normalizedStatus = status?.Trim() ?? string.Empty;
            var normalizedModerationStatus = moderationStatus?.Trim() ?? string.Empty;

            if (!allowedStatuses.Contains(normalizedStatus, StringComparer.OrdinalIgnoreCase) ||
                !allowedModerationStatuses.Contains(normalizedModerationStatus, StringComparer.OrdinalIgnoreCase))
            {
                TempData["ToastError"] = "The selected listing or moderation status is invalid.";
                return RedirectToAction(nameof(Details), new { itemId });
            }

            string? validatedExt = null;
            if (photoFile != null && photoFile.Length > 0)
            {
                var (isValid, errorMsg, ext) = await FileUploadHelper.ValidateImageAsync(photoFile);
                if (!isValid)
                {
                    TempData["ToastError"] = errorMsg ?? "Invalid replacement image.";
                    return RedirectToAction(nameof(Details), new { itemId });
                }
                validatedExt = ext;
            }

            var oldImagePaths = new List<string>();
            string? newImagePath = null;
            string? uploadedImagePath = null;

            try
            {
                // Removing the gallery and uploading a new photo can be done together.
                if (removePhoto)
                {
                    oldImagePaths.AddRange(item.Images
                        .Where(i => !string.IsNullOrWhiteSpace(i.ImagePath))
                        .Select(i => i.ImagePath));

                    _dbContext.RemoveRange(item.Images);
                }

                if (photoFile != null && photoFile.Length > 0 && !string.IsNullOrEmpty(validatedExt))
                {
                    newImagePath = await FileUploadHelper.SavePublicItemImageAsync(_environment, photoFile, validatedExt);
                    uploadedImagePath = newImagePath;

                    if (!removePhoto)
                    {
                        // Replace the first/primary image while preserving any additional photos.
                        var primaryImage = item.Images
                            .OrderBy(i => i.UploadedAt)
                            .FirstOrDefault();

                        if (primaryImage != null)
                        {
                            oldImagePaths.Add(primaryImage.ImagePath);
                            primaryImage.ImagePath = newImagePath;
                            primaryImage.UploadedAt = DateTime.UtcNow;
                            newImagePath = null; // The path is now tracked by EF.
                        }
                        else
                        {
                            item.Images.Add(new ItemImage
                            {
                                ImagePath = newImagePath,
                                UploadedAt = DateTime.UtcNow
                            });
                            newImagePath = null; // The path is now tracked by EF.
                        }
                    }
                    else
                    {
                        item.Images.Add(new ItemImage
                        {
                            ImagePath = newImagePath,
                            UploadedAt = DateTime.UtcNow
                        });
                        newImagePath = null; // The path is now tracked by EF.
                    }
                }

                item.Title = title.Trim();
                item.Category = category.Trim();
                item.Description = description.Trim();
                item.IdentifyingFeatures = identifyingFeatures?.Trim() ?? string.Empty;
                item.ItemType = normalizedType == "missing" ? "lost" : normalizedType;
                if (dateOccurred.HasValue)
                {
                    item.DateOccurred = DateTime.SpecifyKind(dateOccurred.Value, DateTimeKind.Utc);
                }
                item.Campus = campus?.Trim() ?? string.Empty;
                item.Location = location.Trim();
                item.SpecificSpot = specificSpot?.Trim();
                item.CurrentCustody = currentCustody?.Trim();
                item.SecretDetail = secretDetail?.Trim();
                item.BlurSensitive = blurSensitive;
                item.Status = normalizedStatus;
                item.ModerationStatus = normalizedModerationStatus;
                item.IsHidden = string.Equals(item.ModerationStatus, "Archived", StringComparison.OrdinalIgnoreCase);
                item.UpdatedAt = DateTime.UtcNow;

                await _dbContext.SaveChangesAsync();
                uploadedImagePath = null; // The new file is now referenced by the committed database row.

                // Delete old files only after the database update succeeds.
                foreach (var oldPath in oldImagePaths.Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    FileUploadHelper.DeleteStoredFile(_environment, oldPath);
                }

                TempData["ToastSuccess"] = $"Updated '{item.Title}'.";
            }
            catch
            {
                // If saving failed after a new upload, clean up the unreferenced file.
                if (!string.IsNullOrWhiteSpace(uploadedImagePath))
                {
                    FileUploadHelper.DeleteStoredFile(_environment, uploadedImagePath);
                }

                throw;
            }

            return RedirectToAction(nameof(Details), new { itemId });
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ToggleHidePost(int itemId)
        {
            var admin = await GetCurrentAdminAsync();
            if (admin == null) return RedirectToAction("Index", "Home");

            var item = await _dbContext.Items.FirstOrDefaultAsync(i => i.ItemId == itemId);
            if (item != null)
            {
                item.IsHidden = !item.IsHidden;
                if (item.IsHidden)
                {
                    item.ModerationStatus = "Archived";
                }
                else if (item.ModerationStatus == "Archived")
                {
                    item.ModerationStatus = "Active";
                }
                item.UpdatedAt = DateTime.UtcNow;

                await _dbContext.SaveChangesAsync();
                TempData["ToastSuccess"] = item.IsHidden
                    ? $"Hidden '{item.Title}' from feed."
                    : $"Restored '{item.Title}' to feed.";
            }

            return RedirectToAction("Index");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> DeletePost(int itemId)
        {
            var admin = await GetCurrentAdminAsync();
            if (admin == null) return RedirectToAction("Index", "Home");

            var item = await _dbContext.Items
                .Include(i => i.Images)
                .FirstOrDefaultAsync(i => i.ItemId == itemId);

            if (item != null)
            {
                var imagePaths = item.Images
                    .Where(img => !string.IsNullOrWhiteSpace(img.ImagePath))
                    .Select(img => img.ImagePath)
                    .ToList();

                var title = item.Title;
                _dbContext.Items.Remove(item);
                await _dbContext.SaveChangesAsync();

                foreach (var imagePath in imagePaths)
                {
                    FileUploadHelper.DeleteStoredFile(_environment, imagePath);
                }

                TempData["ToastSuccess"] = $"Deleted post '{title}'.";
            }

            return RedirectToAction("Index");
        }

        [HttpGet]
        public async Task<IActionResult> Audit()
        {
            var admin = await GetCurrentAdminAsync();
            if (admin == null)
            {
                TempData["ToastError"] = "OSAS Moderator authorization required.";
                return RedirectToAction("Index", "Home");
            }

            var vm = new AdminAuditViewModel
            {
                CurrentUser = admin,
                Claims = await _dbContext.Claims
                    .AsNoTracking()
                    .Include(c => c.Item)
                    .Include(c => c.Claimant)
                    .Include(c => c.Finder)
                    .Include(c => c.Conversation)
                    .OrderByDescending(c => c.CreatedAt)
                    .ToListAsync(),
                HandoverChats = await _dbContext.Conversations
                    .AsNoTracking()
                    .Include(c => c.Item)
                    .Include(c => c.Initiator)
                    .Include(c => c.Participants)
                        .ThenInclude(p => p.User)
                    .Include(c => c.Messages.OrderBy(m => m.SentAt))
                        .ThenInclude(m => m.Sender)
                    .OrderByDescending(c => c.CreatedAt)
                    .ToListAsync(),
                Users = await _dbContext.Users
                    .AsNoTracking()
                    .Include(u => u.Warnings)
                    .OrderBy(u => u.FullName)
                    .ToListAsync(),
                Reports = await _dbContext.Reports
                    .AsNoTracking()
                    .Include(r => r.Item)
                    .Include(r => r.Reporter)
                    .OrderByDescending(r => r.CreatedAt)
                    .ToListAsync(),
                UnreadMessagesCount = await GetUnreadCountAsync(admin.Id),
                IsModerator = true
            };

            return View(vm);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ResolveClaim(int claimId, string decision)
        {
            var admin = await GetCurrentAdminAsync();
            if (admin == null) return RedirectToAction("Index", "Home");

            var isApprove = string.Equals(decision, "Approve", StringComparison.OrdinalIgnoreCase);
            var isReject = string.Equals(decision, "Reject", StringComparison.OrdinalIgnoreCase);
            if (!isApprove && !isReject)
            {
                TempData["ToastError"] = "Invalid moderation decision.";
                return RedirectToAction("Audit");
            }

            var claim = await _dbContext.Claims
                .Include(c => c.Item)
                .Include(c => c.Conversation)
                .FirstOrDefaultAsync(c => c.ClaimId == claimId);

            if (claim != null)
            {
                if (string.Equals(claim.Conversation?.HandoverStatus, "Completed", StringComparison.OrdinalIgnoreCase))
                {
                    TempData["ToastError"] = "A completed handover cannot be re-resolved.";
                    return RedirectToAction("Audit");
                }

                if (isApprove)
                {
                    if (string.IsNullOrWhiteSpace(claim.SubmittedPupIdNumber) ||
                        string.IsNullOrWhiteSpace(claim.SubmittedPupIdName))
                    {
                        TempData["ToastError"] = "Cannot approve claim: PUP Student ID details have not been submitted.";
                        return RedirectToAction("Audit");
                    }

                    claim.Status = "Approved";
                    claim.IdVerifiedMatch = true;
                    claim.IsDisputed = false;
                    claim.ResolvedAt = DateTime.UtcNow;

                    if (claim.Conversation != null)
                    {
                        claim.Conversation.HandoverStatus = "Verified";
                        claim.Conversation.IdConfirmedByPoster = true;
                        claim.Conversation.IsDisputed = false;

                        _dbContext.Messages.Add(new Message
                        {
                            ConversationId = claim.Conversation.ConversationId,
                            SenderId = null,
                            IsSystemMessage = true,
                            MessageContent = $"OSAS Moderator ({admin.FullName}) verified and approved this claim.",
                            SentAt = DateTime.UtcNow
                        });
                    }

                    if (claim.Item != null)
                    {
                        claim.Item.ModerationStatus = "Active";
                        claim.Item.UpdatedAt = DateTime.UtcNow;
                    }

                    _dbContext.Notifications.Add(new Notification
                    {
                        UserId = claim.ClaimantId,
                        Type = "Claim",
                        Title = "Claim Approved by OSAS",
                        Message = $"Your claim for '{claim.Item?.Title}' was approved by OSAS Moderation.",
                        ReferenceType = "Claim",
                        ReferenceId = claim.ClaimId,
                        IsRead = false,
                        CreatedAt = DateTime.UtcNow
                    });

                    await _dbContext.SaveChangesAsync();
                    TempData["ToastSuccess"] = "Claim verified & approved!";
                }
                else
                {
                    claim.Status = "Rejected";
                    claim.IdVerifiedMatch = false;
                    claim.IsDisputed = false;
                    claim.ResolvedAt = DateTime.UtcNow;

                    if (claim.Conversation != null)
                    {
                        claim.Conversation.IsDisputed = false;

                        _dbContext.Messages.Add(new Message
                        {
                            ConversationId = claim.Conversation.ConversationId,
                            SenderId = null,
                            IsSystemMessage = true,
                            MessageContent = $"OSAS Moderator ({admin.FullName}) rejected this claim and reopened the listing.",
                            SentAt = DateTime.UtcNow
                        });
                    }

                    if (claim.Item != null && claim.Item.Status == "Pending Claim")
                    {
                        claim.Item.Status = PupAuthHelper.NormalizeItemType(claim.Item.ItemType) == "found" ? "Found" : "Lost";
                        claim.Item.ModerationStatus = "Active";
                        claim.Item.UpdatedAt = DateTime.UtcNow;
                    }

                    _dbContext.Notifications.Add(new Notification
                    {
                        UserId = claim.ClaimantId,
                        Type = "Claim",
                        Title = "Claim Rejected by OSAS",
                        Message = $"Your claim for '{claim.Item?.Title}' was rejected following OSAS audit.",
                        ReferenceType = "Claim",
                        ReferenceId = claim.ClaimId,
                        IsRead = false,
                        CreatedAt = DateTime.UtcNow
                    });

                    await _dbContext.SaveChangesAsync();
                    TempData["ToastSuccess"] = "Claim rejected and item reopened.";
                }
            }

            return RedirectToAction("Audit");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> WarnUser(string userId, string warningMessage)
        {
            var admin = await GetCurrentAdminAsync();
            if (admin == null) return RedirectToAction("Index", "Home");

            var target = await _dbContext.Users.FirstOrDefaultAsync(u => u.Id == userId);
            if (target != null)
            {
                var msg = string.IsNullOrWhiteSpace(warningMessage)
                    ? "Official OSAS Warning: Please adhere to Hanapp verification & handover guidelines."
                    : warningMessage.Trim();
                if (msg.Length > 1000) msg = msg[..1000];
                var notifMsg = msg.Length > 500 ? msg[..500] : msg;

                _dbContext.UserWarnings.Add(new UserWarning
                {
                    UserId = target.Id,
                    IssuedByUserId = admin.Id,
                    Message = msg,
                    CreatedAt = DateTime.UtcNow
                });

                _dbContext.Notifications.Add(new Notification
                {
                    UserId = target.Id,
                    Type = "Warning",
                    Title = "Official OSAS Warning",
                    Message = notifMsg,
                    IsRead = false,
                    CreatedAt = DateTime.UtcNow
                });

                await _dbContext.SaveChangesAsync();
                TempData["ToastSuccess"] = $"Issued warning to {target.FullName}.";
            }

            return RedirectToAction("Audit");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ToggleSuspendUser(string userId)
        {
            var admin = await GetCurrentAdminAsync();
            if (admin == null) return RedirectToAction("Index", "Home");

            var target = await _dbContext.Users.FirstOrDefaultAsync(u => u.Id == userId);
            if (target != null && target.Id != admin.Id)
            {
                target.IsSuspended = !target.IsSuspended;
                await _userManager.UpdateSecurityStampAsync(target);
                await _dbContext.SaveChangesAsync();

                TempData["ToastSuccess"] = target.IsSuspended
                    ? $"Suspended account {target.FullName}."
                    : $"Reinstated account {target.FullName}.";
            }

            return RedirectToAction("Audit");
        }
    }
}
