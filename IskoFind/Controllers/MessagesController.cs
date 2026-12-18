using IskoFind.Data;
using IskoFind.Models;
using IskoFind.Models.Entities;
using IskoFind.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace IskoFind.Controllers
{
    public class MessagesController : Controller
    {
        private readonly ApplicationDbContext _dbContext;
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly RoleManager<IdentityRole> _roleManager;
        private readonly IWebHostEnvironment _environment;
        private readonly ILogger<MessagesController> _logger;

        public MessagesController(
            ApplicationDbContext dbContext,
            UserManager<ApplicationUser> userManager,
            RoleManager<IdentityRole> roleManager,
            IWebHostEnvironment environment,
            ILogger<MessagesController>? logger = null)
        {
            _dbContext = dbContext;
            _userManager = userManager;
            _roleManager = roleManager;
            _environment = environment;
            _logger = logger ?? NullLogger<MessagesController>.Instance;
        }

        private Task<ApplicationUser?> GetCurrentUserAsync() =>
            PupAuthHelper.ResolveCurrentUserAsync(
                HttpContext,
                User,
                _dbContext,
                _userManager,
                _roleManager);

        private async Task<int> GetUnreadCountAsync(string userId)
        {
            return await _dbContext.ConversationParticipants
                .CountAsync(cp => cp.UserId == userId && cp.HasUnread);
        }

        [HttpGet]
        public async Task<IActionResult> Index(int? id = null)
        {
            var user = await GetCurrentUserAsync();
            if (user == null)
            {
                TempData["ToastError"] = "Please sign in with your PUP email to access Messages.";
                return RedirectToAction("Index", "Home");
            }

            var isModerator = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user);

            IQueryable<Conversation> convQuery = _dbContext.Conversations
                .Include(c => c.Item)
                    .ThenInclude(i => i.Images)
                .Include(c => c.Initiator)
                .Include(c => c.Participants)
                    .ThenInclude(p => p.User)
                .Include(c => c.Messages.OrderBy(m => m.SentAt))
                    .ThenInclude(m => m.Sender)
                .Include(c => c.Claims);

            if (!isModerator)
            {
                convQuery = convQuery.Where(c => c.Participants.Any(p => p.UserId == user.Id));
            }

            var myConversations = await convQuery
                .OrderByDescending(c => c.CreatedAt)
                .ToListAsync();

            var active = id.HasValue
                ? myConversations.FirstOrDefault(c => c.ConversationId == id.Value)
                : myConversations.FirstOrDefault();

            if (active != null)
            {
                var myParticipant = active.Participants.FirstOrDefault(p => p.UserId == user.Id);
                if (myParticipant != null && myParticipant.HasUnread)
                {
                    myParticipant.HasUnread = false;
                    myParticipant.LastReadAt = DateTime.UtcNow;
                    await _dbContext.SaveChangesAsync();
                }
            }

            var otherParticipant = active?.Participants
                .FirstOrDefault(p => p.UserId != user.Id)?.User;

            var activeClaim = active?.Claims
                .OrderByDescending(c => c.CreatedAt)
                .FirstOrDefault();

            if (activeClaim != null && !string.IsNullOrWhiteSpace(activeClaim.ProofImagePath))
            {
                _dbContext.Entry(activeClaim).State = EntityState.Detached;
                activeClaim.ProofImagePath = Url.Action(nameof(ProofImage), new { claimId = activeClaim.ClaimId });
            }

            var vm = new MessagesViewModel
            {
                CurrentUser = user,
                Conversations = myConversations,
                ActiveConversation = active,
                ActiveItem = active?.Item,
                ActiveClaim = activeClaim,
                OtherParticipant = otherParticipant,
                ClaimantUser = active?.Initiator ?? user,
                UnreadMessagesCount = await GetUnreadCountAsync(user.Id),
                IsModerator = isModerator
            };

            return View(vm);
        }

        [HttpGet]
        public async Task<IActionResult> ProofImage(int claimId)
        {
            var user = await GetCurrentUserAsync();
            if (user == null)
            {
                return Unauthorized();
            }

            var claim = await _dbContext.Claims
                .AsNoTracking()
                .Include(c => c.Item)
                .Include(c => c.Conversation)
                    .ThenInclude(conv => conv!.Participants)
                .FirstOrDefaultAsync(c => c.ClaimId == claimId);

            if (claim == null || string.IsNullOrWhiteSpace(claim.ProofImagePath))
            {
                return NotFound();
            }

            var isModerator = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user);
            var isAuthorized = isModerator ||
                               claim.ClaimantId == user.Id ||
                               claim.FinderId == user.Id ||
                               claim.Item.UserId == user.Id ||
                               (claim.Conversation?.Participants.Any(p => p.UserId == user.Id) ?? false);

            if (!isAuthorized)
            {
                return Forbid();
            }

            var (fullPath, contentType) = FileUploadHelper.ResolveClaimProofFile(_environment, claim.ProofImagePath);
            if (string.IsNullOrWhiteSpace(fullPath))
            {
                return NotFound();
            }

            Response.Headers.CacheControl = "no-store, private";
            return PhysicalFile(fullPath, contentType);
        }

        [HttpGet]
        public async Task<IActionResult> StartThread(int itemId)
        {
            var user = await GetCurrentUserAsync();
            if (user == null)
            {
                TempData["ToastError"] = "Please sign in first to start a claim or found handover chat.";
                return RedirectToAction("Index", "Home");
            }

            var item = await _dbContext.Items
                .AsNoTracking()
                .FirstOrDefaultAsync(i => i.ItemId == itemId && !i.IsHidden);

            if (item == null)
            {
                TempData["ToastError"] = "Item post was not found.";
                return RedirectToAction("Index", "Home");
            }

            if (item.UserId == user.Id)
            {
                TempData["ToastError"] = "You cannot start a claim thread on your own listing.";
                return RedirectToAction("Index", "Home");
            }

            if (item.Status is "Reunited" or "Successfully Returned" ||
                string.Equals(item.ModerationStatus, "Archived", StringComparison.OrdinalIgnoreCase))
            {
                TempData["ToastError"] = "This listing has already been reunited or archived.";
                return RedirectToAction("Index", "Home");
            }

            var existing = await _dbContext.Conversations
                .FirstOrDefaultAsync(c =>
                    c.ItemId == item.ItemId &&
                    c.Participants.Any(p => p.UserId == user.Id));

            if (existing != null)
            {
                return RedirectToAction("Index", new { id = existing.ConversationId });
            }

            var isFoundPost = PupAuthHelper.NormalizeItemType(item.ItemType) == "found";
            var actionWord = isFoundPost ? "Claim" : "Found";
            var strategy = _dbContext.Database.CreateExecutionStrategy();
            var attempt = 0;

            try
            {
                var targetConversationId = await strategy.ExecuteAsync(async () =>
                {
                    if (attempt++ > 0)
                    {
                        _dbContext.ChangeTracker.Clear();
                    }

                    var concurrentExisting = await _dbContext.Conversations
                        .AsNoTracking()
                        .FirstOrDefaultAsync(c =>
                            c.ItemId == itemId &&
                            (c.InitiatorId == user.Id || c.Participants.Any(p => p.UserId == user.Id)));

                    if (concurrentExisting != null)
                    {
                        return concurrentExisting.ConversationId;
                    }

                    var trackedItem = await _dbContext.Items
                        .FirstOrDefaultAsync(i => i.ItemId == itemId && !i.IsHidden);

                    if (trackedItem == null ||
                        trackedItem.UserId == user.Id ||
                        trackedItem.Status is "Reunited" or "Successfully Returned" ||
                        string.Equals(trackedItem.ModerationStatus, "Archived", StringComparison.OrdinalIgnoreCase))
                    {
                        return 0;
                    }

                    var now = DateTime.UtcNow;
                    await using var transaction = await _dbContext.Database.BeginTransactionAsync();

                    var conv = new Conversation
                    {
                        ItemId = trackedItem.ItemId,
                        InitiatorId = user.Id,
                        HandoverStatus = "Awaiting ID Check",
                        CreatedAt = now,
                        Participants = new List<ConversationParticipant>
                        {
                            new()
                            {
                                UserId = user.Id,
                                JoinedAt = now,
                                LastReadAt = now,
                                HasUnread = false
                            },
                            new()
                            {
                                UserId = trackedItem.UserId,
                                JoinedAt = now,
                                HasUnread = true
                            }
                        },
                        Messages = new List<Message>
                        {
                            new()
                            {
                                SenderId = null,
                                IsSystemMessage = true,
                                MessageContent = $"{actionWord} handover thread opened for '{trackedItem.Title}' ({trackedItem.Location}). Use 'Verify PUP ID' to confirm official PUP identity before campus meetup.",
                                SentAt = now
                            }
                        }
                    };

                    _dbContext.Conversations.Add(conv);
                    await _dbContext.SaveChangesAsync();

                    if (trackedItem.Status == "Found" || trackedItem.Status == "Lost")
                    {
                        trackedItem.Status = "Pending Claim";
                        trackedItem.ModerationStatus = "Pending Verification";
                        trackedItem.UpdatedAt = now;
                    }

                    _dbContext.Claims.Add(new Claim
                    {
                        ItemId = trackedItem.ItemId,
                        ClaimantId = isFoundPost ? user.Id : trackedItem.UserId,
                        FinderId = isFoundPost ? trackedItem.UserId : user.Id,
                        ConversationId = conv.ConversationId,
                        Explanation = $"{actionWord} initiated via Hanapp direct chat.",
                        UniqueDetails = trackedItem.IdentifyingFeatures,
                        LostDateLocation = $"{trackedItem.DateOccurred:yyyy-MM-dd} at {trackedItem.Location}",
                        Status = "Pending",
                        CreatedAt = now
                    });

                    _dbContext.Notifications.Add(new Notification
                    {
                        UserId = trackedItem.UserId,
                        Type = "Claim",
                        Title = $"New {actionWord} Inquiry",
                        Message = $"{user.FullName} started a handover thread for '{trackedItem.Title}'.",
                        ReferenceType = "Conversation",
                        ReferenceId = conv.ConversationId,
                        IsRead = false,
                        CreatedAt = now
                    });

                    await _dbContext.SaveChangesAsync();
                    await transaction.CommitAsync();

                    return conv.ConversationId;
                });

                if (targetConversationId <= 0)
                {
                    TempData["ToastError"] = "This listing is no longer available for claiming.";
                    return RedirectToAction("Index", "Home");
                }

                TempData["ToastSuccess"] = $"{actionWord} chat started! Present or verify PUP ID inside the thread.";
                return RedirectToAction("Index", new { id = targetConversationId });
            }
            catch (DbUpdateException ex)
            {
                _logger.LogWarning(ex, "DbUpdateException starting {ActionWord} thread for item {ItemId} by user {UserId}.", actionWord, itemId, user.Id);
                _dbContext.ChangeTracker.Clear();

                var concurrentExisting = await _dbContext.Conversations
                    .AsNoTracking()
                    .FirstOrDefaultAsync(c =>
                        c.ItemId == itemId &&
                        (c.InitiatorId == user.Id || c.Participants.Any(p => p.UserId == user.Id)));

                if (concurrentExisting != null)
                {
                    return RedirectToAction("Index", new { id = concurrentExisting.ConversationId });
                }

                TempData["ToastError"] = "Could not start conversation. Please try again.";
                return RedirectToAction("Index", "Home");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unexpected error starting {ActionWord} thread for item {ItemId} by user {UserId}.", actionWord, itemId, user.Id);
                TempData["ToastError"] = "Unable to open the handover chat right now. Please try again.";
                return RedirectToAction("Index", "Home");
            }
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Send(int conversationId, string text)
        {
            var user = await GetCurrentUserAsync();
            if (user == null) return RedirectToAction("Index", "Home");

            if (string.IsNullOrWhiteSpace(text))
            {
                return RedirectToAction("Index", new { id = conversationId });
            }

            var trimmedText = text.Trim();
            if (trimmedText.Length > 2000)
            {
                TempData["ToastError"] = "Message cannot exceed 2000 characters.";
                return RedirectToAction("Index", new { id = conversationId });
            }

            var conv = await _dbContext.Conversations
                .Include(c => c.Participants)
                .FirstOrDefaultAsync(c => c.ConversationId == conversationId);

            if (conv == null)
            {
                return RedirectToAction("Index");
            }

            var isModerator = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user);
            var isParticipant = conv.Participants.Any(p => p.UserId == user.Id);
            if (!isParticipant && !isModerator)
            {
                TempData["ToastError"] = "You are not a participant in this conversation.";
                return RedirectToAction("Index");
            }

            var now = DateTime.UtcNow;
            _dbContext.Messages.Add(new Message
            {
                ConversationId = conv.ConversationId,
                SenderId = user.Id,
                IsSystemMessage = false,
                MessageContent = trimmedText,
                SentAt = now
            });

            foreach (var participant in conv.Participants)
            {
                if (participant.UserId == user.Id)
                {
                    participant.HasUnread = false;
                    participant.LastReadAt = now;
                }
                else
                {
                    participant.HasUnread = true;
                }
            }

            await _dbContext.SaveChangesAsync();
            return RedirectToAction("Index", new { id = conv.ConversationId });
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> SubmitIdVerification(
            int conversationId,
            string submittedPupIdNumber,
            string submittedPupIdName,
            IFormFile? idPhotoFile)
        {
            var user = await GetCurrentUserAsync();
            if (user == null) return RedirectToAction("Index", "Home");

            var conv = await _dbContext.Conversations
                .Include(c => c.Item)
                .Include(c => c.Participants)
                .Include(c => c.Claims)
                .FirstOrDefaultAsync(c => c.ConversationId == conversationId);

            if (conv == null) return RedirectToAction("Index");

            var isModerator = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user);
            if (!conv.Participants.Any(p => p.UserId == user.Id) && !isModerator)
            {
                TempData["ToastError"] = "You are not authorized to submit verification on this thread.";
                return RedirectToAction("Index");
            }

            if (string.IsNullOrWhiteSpace(submittedPupIdNumber) || string.IsNullOrWhiteSpace(submittedPupIdName))
            {
                TempData["ToastError"] = "Please enter both the PUP Student ID Number and Name shown on the ID.";
                return RedirectToAction("Index", new { id = conversationId });
            }

            var cleanIdNumber = submittedPupIdNumber.Trim();
            var cleanIdName = submittedPupIdName.Trim();
            if (cleanIdNumber.Length > 30 || cleanIdName.Length > 150)
            {
                TempData["ToastError"] = "PUP ID Number (max 30 chars) or Name (max 150 chars) exceeds allowed length.";
                return RedirectToAction("Index", new { id = conversationId });
            }

            if (conv.HandoverStatus == "Completed" || conv.IsDisputed)
            {
                TempData["ToastError"] = "Cannot modify PUP ID verification on a completed or disputed handover.";
                return RedirectToAction("Index", new { id = conversationId });
            }

            var existingClaim = conv.Claims.OrderByDescending(c => c.CreatedAt).FirstOrDefault();
            if (existingClaim != null && existingClaim.Status is "Approved" or "Rejected" or "Disputed")
            {
                TempData["ToastError"] = $"Cannot modify PUP ID details while the claim is '{existingClaim.Status}'.";
                return RedirectToAction("Index", new { id = conversationId });
            }

            string? savedProofPath = null;
            if (idPhotoFile != null && idPhotoFile.Length > 0)
            {
                var (isValid, errorMsg, ext) = await FileUploadHelper.ValidateImageAsync(idPhotoFile);
                if (!isValid)
                {
                    TempData["ToastError"] = errorMsg;
                    return RedirectToAction("Index", new { id = conversationId });
                }

                savedProofPath = await FileUploadHelper.SavePrivateClaimProofAsync(_environment, idPhotoFile, ext);
            }

            var now = DateTime.UtcNow;
            var oldProofPath = existingClaim?.ProofImagePath;

            try
            {
                var claim = existingClaim;
                if (claim == null)
                {
                    var isFoundPost = PupAuthHelper.NormalizeItemType(conv.Item.ItemType) == "found";
                    claim = new Claim
                    {
                        ItemId = conv.ItemId,
                        ClaimantId = isFoundPost ? conv.InitiatorId : conv.Item.UserId,
                        FinderId = isFoundPost ? conv.Item.UserId : conv.InitiatorId,
                        ConversationId = conv.ConversationId,
                        Explanation = "Submitted PUP ID verification inside handover chat.",
                        UniqueDetails = conv.Item.IdentifyingFeatures,
                        LostDateLocation = $"{conv.Item.DateOccurred:yyyy-MM-dd} at {conv.Item.Location}",
                        Status = "Pending",
                        CreatedAt = now
                    };
                    _dbContext.Claims.Add(claim);
                }

                claim.SubmittedPupIdNumber = cleanIdNumber;
                claim.SubmittedPupIdName = cleanIdName;
                if (!string.IsNullOrEmpty(savedProofPath))
                {
                    claim.ProofImagePath = savedProofPath;
                }

                _dbContext.Messages.Add(new Message
                {
                    ConversationId = conv.ConversationId,
                    SenderId = null,
                    IsSystemMessage = true,
                    MessageContent = $"{user.FullName} submitted official PUP ID verification details for review.",
                    SentAt = now
                });

                foreach (var participant in conv.Participants.Where(p => p.UserId != user.Id))
                {
                    participant.HasUnread = true;
                }

                await _dbContext.SaveChangesAsync();

                if (!string.IsNullOrEmpty(savedProofPath) && !string.IsNullOrEmpty(oldProofPath))
                {
                    FileUploadHelper.DeleteStoredFile(_environment, oldProofPath);
                }
            }
            catch
            {
                if (!string.IsNullOrEmpty(savedProofPath))
                {
                    FileUploadHelper.DeleteStoredFile(_environment, savedProofPath);
                }
                throw;
            }

            TempData["ToastSuccess"] = "PUP ID verification details submitted!";
            return RedirectToAction("Index", new { id = conv.ConversationId });
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> VerifyHandover(int conversationId, string targetStatus = "Verified")
        {
            var user = await GetCurrentUserAsync();
            if (user == null) return RedirectToAction("Index", "Home");

            var conv = await _dbContext.Conversations
                .Include(c => c.Item)
                .Include(c => c.Participants)
                .Include(c => c.Claims)
                .FirstOrDefaultAsync(c => c.ConversationId == conversationId);

            if (conv == null) return RedirectToAction("Index");

            var isModerator = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user);
            var isParticipant = conv.Participants.Any(p => p.UserId == user.Id);
            if (!isParticipant && !isModerator)
            {
                TempData["ToastError"] = "You are not authorized to update this handover.";
                return RedirectToAction("Index");
            }

            var normalizedTarget = targetStatus?.Trim();
            if (!string.Equals(normalizedTarget, "Verified", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(normalizedTarget, "Completed", StringComparison.OrdinalIgnoreCase))
            {
                TempData["ToastError"] = "Invalid handover target status.";
                return RedirectToAction("Index", new { id = conv.ConversationId });
            }

            var isCompletion = string.Equals(normalizedTarget, "Completed", StringComparison.OrdinalIgnoreCase);
            var claim = conv.Claims.OrderByDescending(c => c.CreatedAt).FirstOrDefault();

            if (conv.IsDisputed || claim?.IsDisputed == true || string.Equals(claim?.Status, "Disputed", StringComparison.OrdinalIgnoreCase))
            {
                TempData["ToastError"] = "This handover is currently disputed and requires OSAS Moderator resolution.";
                return RedirectToAction("Index", new { id = conv.ConversationId });
            }

            if (string.Equals(claim?.Status, "Rejected", StringComparison.OrdinalIgnoreCase))
            {
                TempData["ToastError"] = "A rejected claim cannot be verified or completed.";
                return RedirectToAction("Index", new { id = conv.ConversationId });
            }

            if (string.Equals(conv.HandoverStatus, "Completed", StringComparison.OrdinalIgnoreCase))
            {
                TempData["ToastSuccess"] = "This handover is already marked Completed.";
                return RedirectToAction("Index", new { id = conv.ConversationId });
            }

            var isPosterOrFinder = conv.Item.UserId == user.Id || claim?.FinderId == user.Id;
            var isClaimant = claim?.ClaimantId == user.Id;

            if (!isCompletion)
            {
                if (!isPosterOrFinder && !isModerator)
                {
                    TempData["ToastError"] = "Only the item poster, finder, or an OSAS moderator can verify the claimant's PUP ID.";
                    return RedirectToAction("Index", new { id = conv.ConversationId });
                }

                if (claim == null ||
                    string.IsNullOrWhiteSpace(claim.SubmittedPupIdNumber) ||
                    string.IsNullOrWhiteSpace(claim.SubmittedPupIdName))
                {
                    TempData["ToastError"] = "PUP ID details must be submitted before confirming ID match.";
                    return RedirectToAction("Index", new { id = conv.ConversationId });
                }
            }
            else
            {
                if (!isPosterOrFinder && !isClaimant && !isModerator)
                {
                    TempData["ToastError"] = "You are not authorized to complete this handover.";
                    return RedirectToAction("Index", new { id = conv.ConversationId });
                }

                if (!string.Equals(conv.HandoverStatus, "Verified", StringComparison.OrdinalIgnoreCase) ||
                    !conv.IdConfirmedByPoster ||
                    claim == null ||
                    !claim.IdVerifiedMatch ||
                    !string.Equals(claim.Status, "Approved", StringComparison.OrdinalIgnoreCase))
                {
                    TempData["ToastError"] = "PUP ID must be verified by the finder/poster or OSAS moderator before completing the handover.";
                    return RedirectToAction("Index", new { id = conv.ConversationId });
                }

                if (conv.Item.Status is "Reunited" or "Successfully Returned")
                {
                    TempData["ToastError"] = "This item has already been marked Reunited.";
                    return RedirectToAction("Index", new { id = conv.ConversationId });
                }
            }

            var now = DateTime.UtcNow;

            if (!isCompletion)
            {
                conv.IdConfirmedByPoster = true;
                conv.HandoverStatus = "Verified";

                claim!.IdVerifiedMatch = true;
                claim.IsDisputed = false;
                claim.Status = "Approved";
                if (isPosterOrFinder) claim.FinderConfirmed = true;
            }
            else
            {
                conv.HandoverStatus = "Completed";
                if (isPosterOrFinder) claim!.FinderConfirmed = true;
                if (isClaimant) claim!.ClaimantConfirmed = true;
                if (isModerator && !claim!.FinderConfirmed && !claim.ClaimantConfirmed)
                {
                    claim.FinderConfirmed = true;
                    claim.ClaimantConfirmed = true;
                }
                claim!.ResolvedAt = now;

                conv.Item.Status = "Reunited";
                conv.Item.ModerationStatus = "Archived";
                conv.Item.UpdatedAt = now;
            }

            _dbContext.Messages.Add(new Message
            {
                ConversationId = conv.ConversationId,
                SenderId = null,
                IsSystemMessage = true,
                MessageContent = conv.HandoverStatus == "Completed"
                    ? $"Handover marked Completed by {user.FullName}! Item status updated to Reunited."
                    : $"Official PUP ID verified as matching by {user.FullName}. Handover status: Verified.",
                SentAt = now
            });

            foreach (var participant in conv.Participants.Where(p => p.UserId != user.Id))
            {
                participant.HasUnread = true;

                _dbContext.Notifications.Add(new Notification
                {
                    UserId = participant.UserId,
                    Type = "Handover",
                    Title = conv.HandoverStatus == "Completed" ? "Item Reunited" : "PUP ID Verified",
                    Message = $"{user.FullName} updated handover status for '{conv.Item.Title}' to {conv.HandoverStatus}.",
                    ReferenceType = "Conversation",
                    ReferenceId = conv.ConversationId,
                    IsRead = false,
                    CreatedAt = now
                });
            }

            await _dbContext.SaveChangesAsync();
            TempData["ToastSuccess"] = $"Handover status updated to {conv.HandoverStatus}!";
            return RedirectToAction("Index", new { id = conv.ConversationId });
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> FlagDispute(int conversationId, string reason = "ID mismatch or disputed ownership")
        {
            var user = await GetCurrentUserAsync();
            if (user == null) return RedirectToAction("Index", "Home");

            var conv = await _dbContext.Conversations
                .Include(c => c.Participants)
                .Include(c => c.Claims)
                .FirstOrDefaultAsync(c => c.ConversationId == conversationId);

            if (conv == null) return RedirectToAction("Index");

            var isModerator = await PupAuthHelper.IsEffectiveAdminViewAsync(HttpContext, _userManager, user);
            if (!conv.Participants.Any(p => p.UserId == user.Id) && !isModerator)
            {
                TempData["ToastError"] = "You are not authorized to escalate this thread.";
                return RedirectToAction("Index");
            }

            if (string.Equals(conv.HandoverStatus, "Completed", StringComparison.OrdinalIgnoreCase))
            {
                TempData["ToastError"] = "A completed handover cannot be disputed here.";
                return RedirectToAction("Index", new { id = conv.ConversationId });
            }

            var cleanReason = string.IsNullOrWhiteSpace(reason)
                ? "ID mismatch or disputed ownership"
                : reason.Trim();
            if (cleanReason.Length > 500)
            {
                cleanReason = cleanReason[..500];
            }

            var now = DateTime.UtcNow;
            conv.IsDisputed = true;

            var claim = conv.Claims.OrderByDescending(c => c.CreatedAt).FirstOrDefault();
            if (claim != null)
            {
                claim.IsDisputed = true;
                claim.DisputeReason = cleanReason;
                claim.Status = "Disputed";
            }

            _dbContext.Messages.Add(new Message
            {
                ConversationId = conv.ConversationId,
                SenderId = null,
                IsSystemMessage = true,
                MessageContent = $"⚠️ Claim escalated to OSAS Moderator Audit by {user.FullName}: {cleanReason}",
                SentAt = now
            });

            foreach (var participant in conv.Participants.Where(p => p.UserId != user.Id))
            {
                participant.HasUnread = true;
            }

            await _dbContext.SaveChangesAsync();
            TempData["ToastSuccess"] = "Claim escalated to Admin Moderation Audit.";
            return RedirectToAction("Index", new { id = conv.ConversationId });
        }
    }
}