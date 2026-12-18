using IskoFind.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace IskoFind.Controllers;

public class AccountController : Controller
{
    [HttpGet]
    [AllowAnonymous]
    public IActionResult Login(string? returnUrl = "/")
    {
        return MicrosoftLogin(returnUrl);
    }

    [HttpGet]
    [AllowAnonymous]
    public IActionResult LoginWithMicrosoft(string? returnUrl = "/")
    {
        return MicrosoftLogin(returnUrl);
    }

    private IActionResult MicrosoftLogin(string? returnUrl)
    {
        var redirectUri = !string.IsNullOrWhiteSpace(returnUrl)
                          && Url.IsLocalUrl(returnUrl)
            ? returnUrl
            : "/";

        return Challenge(
            new AuthenticationProperties
            {
                RedirectUri = redirectUri
            },
            OpenIdConnectDefaults.AuthenticationScheme);
    }

    [HttpGet]
    public async Task<IActionResult> Logout()
    {
        HttpContext.Session.Remove(PupAuthHelper.SessionKeyUserId);
        HttpContext.Session.Remove(PupAuthHelper.SessionKeyViewMode);

        await HttpContext.SignOutAsync(
            CookieAuthenticationDefaults.AuthenticationScheme);

        return RedirectToAction("Index", "Home");
    }

    [HttpGet]
    [AllowAnonymous]
    public IActionResult AccessDenied()
    {
        TempData["ToastError"] =
            "Access denied. Please sign in with an authorized PUP account.";

        return RedirectToAction("Index", "Home");
    }
}