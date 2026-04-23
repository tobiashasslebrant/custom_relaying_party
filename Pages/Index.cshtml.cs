using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CustomRelyingParty.Pages;

public class IndexModel(IConfiguration configuration) : PageModel
{
    public string Authority { get; private set; } = "";

    public void OnGet()
    {
        Authority = configuration["Oidc:Authority"] ?? "";
    }

    public IActionResult OnPostLogin()
    {
        return Challenge(new AuthenticationProperties { RedirectUri = "/dashboard" },
            OpenIdConnectDefaults.AuthenticationScheme);
    }
}
