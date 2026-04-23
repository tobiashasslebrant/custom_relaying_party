using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CustomRelyingParty.Pages;

[Authorize]
public class DashboardModel(IConfiguration configuration) : PageModel
{
    public string[] GrantedScopes { get; private set; } = [];
    public string ClientId { get; private set; } = "";
    public string Issuer { get; private set; } = "";
    public bool HasRefreshToken { get; private set; }

    public async Task OnGetAsync()
    {
        var scopeClaim = User.FindFirst("scope")?.Value ?? "";
        GrantedScopes = scopeClaim.Split(' ', StringSplitOptions.RemoveEmptyEntries);

        ClientId = configuration["Oidc:ClientId"] ?? "";
        Issuer = configuration["Oidc:Authority"] ?? "";
        HasRefreshToken = !string.IsNullOrEmpty(await HttpContext.GetTokenAsync("refresh_token"));
    }
}
