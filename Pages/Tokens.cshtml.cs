using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CustomRelyingParty.Pages;

[Authorize]
public class TokensModel(IConfiguration configuration) : PageModel
{
    public string? IdToken { get; private set; }
    public string? IdTokenPayload { get; private set; }
    public string? AccessToken { get; private set; }
    public string? AccessTokenPayload { get; private set; }
    public string? RefreshToken { get; private set; }
    public string Authority { get; private set; } = "";
    public DateTimeOffset? AccessTokenExpiresAt { get; private set; }

    public async Task OnGetAsync()
    {
        Authority = configuration["Oidc:Authority"] ?? "";

        IdToken = await HttpContext.GetTokenAsync("id_token");
        AccessToken = await HttpContext.GetTokenAsync("access_token");
        RefreshToken = await HttpContext.GetTokenAsync("refresh_token");

        var expiresAtStr = await HttpContext.GetTokenAsync("expires_at");
        if (DateTimeOffset.TryParse(expiresAtStr, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None, out var exp))
            AccessTokenExpiresAt = exp;

        if (IdToken is not null) IdTokenPayload = DecodeJwtPayload(IdToken);
        if (AccessToken is not null) AccessTokenPayload = DecodeJwtPayload(AccessToken);
    }

    private static string DecodeJwtPayload(string jwt)
    {
        var parts = jwt.Split('.');
        if (parts.Length < 2) return "{}";

        var payload = parts[1];
        var padLen = (4 - payload.Length % 4) % 4;
        payload = payload.PadRight(payload.Length + padLen, '=')
                         .Replace('-', '+')
                         .Replace('_', '/');

        try
        {
            var bytes = Convert.FromBase64String(payload);
            var json = Encoding.UTF8.GetString(bytes);
            var doc = JsonDocument.Parse(json);
            return JsonSerializer.Serialize(doc.RootElement, new JsonSerializerOptions { WriteIndented = true });
        }
        catch
        {
            return "{ \"error\": \"could not decode payload\" }";
        }
    }
}
