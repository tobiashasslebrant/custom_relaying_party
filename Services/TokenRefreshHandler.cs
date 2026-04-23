using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Options;

namespace CustomRelyingParty.Services;

/// <summary>
/// Hooked into <see cref="CookieAuthenticationEvents.OnValidatePrincipal"/> to silently
/// refresh the access token before it expires, using the stored refresh token.
/// </summary>
public static class TokenRefreshHandler
{
    // Start refreshing when this many seconds remain on the access token.
    private const int RefreshThresholdSeconds = 30;

    public static async Task ValidateAndRefreshAsync(CookieValidatePrincipalContext context)
    {
        var expiresAtStr = context.Properties.GetTokenValue("expires_at");
        if (expiresAtStr is null) return;

        if (!DateTimeOffset.TryParse(expiresAtStr, CultureInfo.InvariantCulture,
                DateTimeStyles.None, out var expiresAt))
            return;

        // Still fresh — nothing to do
        if (expiresAt > DateTimeOffset.UtcNow.AddSeconds(RefreshThresholdSeconds))
            return;

        var refreshToken = context.Properties.GetTokenValue("refresh_token");
        if (string.IsNullOrEmpty(refreshToken))
        {
            // Expired with no way to refresh: force re-login
            if (expiresAt <= DateTimeOffset.UtcNow)
                context.RejectPrincipal();
            return;
        }

        var services = context.HttpContext.RequestServices;
        var logger = services.GetRequiredService<ILoggerFactory>()
            .CreateLogger(nameof(TokenRefreshHandler));
        var oidcOptions = services
            .GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>()
            .Get(OpenIdConnectDefaults.AuthenticationScheme);
        var httpClient = services
            .GetRequiredService<IHttpClientFactory>()
            .CreateClient("oidc-backchannel");

        try
        {
            // Use the OIDC configuration manager so the token endpoint is always
            // read from the provider's discovery document (handles URL changes).
            var oidcConfig = await oidcOptions.ConfigurationManager!
                .GetConfigurationAsync(context.HttpContext.RequestAborted);

            var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = refreshToken,
                ["client_id"] = oidcOptions.ClientId!,
                ["client_secret"] = oidcOptions.ClientSecret!
            });

            var response = await httpClient.PostAsync(oidcConfig.TokenEndpoint, form);

            if (!response.IsSuccessStatusCode)
            {
                var body = await response.Content.ReadAsStringAsync();
                logger.LogWarning("Token refresh failed ({Status}): {Body}", response.StatusCode, body);
                if (expiresAt <= DateTimeOffset.UtcNow)
                    context.RejectPrincipal();
                return;
            }

            var tokenJson = JsonSerializer.Deserialize<JsonElement>(
                await response.Content.ReadAsStringAsync());

            var newAccessToken = tokenJson.GetProperty("access_token").GetString()!;
            var expiresIn = tokenJson.TryGetProperty("expires_in", out var ei) ? ei.GetInt32() : 3600;

            // Use "r" (RFC 1123) to match the format written by the OIDC middleware
            var newExpiresAt = DateTimeOffset.UtcNow.AddSeconds(expiresIn)
                .ToString("r", CultureInfo.InvariantCulture);

            context.Properties.UpdateTokenValue("access_token", newAccessToken);
            context.Properties.UpdateTokenValue("expires_at", newExpiresAt);

            if (tokenJson.TryGetProperty("refresh_token", out var newRtEl)
                && newRtEl.GetString() is { } newRt)
            {
                context.Properties.UpdateTokenValue("refresh_token", newRt);
            }

            // Re-issue the session cookie with the updated token values
            context.ShouldRenew = true;

            logger.LogInformation("Access token silently refreshed for {Sub}",
                context.Principal?.FindFirst("sub")?.Value);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Token refresh threw an exception");
            if (expiresAt <= DateTimeOffset.UtcNow)
                context.RejectPrincipal();
        }
    }
}
