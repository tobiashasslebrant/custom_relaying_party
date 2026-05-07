# Copilot Instructions

## Project Overview

This is an ASP.NET Core Razor Pages app (.NET 10) acting as an **OIDC Relying Party** (RP / OAuth2 client). It demonstrates the Authorization Code + PKCE flow against a custom OIDC provider. It is intentionally minimal — no EF Core, no identity framework, just the built-in `Microsoft.AspNetCore.Authentication.OpenIdConnect` middleware.

## Build & Run

```bash
dotnet build
dotnet run
dotnet watch run   # hot reload
```

There are no automated tests in this project.

## Architecture

```
Program.cs                  — DI setup, middleware pipeline, /logout minimal API endpoint
Services/TokenRefreshHandler.cs  — Hooked into CookieAuthenticationEvents.OnValidatePrincipal
Pages/
  Index      — Landing page (unauthenticated) + Login POST handler
  Dashboard  — Authenticated user info, scopes, session metadata [Authorize]
  Tokens     — JWT inspection page (decode + display all three tokens) [Authorize]
```

**Authentication flow:**
1. `IndexModel.OnPostLogin()` issues a `Challenge(OpenIdConnect)` → redirects to provider `/connect/authorize`.
2. After callback, ASP.NET Core sets a `rp.session` cookie (`SameSite=None; Secure`).
3. On every request, `TokenRefreshHandler.ValidateAndRefreshAsync` is called via `OnValidatePrincipal`. If the access token expires within 30 seconds it performs a backchannel `refresh_token` grant against the provider's token endpoint (discovered dynamically from the OIDC discovery document).
4. Logout hits the `/logout` minimal API which signs out both cookie and OIDC schemes, redirecting to the provider's `end_session_endpoint`.

**Named HTTP client:** `"oidc-backchannel"` is registered in DI and used exclusively by `TokenRefreshHandler` for token refresh requests. In development, its certificate validation is bypassed.

## Key Conventions

- **`MapInboundClaims = false`**: Claims retain their original OIDC names (`sub`, `given_name`, `email`, `preferred_username`, `auth_time`, `scope`). Do not use .NET's mapped claim names (e.g. `ClaimTypes.NameIdentifier`).

- **`expires_at` format**: Token expiry is stored and parsed using the RFC 1123 `"r"` format (`CultureInfo.InvariantCulture`). Always use this format when writing or reading the `expires_at` token property.

- **Configuration keys**: All OIDC settings live under the `Oidc` section in `appsettings.json`:
  - `Oidc:Authority` — provider base URL (also used as `Issuer` in the UI)
  - `Oidc:ClientId`
  - `Oidc:ClientSecret`

- **Dev certificate bypass**: Both the named `HttpClient` and the OIDC backchannel handler disable SSL validation in the `Development` environment. Do not remove these guards; they are intentional for local development against a self-hosted provider.

- **Page model constructors use primary constructor syntax**: e.g. `public class DashboardModel(IConfiguration configuration) : PageModel`. Follow this pattern for new page models.

- **No `[ValidateAntiForgeryToken]` on Login**: The login POST uses `asp-page-handler="Login"` — Razor Pages AntiForgery is automatic; no explicit attribute needed.
