using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace TlsCAManager.Services;

/// <summary>Anmeldeseite und Abmelden. Bewusst schlichtes HTML ohne Blazor: hier darf jeder hin.</summary>
public static class LoginEndpoints
{
    public const string StampClaim = "stamp";

    // Ein Versuch nach dem anderen, falsche mit Pause: bremst das Durchprobieren.
    private static readonly SemaphoreSlim Attempts = new(1, 1);

    public static void MapLogin(this WebApplication app)
    {
        app.MapGet("/login", (AccessService access) =>
            access.HasPassword ? Page(null) : Results.Redirect("/"));

        app.MapPost("/login", async (HttpContext context, AccessService access) =>
        {
            var password = (await context.Request.ReadFormAsync())["password"].ToString();
            await Attempts.WaitAsync(context.RequestAborted);
            try
            {
                if (!access.Verify(password))
                {
                    await Task.Delay(TimeSpan.FromSeconds(1));
                    return Page("Das Passwort ist falsch.");
                }
            }
            finally
            {
                Attempts.Release();
            }

            var identity = new ClaimsIdentity([new Claim(StampClaim, access.Stamp)],
                CookieAuthenticationDefaults.AuthenticationScheme);
            await context.SignInAsync(new ClaimsPrincipal(identity));
            return Results.Redirect("/");
        });

        app.MapPost("/logout", async (HttpContext context) =>
        {
            await context.SignOutAsync();
            return Results.Redirect("/login");
        }).DisableAntiforgery();
    }

    private static IResult Page(string? error) => Results.Content($$"""
        <!DOCTYPE html>
        <html lang="de">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>TlsCAManager – Anmelden</title>
            <link rel="stylesheet" href="/app.css">
            <link rel="icon" href="/favicon.svg" type="image/svg+xml">
            <link rel="icon" href="/favicon-32.png" type="image/png" sizes="32x32">
            <link rel="apple-touch-icon" href="/apple-touch-icon.png">
            <link rel="manifest" href="/manifest.webmanifest">
            <script>
                let theme = null;
                try { theme = localStorage.getItem("tlsca-theme"); } catch { }
                document.documentElement.setAttribute("data-bs-theme",
                    theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
            </script>
        </head>
        <body>
            <form method="post" action="/login" class="login">
                <h1>TlsCAManager</h1>
                {{(error is null ? "" : $"<div class=\"message error\" role=\"alert\">{error}</div>")}}
                <input type="password" name="password" placeholder="Passwort" aria-label="Passwort" autocomplete="current-password" required autofocus>
                <button type="submit" class="btn btn-primary">Anmelden</button>
            </form>
        </body>
        </html>
        """, "text/html; charset=utf-8");
}
