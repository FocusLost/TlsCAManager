using System.IO.Compression;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.DataProtection;
using TlsCAManager.Components;
using TlsCAManager.Services;

const int Port = 8080;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

var dataDirectory = builder.Configuration["DataDirectory"]
    ?? Path.Combine(builder.Environment.ContentRootPath, "data");
// Im Container (NAS) muss die Anwendung schon beim ersten Start aus dem Heimnetz per HTTP erreichbar
// sein, sonst ließe sie sich nicht einrichten. Beim Entwickeln ebenso, damit sich alles wie auf dem NAS
// verhält. Sonst bleibt HTTP auf diesem Rechner.
var inContainer = Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER") == "true";
var httpInLan = inContainer || builder.Environment.IsDevelopment();

// Im Container die Schlüssel für die Anmelde-Cookies bei den Daten ablegen, sonst müsste man sich
// nach jedem neuen Container wieder anmelden.
if (inContainer)
    builder.Services.AddDataProtection()
        .SetApplicationName("TlsCAManager")
        .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(dataDirectory, "keys")));

var caService = new CaService(dataDirectory);
var access = new AccessService(caService.DataDirectory);
var https = new HttpsService(caService.DataDirectory);
builder.Services.AddSingleton(caService);
builder.Services.AddSingleton(access);
builder.Services.AddSingleton(https);
builder.Services.AddSingleton(_ => new TransferService(httpInLan ? Port : null));
builder.Services.AddScoped<CircuitHandler, AccessCircuitHandler>();

// HTTPS im Heimnetz nur, wenn in den Einstellungen eingeschaltet.
// Das Listen hier übersteuert auch ASPNETCORE_URLS und launchSettings.json.
https.Configure(builder, caService.LoadSettings(), Port, httpInLan: httpInLan);
// Die Rechnernamen prüft die Zeile weiter unten selbst.
builder.Configuration["AllowedHosts"] = "*";

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(options =>
{
    options.LoginPath = "/login";
    options.Cookie.Name = "TlsCAManager.Auth";
    options.Cookie.SameSite = SameSiteMode.Strict;
    // Nach einem Passwortwechsel gelten alte Anmeldungen nicht mehr.
    options.Events.OnValidatePrincipal = async context =>
    {
        if (context.Principal?.FindFirst(LoginEndpoints.StampClaim)?.Value != access.Stamp)
        {
            context.RejectPrincipal();
            await context.HttpContext.SignOutAsync();
        }
    };
});
// Wie bei den Shellys: ohne vergebenes Passwort darf jeder hinein.
builder.Services.AddAuthorizationBuilder().AddPolicy("access", policy =>
    policy.RequireAssertion(context => !access.HasPassword || context.User.Identity?.IsAuthenticated == true));

var app = builder.Build();

if (https.Problem is not null) app.Logger.LogWarning("HTTPS läuft nicht: {Problem}", https.Problem);

// Über einfaches HTTP nur als "localhost" ansprechbar - sonst könnte eine fremde Webseite ihren Namen
// auf 127.0.0.1 zeigen lassen (DNS-Rebinding). Bei HTTPS schützt davor das Zertifikat.
app.Use(async (context, next) =>
{
    if (!httpInLan && !context.Request.IsHttps && context.Request.Host.Host != "localhost")
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
    else
        await next(context);
});

// QR-Übertragung: bewusst vor Umleitung und Anmeldung, das Gerät hat noch weder CA noch Passwort.
var transfers = app.Services.GetRequiredService<TransferService>();
app.Use((context, next) =>
    context.Request.Path.StartsWithSegments("/transfer") ? transfers.HandleAsync(context) : next(context));

// Wird bei jeder Anfrage gelesen und wirkt deshalb ohne Neustart.
app.UseWhen(context => https.ListeningPort is not null && caService.LoadSettings().RedirectToHttps,
    branch => branch.UseHttpsRedirection());

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
}
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);

app.UseAuthentication();
app.UseAuthorization();
app.UseAntiforgery();

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode()
    .RequireAuthorization("access");
app.MapLogin();

// Downloads. root.key wird bewusst nirgends ausgeliefert.
var downloads = app.MapGroup("/download").RequireAuthorization("access");
// Per Formular, damit das Passwort nicht in der Adresse steht. Die Antwort kann eine fremde Seite nicht
// lesen, ein Antiforgery-Token schützte also nichts.
downloads.MapPost("/backup", async (HttpRequest request, CaService ca) =>
{
    var password = (await request.ReadFormAsync())["password"].ToString();
    return password.Length < CaService.MinPasswordLength
        ? Results.BadRequest()
        : Results.File(ca.CreateBackup(password), "application/zip",
            $"tlscamanager-sicherung-{DateTime.Now:yyyyMMdd-HHmm}.zip");
});

downloads.MapGet("/root/{id}", (string id, CaService ca) =>
    ca.RootCertificateFile(id) is { } path
        ? Results.File(path, "application/x-x509-ca-cert", ca.RootDownloadName(id) + ".crt")
        : Results.NotFound());
downloads.MapGet("/{id}/{kind}", (string id, string kind, CaService ca) =>
{
    if (kind == "zip")
    {
        if (ca.FindFile(id, "crt") is not { } crt || ca.FindFile(id, "key") is not { } key)
            return Results.NotFound();

        var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var file in new[] { crt, key, ca.FindFile(id, "pfx") })
                if (file is not null) zip.CreateEntryFromFile(file, Path.GetFileName(file));
            // Das zugehörige Stammzertifikat beilegen, sofern es noch existiert.
            var rootId = ca.ListIssued().FirstOrDefault(c => c.Id == id)?.RootId;
            if (ca.RootCertificateFile(rootId) is { } root) zip.CreateEntryFromFile(root, "root.crt");

            // Zertifikat und Schlüssel in einer Datei, wie beim Einzeldownload ".pem".
            var combined = zip.CreateEntry(Path.GetFileNameWithoutExtension(crt) + ".pem");
            using var entry = combined.Open();
            entry.Write(CombinedPem(ca, id, crt, key));
        }
        return Results.File(buffer.ToArray(), "application/zip", id + ".zip");
    }

    if (kind == "pem")
    {
        // Alles in einer Datei (z. B. für die FRITZ!Box): Zertifikat, Stammzertifikat, privater Schlüssel.
        if (ca.FindFile(id, "crt") is not { } crt || ca.FindFile(id, "key") is not { } key)
            return Results.NotFound();

        return Results.File(CombinedPem(ca, id, crt, key), "application/x-pem-file",
            Path.GetFileNameWithoutExtension(crt) + ".pem");
    }

    return ca.FindFile(id, kind) is { } found
        ? Results.File(found, "application/octet-stream", Path.GetFileName(found))
        : Results.NotFound();
});

app.Run();

// Zertifikat, Stammzertifikat (falls noch vorhanden) und privater Schlüssel in einer Datei.
static byte[] CombinedPem(CaService ca, string id, string certPath, string keyPath)
{
    var parts = new List<string> { certPath };
    var rootId = ca.ListIssued().FirstOrDefault(c => c.Id == id)?.RootId;
    if (ca.RootCertificateFile(rootId) is { } root) parts.Add(root);
    parts.Add(keyPath);

    var pem = string.Concat(parts.Select(p => File.ReadAllText(p).TrimEnd() + "\n"));
    return System.Text.Encoding.ASCII.GetBytes(pem);
}
