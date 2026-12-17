using System.IO.Compression;
using TlsCAManager.Components;
using TlsCAManager.Services;

const int Port = 5259;

var builder = WebApplication.CreateBuilder(args);

// Nur auf diesem Rechner erreichbar: die Anwendung hat keine Anmeldung und verwaltet den CA-Schlüssel.
// ListenLocalhost übersteuert auch ASPNETCORE_URLS und launchSettings.json.
builder.WebHost.ConfigureKestrel(options => options.ListenLocalhost(Port));

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

var dataDirectory = builder.Configuration["DataDirectory"]
    ?? Path.Combine(builder.Environment.ContentRootPath, "data");
builder.Services.AddSingleton(new CaService(dataDirectory));

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
}
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);

app.UseAntiforgery();

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

// Downloads. root.key wird bewusst nirgends ausgeliefert.
app.MapGet("/download/backup", (CaService ca) =>
    Results.File(ca.CreateBackup(), "application/zip", $"tlscamanager-sicherung-{DateTime.Now:yyyyMMdd}.zip"));

app.MapGet("/download/root/{id}", (string id, CaService ca) =>
    ca.RootCertificateFile(id) is { } path
        ? Results.File(path, "application/x-x509-ca-cert", ca.RootDownloadName(id) + ".crt")
        : Results.NotFound());
app.MapGet("/download/{id}/{kind}", (string id, string kind, CaService ca) =>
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
