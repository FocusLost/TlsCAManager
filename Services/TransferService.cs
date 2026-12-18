using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Encodings.Web;
using QRCoder;

namespace TlsCAManager.Services;

/// <summary>Eine laufende Übertragung: Adresse, QR-Code dazu und Ablaufzeit.</summary>
public sealed record Transfer(Guid Id, string Url, string QrSvg, string Fingerprint, DateTime ValidUntil);

/// <summary>
/// Gibt ein einzelnes Stammzertifikat befristet im Heimnetz frei, ohne Anmeldung und ohne HTTPS (das
/// Gerät kennt die CA ja noch nicht). Ist die Anwendung selbst per HTTP im Heimnetz erreichbar (NAS),
/// läuft das über ihren Port; sonst startet ein eigener, winziger Webserver, der nichts außer diesem
/// Zertifikat (und einer Anleitung) ausliefern kann. Private Schlüssel bekommt er nie zu sehen.
/// </summary>
public sealed class TransferService(int? mainHttpPort = null) : IAsyncDisposable
{
    public const int Port = 5260;
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private WebApplication? _server;
    private CancellationTokenSource? _expiry;
    private Guid _id;
    private volatile RequestDelegate? _handler;

    /// <summary>Läuft die Freigabe über den Port der Anwendung?</summary>
    public bool UsesMainPort => mainHttpPort is not null;

    /// <summary>Beantwortet Aufrufe unter /transfer, die über den Port der Anwendung kommen.</summary>
    public Task HandleAsync(HttpContext context)
    {
        if (_handler is { } handler) return handler(context);
        context.Response.StatusCode = StatusCodes.Status404NotFound;
        return Task.CompletedTask;
    }

    /// <summary>IPv4-Adressen dieses Rechners; die mit Standardgateway (das eigentliche Heimnetz) zuerst.</summary>
    public static IReadOnlyList<IPAddress> LocalAddresses() =>
    [
        .. NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up
                && n.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel))
            .Select(n => n.GetIPProperties())
            .OrderByDescending(p => p.GatewayAddresses.Any(g =>
                g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)))
            .SelectMany(p => p.UnicastAddresses)
            .Select(u => u.Address)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !a.ToString().StartsWith("169.254."))
    ];

    /// <summary>Startet die Freigabe. Eine noch laufende wird dabei beendet.</summary>
    public async Task<Transfer> StartAsync(IPAddress address, string certificatePath, string name, string fileName)
    {
        var pem = await File.ReadAllTextAsync(certificatePath);
        using var certificate = X509Certificate2.CreateFromPem(pem);
        // Nur das Zertifikat selbst weitergeben, was auch immer sonst noch in der Datei steht.
        var content = System.Text.Encoding.ASCII.GetBytes(certificate.ExportCertificatePem() + "\n");
        var fingerprint = string.Join(':', Convert.ToHexString(certificate.GetCertHash(HashAlgorithmName.SHA256))
            .Chunk(2).Select(c => new string(c)));

        // Zufälliger Pfad: wer den QR-Code nicht kennt, findet nichts.
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
        var validUntil = DateTime.Now + Lifetime;

        await _gate.WaitAsync();
        try
        {
            await StopServerAsync();

            var root = $"/transfer/{token}";
            RequestDelegate handler = async context =>
            {
                var path = context.Request.Path.Value;
                context.Response.Headers.CacheControl = "no-store";
                if (DateTime.Now < validUntil && path == root)
                {
                    context.Response.ContentType = "text/html; charset=utf-8";
                    await context.Response.WriteAsync(Page(name, $"{root}/{fileName}.crt", fingerprint));
                }
                else if (DateTime.Now < validUntil && path == $"{root}/{fileName}.crt")
                {
                    context.Response.ContentType = "application/x-x509-ca-cert";
                    context.Response.Headers.ContentDisposition = $"attachment; filename=\"{fileName}.crt\"";
                    await context.Response.Body.WriteAsync(content);
                }
                else
                {
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                }
            };

            if (mainHttpPort is null)
            {
                // Leerer Builder: keine Einstellungen aus appsettings.json (dort ist nur "localhost" erlaubt).
                var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
                builder.WebHost.UseKestrelCore().ConfigureKestrel(options => options.Listen(address, Port));
                var server = builder.Build();
                server.Run(handler);

                try
                {
                    await server.StartAsync();
                }
                catch (Exception ex) when (ex is IOException or SocketException)
                {
                    await server.DisposeAsync();
                    throw new CaException($"Die Freigabe auf {address}:{Port} ließ sich nicht starten: {ex.Message}");
                }
                _server = server;
            }
            else
            {
                _handler = handler;
            }
            _id = Guid.NewGuid();
            _expiry = new CancellationTokenSource();
            _ = ExpireAsync(_id, _expiry.Token);

            var url = $"http://{address}:{mainHttpPort ?? Port}{root}";
            using var data = QRCodeGenerator.GenerateQrCode(url, QRCodeGenerator.ECCLevel.M);
            using var qr = new SvgQRCode(data);
            var svg = qr.GetGraphic(5);
            return new Transfer(_id, url, svg, fingerprint, validUntil);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Beendet die Freigabe, sofern es noch die mit dieser Kennung ist.</summary>
    public async Task StopAsync(Guid id)
    {
        await _gate.WaitAsync();
        try
        {
            if (id == _id) await StopServerAsync();
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task ExpireAsync(Guid id, CancellationToken cancelled)
    {
        try
        {
            await Task.Delay(Lifetime, cancelled);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        await StopAsync(id);
    }

    private async Task StopServerAsync()
    {
        _expiry?.Cancel();
        _expiry?.Dispose();
        _expiry = null;
        _handler = null;
        if (_server is null) return;

        await _server.StopAsync();
        await _server.DisposeAsync();
        _server = null;
    }

    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync();
        try
        {
            await StopServerAsync();
        }
        finally
        {
            _gate.Release();
        }
    }

    private static string Page(string name, string download, string fingerprint) => $$"""
        <!DOCTYPE html>
        <html lang="de">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Stammzertifikat installieren</title>
            <style>
                :root { color-scheme: light dark; }
                body { font-family: system-ui, sans-serif; max-width: 34rem; margin: 0 auto; padding: 1.25rem; line-height: 1.5; }
                a.button { display: block; text-align: center; padding: .8rem; background: #0d6efd; color: #fff; border-radius: .5rem; text-decoration: none; }
                code { overflow-wrap: anywhere; }
            </style>
        </head>
        <body>
            <h1>{{HtmlEncoder.Default.Encode(name)}}</h1>
            <p><a class="button" href="{{download}}">Zertifikat herunterladen</a></p>
            <h2>Android</h2>
            <p>Einstellungen öffnen, nach „CA-Zertifikat“ suchen und die heruntergeladene Datei auswählen.</p>
            <h2>iPhone / iPad</h2>
            <p>Mit Safari laden. Dann Einstellungen → „Profil geladen“ → Installieren. Anschließend unter Allgemein → Info →
               Zertifikatsvertrauenseinstellungen das Vertrauen einschalten.</p>
            <h2>Windows</h2>
            <p>Datei öffnen → Zertifikat installieren → „Vertrauenswürdige Stammzertifizierungsstellen“.</p>
            <h2>Fingerabdruck prüfen (SHA-256)</h2>
            <p>Er muss mit dem übereinstimmen, den der TlsCAManager am Rechner anzeigt.</p>
            <p><code>{{fingerprint}}</code></p>
        </body>
        </html>
        """;
}
