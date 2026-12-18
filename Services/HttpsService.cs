using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TlsCAManager.Services;

/// <summary>Was die Oberfläche über das geladene Zertifikat anzeigt.</summary>
public sealed record HttpsCertificateInfo(IReadOnlyList<string> Names, DateTime NotAfter);

/// <summary>
/// HTTPS im Heimnetz, zusätzlich zum HTTP (wie im SmartEnergyManager). Zertifikat und
/// Schlüssel liegen als data/https/server.pem. Ein unbrauchbares Zertifikat oder ein belegter Port
/// verhindern nie den Start: dann läuft nur HTTP, und <see cref="Problem"/> nennt den Grund.
/// </summary>
public sealed class HttpsService
{
    private readonly string _file;
    private volatile X509Certificate2? _current;

    public HttpsService(string dataDirectory)
    {
        _file = Path.Combine(dataDirectory, "https", "server.pem");
        Reload();
    }

    /// <summary>Liest server.pem neu, z. B. nach einer Wiederherstellung.</summary>
    public void Reload()
    {
        if (!File.Exists(_file))
        {
            // Solange HTTPS lauscht, das bisherige behalten.
            if (ListeningPort is null) _current = null;
            return;
        }
        try
        {
            _current = Parse(File.ReadAllText(_file));
        }
        catch (Exception ex) when (ex is CaException or IOException or UnauthorizedAccessException)
        {
            Problem = "server.pem ist nicht verwendbar: " + ex.Message;
        }
    }

    /// <summary>Ist die Anwendung aus dem Heimnetz erreichbar (per HTTP oder HTTPS)?</summary>
    public bool ReachableFromLan { get; private set; }

    /// <summary>Port, an dem HTTPS seit dem Start lauscht; null = nicht aktiv.</summary>
    public int? ListeningPort { get; private set; }

    /// <summary>Warum HTTPS beim Start nicht aktiv wurde.</summary>
    public string? Problem { get; private set; }

    public HttpsCertificateInfo? Info
    {
        get
        {
            if (_current is not { } cert) return null;
            var names = new List<string>();
            foreach (var san in cert.Extensions.OfType<X509SubjectAlternativeNameExtension>())
            {
                names.AddRange(san.EnumerateDnsNames());
                names.AddRange(san.EnumerateIPAddresses().Select(ip => ip.ToString()));
            }
            return new HttpsCertificateInfo(names, cert.NotAfter);
        }
    }

    /// <summary>Muss vor dem Bauen des Hosts laufen, weil Kestrel seine Adressen beim Start festlegt.</summary>
    public void Configure(WebApplicationBuilder builder, Settings settings, int httpPort, bool httpInLan)
    {
        var port = settings.HttpsPort;
        if (settings.HttpsEnabled)
        {
            if (_current is null) Problem ??= "Es ist noch kein Zertifikat hochgeladen.";
            else if (_current.NotAfter < DateTime.Now) Problem = $"Das Zertifikat ist am {_current.NotAfter:dd.MM.yyyy} abgelaufen.";
            else if (port is < 1 or > 65535 || port == httpPort || port == TransferService.Port || !PortIsFree(port))
                Problem = $"Port {port} ist nicht frei.";
            else ListeningPort = port;
        }

        ReachableFromLan = httpInLan || ListeningPort is not null;

        builder.WebHost.ConfigureKestrel(options =>
        {
            if (httpInLan) options.ListenAnyIP(httpPort);
            else options.ListenLocalhost(httpPort);
            // Bei jedem Verbindungsaufbau neu abfragen: so gilt ein hochgeladenes Zertifikat sofort.
            if (ListeningPort is { } https)
                options.ListenAnyIP(https, listen => listen.UseHttps(o => o.ServerCertificateSelector = (_, _) => _current));
        });
        if (ListeningPort is not null)
            builder.Services.AddHttpsRedirection(options => options.HttpsPort = ListeningPort);
    }

    /// <summary>Prüft eine PEM-Datei, speichert sie und liefert sie ab sofort aus.</summary>
    public async Task ReplaceAsync(string pem)
    {
        var cert = Parse(pem);
        if (cert.NotAfter < DateTime.Now)
            throw new CaException($"Das Zertifikat ist am {cert.NotAfter:dd.MM.yyyy} abgelaufen.");

        Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
        await File.WriteAllTextAsync(_file + ".tmp", pem.Replace("\r\n", "\n"));
        File.Move(_file + ".tmp", _file, overwrite: true);
        _current = cert;
        Problem = null;
    }

    public void Remove()
    {
        File.Delete(_file);
        // Solange HTTPS lauscht, das Zertifikat behalten: sonst scheitert jeder Verbindungsaufbau.
        if (ListeningPort is null) _current = null;
    }

    private static X509Certificate2 Parse(string pem)
    {
        List<string> certificates = [];
        string? key = null;

        ReadOnlySpan<char> rest = pem;
        while (PemEncoding.TryFind(rest, out var fields))
        {
            var block = rest[fields.Location].ToString();
            var label = rest[fields.Label].ToString();
            if (label == "CERTIFICATE") certificates.Add(block);
            else if (label == "ENCRYPTED PRIVATE KEY")
                throw new CaException("Der private Schlüssel ist verschlüsselt. Bitte eine Datei mit unverschlüsseltem Schlüssel verwenden.");
            else if (label.EndsWith("PRIVATE KEY", StringComparison.Ordinal)) key = block;
            rest = rest[fields.Location.End..];
        }

        if (certificates.Count == 0) throw new CaException("In der Datei steht kein Zertifikat.");
        if (key is null) throw new CaException("In der Datei steht kein privater Schlüssel.");

        foreach (var certificate in certificates)
        {
            try
            {
                using var withKey = X509Certificate2.CreateFromPem(certificate, key);
                // Über PKCS#12 neu laden: SChannel kann einen nur im Speicher liegenden Schlüssel nicht benutzen.
                return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                // gehört nicht zu diesem Schlüssel - nächstes versuchen
            }
        }
        throw new CaException("Der private Schlüssel passt zu keinem Zertifikat in der Datei.");
    }

    private static bool PortIsFree(int port)
    {
        try
        {
            var probe = new TcpListener(IPAddress.Any, port);
            probe.Start();
            probe.Stop();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }
}
