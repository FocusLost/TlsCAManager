using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace TlsCAManager.Services;

/// <summary>Fehler mit einer Meldung, die so auf der Webseite angezeigt werden kann.</summary>
public sealed class CaException(string message) : Exception(message);

public sealed record CertInfo(
    string Id, string Name, IReadOnlyList<string> Names, DateTime NotBefore, DateTime NotAfter, bool HasPfx)
{
    public string Subject { get; init; } = "";

    /// <summary>Stammzertifikat, das unterschrieben hat; null, wenn es gelöscht wurde.</summary>
    public string? RootId { get; init; }
    public string? RootName { get; init; }
}

/// <summary>Ein Stammzertifikat. Complete ist false, wenn root.crt oder root.key fehlt.</summary>
public sealed record RootInfo(string Id, string Name, string Subject, DateTime? NotAfter, bool Complete, bool HasCertificate);
/// <summary>Angaben zum Inhaber des Stammzertifikats. Pflicht ist nur der Name.</summary>
public sealed class RootSubject
{
    public string Name { get; set; } = "";
    public string Organization { get; set; } = "";
    public string OrganizationalUnit { get; set; } = "";
    public string Locality { get; set; } = "";
    public string State { get; set; } = "";
    public string Country { get; set; } = "";
    public string Email { get; set; } = "";
}

/// <summary>
/// Stammzertifikate und Serverzertifikate. Alles liegt als Datei im Datenverzeichnis:
/// je Stammzertifikat ein Ordner unter roots/ mit root.crt und root.key (verschlüsselt),
/// je ausgestelltem Zertifikat ein Ordner unter issued/.
/// </summary>
public sealed partial class CaService
{
    public const int MinPasswordLength = 8;

    private readonly Lock _lock = new();

    public CaService(string dataDirectory)
    {
        DataDirectory = Path.GetFullPath(dataDirectory);
        MoveSingleRootLayout();
    }

    public string DataDirectory { get; }
    private string RootsDirectory => Path.Combine(DataDirectory, "roots");
    private string IssuedDirectory => Path.Combine(DataDirectory, "issued");

    /// <summary>Frühere Fassung: genau ein Stammzertifikat direkt im Datenverzeichnis.</summary>
    private void MoveSingleRootLayout()
    {
        var files = new[] { "root.crt", "root.key" }.Where(f => File.Exists(Path.Combine(DataDirectory, f))).ToList();
        if (files.Count == 0) return;

        var target = Path.Combine(RootsDirectory, "root");
        Directory.CreateDirectory(target);
        foreach (var file in files)
            File.Move(Path.Combine(DataDirectory, file), Path.Combine(target, file));
    }

    public IReadOnlyList<RootInfo> ListRoots()
    {
        if (!Directory.Exists(RootsDirectory)) return [];

        var result = new List<RootInfo>();
        foreach (var directory in Directory.GetDirectories(RootsDirectory))
        {
            var id = Path.GetFileName(directory);
            var certPath = Path.Combine(directory, "root.crt");
            var hasKey = File.Exists(Path.Combine(directory, "root.key"));
            if (File.Exists(certPath))
            {
                var cert = Read(id, certPath, hasPfx: false);
                result.Add(new RootInfo(id, cert.Name, cert.Subject, cert.NotAfter, hasKey, true));
            }
            else if (hasKey)
            {
                result.Add(new RootInfo(id, id, "", null, false, false));
            }
        }

        return [.. result.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>
    /// Namensvorschlag für ein neues Stammzertifikat: Organisation, "Root CA" und Jahr. Ist der Name
    /// schon vergeben, kommt eine Nummer dazu.
    /// </summary>
    public string SuggestRootName(string organization)
    {
        var taken = ListRoots().Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        for (var number = 1; ; number++)
        {
            var suffix = $"Root CA {DateTime.Now.Year}" + (number > 1 ? $" ({number})" : "");
            var prefix = organization.Trim();
            // Der Name (CN) darf höchstens 64 Zeichen lang sein.
            if (prefix.Length > 63 - suffix.Length) prefix = prefix[..(63 - suffix.Length)].TrimEnd();
            var name = prefix.Length > 0 ? $"{prefix} {suffix}" : suffix;
            if (!taken.Contains(name)) return name;
        }
    }

    /// <summary>Die Inhaberangaben eines Stammzertifikats, zum Vorbelegen neuer Serverzertifikate.</summary>
    public RootSubject RootSubjectOf(string rootId)
    {
        var result = new RootSubject { Name = "" };
        if (RootCertificateFile(rootId) is not { } path) return result;

        using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(path));
        foreach (var part in cert.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            if (part.HasMultipleElements) continue;
            var value = part.GetSingleElementValue() ?? "";
            switch (part.GetSingleElementType().Value)
            {
                case "2.5.4.3": result.Name = value; break;
                case "2.5.4.10": result.Organization = value; break;
                case "2.5.4.11": result.OrganizationalUnit = value; break;
                case "2.5.4.7": result.Locality = value; break;
                case "2.5.4.8": result.State = value; break;
                case "2.5.4.6": result.Country = value; break;
                case "1.2.840.113549.1.9.1": result.Email = value; break;
            }
        }
        return result;
    }

    public void CreateRoot(RootSubject who, int years, string password, string passwordRepeat, int keySize = 4096)
    {
        var subject = BuildSubject(who);
        var name = who.Name.Trim();
        CheckYears(years);
        CheckKeySize(keySize);
        if (password.Length < MinPasswordLength)
            throw new CaException($"Das Passwort braucht mindestens {MinPasswordLength} Zeichen.");
        if (password != passwordRepeat) throw new CaException("Die beiden Passwörter stimmen nicht überein.");

        lock (_lock)
        {
            // Gleichnamige Stammzertifikate lassen sich auf den Geräten kaum unterscheiden.
            if (ListRoots().Any(r => string.Equals(r.Name, name, StringComparison.OrdinalIgnoreCase)))
                throw new CaException($"Es gibt bereits ein Stammzertifikat „{name}“. Bitte einen anderen Namen wählen.");

            using var key = RSA.Create(keySize);
            var request = new CertificateRequest(subject.Build(), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            // Ein Tag Vorlauf, damit Geräte mit nachgehender Uhr das Zertifikat nicht ablehnen.
            var now = DateTimeOffset.UtcNow;
            using var cert = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(years));

            var encryptedKey = key.ExportEncryptedPkcs8PrivateKeyPem(
                password, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600_000));

            var directory = Path.Combine(RootsDirectory, $"{FileNameFor(name.ToLowerInvariant())}_{DateTime.Now:yyyyMMdd-HHmmss-fff}");
            Directory.CreateDirectory(directory);
            WriteNew(Path.Combine(directory, "root.key"), encryptedKey);
            WriteNew(Path.Combine(directory, "root.crt"), cert.ExportCertificatePem());
        }
    }

    /// <summary>
    /// Löscht ein Stammzertifikat samt Schlüssel endgültig, auf Wunsch auch die damit ausgestellten
    /// Zertifikate. Die Rückfrage stellt die Oberfläche.
    /// </summary>
    public void DeleteRoot(string id, bool includeIssued)
    {
        lock (_lock)
        {
            var directory = FindDirectory(RootsDirectory, id) ?? throw new CaException("Dieses Stammzertifikat gibt es nicht mehr.");
            if (includeIssued)
            {
                foreach (var cert in ListIssued().Where(c => c.RootId == id).ToList())
                    DeleteIssued(cert.Id);
            }
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>
    /// ZIP mit allen Stammzertifikaten und ihren verschlüsselten Schlüsseln, in derselben Ordnerstruktur wie
    /// im Datenverzeichnis. Die Serverzertifikate fehlen bewusst: ihre Schlüssel sind unverschlüsselt, und
    /// sie lassen sich mit der CA jederzeit neu ausstellen.
    /// </summary>
    public byte[] CreateBackup()
    {
        lock (_lock)
        {
            using var buffer = new MemoryStream();
            using (var zip = new System.IO.Compression.ZipArchive(buffer, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var directory in Directory.Exists(RootsDirectory) ? Directory.GetDirectories(RootsDirectory) : [])
                {
                    var id = Path.GetFileName(directory);
                    foreach (var name in new[] { "root.crt", "root.key" })
                    {
                        var path = Path.Combine(directory, name);
                        if (!File.Exists(path)) continue;

                        // Sicherheitsnetz: ein unverschlüsselter Schlüssel darf nie in die Sicherung.
                        if (name == "root.key" && !File.ReadAllText(path).Contains("BEGIN ENCRYPTED PRIVATE KEY"))
                            throw new CaException($"Der Schlüssel von „{id}“ ist nicht verschlüsselt und kommt deshalb nicht in die Sicherung.");

                        System.IO.Compression.ZipFileExtensions.CreateEntryFromFile(zip, path, $"roots/{id}/{name}");
                    }
                }

                var readme = zip.CreateEntry("LIESMICH.txt");
                using var writer = new StreamWriter(readme.Open());
                writer.Write("Sicherung der Stammzertifikate (TlsCAManager)\n\n" +
                    "Zurückspielen: den Ordner \"roots\" in das Datenverzeichnis der Anwendung kopieren (Unterordner \"data\").\n" +
                    "Die privaten Schlüssel sind mit dem Passwort verschlüsselt, das beim Anlegen des Stammzertifikats vergeben wurde.\n" +
                    "Ohne dieses Passwort sind sie wertlos - bitte getrennt von dieser Datei aufbewahren.\n" +
                    "Serverzertifikate sind nicht enthalten; sie lassen sich mit dem Stammzertifikat neu ausstellen.\n");
            }
            return buffer.ToArray();
        }
    }

    /// <summary>Löscht die Dateien eines ausgestellten Zertifikats. Gesperrt wird es dadurch nicht.</summary>
    public void DeleteIssued(string id)
    {
        lock (_lock)
        {
            if (FindDirectory(IssuedDirectory, id) is { } directory) Directory.Delete(directory, recursive: true);
        }
    }

    // Nur vorhandene Ordner zulassen - so kann eine Angabe nicht aus dem Datenverzeichnis hinausführen.
    private static string? FindDirectory(string parent, string id) =>
        Directory.Exists(parent) ? Directory.GetDirectories(parent).FirstOrDefault(d => Path.GetFileName(d) == id) : null;

    public string? RootCertificateFile(string? rootId)
    {
        if (rootId is null || FindDirectory(RootsDirectory, rootId) is not { } directory) return null;
        var path = Path.Combine(directory, "root.crt");
        return File.Exists(path) ? path : null;
    }

    /// <summary>Dateiname ohne Endung, unter dem ein Stammzertifikat heruntergeladen wird.</summary>
    public string RootDownloadName(string rootId) =>
        ListRoots().FirstOrDefault(r => r.Id == rootId) is { } root ? FileNameFor(root.Name.ToLowerInvariant()) : "root";
    private static X500DistinguishedNameBuilder BuildSubject(RootSubject who)
    {
        var name = who.Name.Trim();
        if (name.Length is 0 or > 64) throw new CaException("Bitte einen Namen mit höchstens 64 Zeichen angeben.");
        var country = who.Country.Trim().ToUpperInvariant();
        if (country.Length > 0 && (country.Length != 2 || !country.All(char.IsAsciiLetterUpper)))
            throw new CaException("Das Land bitte als Kürzel aus zwei Buchstaben angeben, z. B. DE.");
        var subject = new X500DistinguishedNameBuilder();
        subject.AddCommonName(name);
        Add(who.OrganizationalUnit, 64, "Abteilung", v => subject.AddOrganizationalUnitName(v));
        Add(who.Organization, 64, "Organisation", v => subject.AddOrganizationName(v));
        Add(who.Locality, 128, "Ort", v => subject.AddLocalityName(v));
        Add(who.State, 128, "Bundesland", v => subject.AddStateOrProvinceName(v));
        if (country.Length > 0) subject.AddCountryOrRegion(country);

        var email = who.Email.Trim();
        if (email.Length > 0)
        {
            if (!email.Contains('@') || !System.Text.Ascii.IsValid(email) || email.Length > 128)
                throw new CaException("Die E-Mail-Adresse ist ungültig (Umlaute sind hier nicht möglich).");
            subject.AddEmailAddress(email);
        }
        return subject;

        static void Add(string value, int max, string label, Action<string> add)
        {
            value = value.Trim();
            if (value.Length > max) throw new CaException($"{label}: höchstens {max} Zeichen.");
            if (value.Length > 0) add(value);
        }
    }

    public CertInfo CreateServerCertificate(
        string rootId, string names, int days, string caPassword, string? pfxPassword, RootSubject? who = null,
        int keySize = 3072)
    {
        var (dns, ips) = ParseNames(names);
        CheckDays(days);
        CheckKeySize(keySize);
        if (!string.IsNullOrEmpty(pfxPassword) && pfxPassword.Length < MinPasswordLength)
            throw new CaException($"Das PFX-Passwort braucht mindestens {MinPasswordLength} Zeichen.");

        lock (_lock)
        {
            using var ca = LoadCa(rootId, caPassword);
            using var key = RSA.Create(keySize);

            var commonName = dns.Count > 0 ? dns[0] : ips[0].ToString();
            // Der CN ist auf 64 Zeichen begrenzt; maßgeblich ist ohnehin die Liste der alternativen Namen.
            // Die übrigen Angaben sind reine Beschreibung.
            var subject = BuildSubject(new RootSubject
            {
                Name = commonName.Length <= 64 ? commonName : commonName[..64],
                Organization = who?.Organization ?? "",
                OrganizationalUnit = who?.OrganizationalUnit ?? "",
                Locality = who?.Locality ?? "",
                State = who?.State ?? "",
                Country = who?.Country ?? "",
                Email = who?.Email ?? "",
            });

            var request = new CertificateRequest(subject.Build(), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san = new SubjectAlternativeNameBuilder();
            foreach (var d in dns) san.AddDnsName(d);
            foreach (var ip in ips) san.AddIpAddress(ip);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                [new Oid("1.3.6.1.5.5.7.3.1")], false)); // Serverauthentifizierung
            request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));

            var now = DateTimeOffset.UtcNow;
            var notBefore = Max(now.AddDays(-1), ca.NotBefore);
            var notAfter = Min(now.AddDays(days), ca.NotAfter);
            if (notAfter <= now) throw new CaException("Das Stammzertifikat ist abgelaufen.");

            var serial = RandomNumberGenerator.GetBytes(16);
            serial[0] = (byte)((serial[0] & 0x7F) | 0x01); // positiv und ohne führende Null
            using var cert = request.Create(ca, notBefore, notAfter, serial);

            var fileName = FileNameFor(commonName);
            var id = $"{fileName}_{DateTime.Now:yyyyMMdd-HHmmss-fff}";
            var directory = Path.Combine(IssuedDirectory, id);
            Directory.CreateDirectory(directory);

            var certPath = Path.Combine(directory, fileName + ".crt");
            WriteNew(certPath, cert.ExportCertificatePem());
            // Unverschlüsselt: die Server müssen den Schlüssel ohne Rückfrage laden können.
            WriteNew(Path.Combine(directory, fileName + ".key"), key.ExportPkcs8PrivateKeyPem());

            var hasPfx = !string.IsNullOrEmpty(pfxPassword);
            if (hasPfx)
            {
                using var withKey = cert.CopyWithPrivateKey(key);
                File.WriteAllBytes(Path.Combine(directory, fileName + ".pfx"),
                    withKey.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, pfxPassword));
            }

            return Read(id, certPath, hasPfx) with { RootId = rootId };
        }
    }

    public IReadOnlyList<CertInfo> ListIssued()
    {
        if (!Directory.Exists(IssuedDirectory)) return [];

        var result = new List<CertInfo>();
        foreach (var directory in Directory.GetDirectories(IssuedDirectory))
        {
            var certPath = Directory.GetFiles(directory, "*.crt").FirstOrDefault();
            if (certPath is null) continue;
            result.Add(Read(Path.GetFileName(directory), certPath, Directory.GetFiles(directory, "*.pfx").Length > 0));
        }

        // Zuordnung über die Unterschrift, nicht über eine gemerkte Angabe.
        var roots = ListRoots().Where(r => r.HasCertificate)
            .Select(r => (Info: r, Cert: X509Certificate2.CreateFromPem(File.ReadAllText(RootCertificateFile(r.Id)!))))
            .ToList();
        result = [.. result.Select(c =>
        {
            var certPath = FindFile(c.Id, "crt")!;
            var match = roots.FirstOrDefault(r => SignedBy(certPath, r.Cert));
            return c with { RootId = match.Info?.Id, RootName = match.Info?.Name };
        })];
        foreach (var root in roots) root.Cert.Dispose();
        return [.. result.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ThenByDescending(c => c.NotAfter)];
    }

    /// <summary>Pfad zu einer Datei eines ausgestellten Zertifikats, null wenn es sie nicht gibt.</summary>
    public string? FindFile(string id, string extension)
    {
        if (extension is not ("crt" or "key" or "pfx")) return null;
        var directory = FindDirectory(IssuedDirectory, id);
        return directory is null ? null : Directory.GetFiles(directory, "*." + extension).FirstOrDefault();
    }
    private static bool SignedBy(string certPath, X509Certificate2 root)
    {
        using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(certPath));
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        // Abgelaufene Zertifikate sollen trotzdem ihrer CA zugeordnet werden.
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;
        return chain.Build(cert);
    }

    private X509Certificate2 LoadCa(string rootId, string password)
    {
        var directory = FindDirectory(RootsDirectory, rootId)
            ?? throw new CaException("Bitte ein Stammzertifikat auswählen.");
        var certPath = Path.Combine(directory, "root.crt");
        var keyPath = Path.Combine(directory, "root.key");
        if (!File.Exists(certPath) || !File.Exists(keyPath))
            throw new CaException("Dieses Stammzertifikat ist unvollständig.");

        using var key = RSA.Create();
        try
        {
            key.ImportFromEncryptedPem(File.ReadAllText(keyPath), password);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new CaException("Das CA-Passwort ist falsch (oder root.key ist beschädigt).");
        }

        using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(certPath));
        return cert.CopyWithPrivateKey(key);
    }
    private static CertInfo Read(string id, string certPath, bool hasPfx)
    {
        using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(certPath));
        var names = new List<string>();
        foreach (var san in cert.Extensions.OfType<X509SubjectAlternativeNameExtension>())
        {
            names.AddRange(san.EnumerateDnsNames());
            names.AddRange(san.EnumerateIPAddresses().Select(ip => ip.ToString()));
        }

        return new CertInfo(id, cert.GetNameInfo(X509NameType.SimpleName, false), names,
            cert.NotBefore, cert.NotAfter, hasPfx) { Subject = cert.Subject };
    }

    private static (List<string> Dns, List<IPAddress> Ips) ParseNames(string input)
    {
        var dns = new List<string>();
        var ips = new List<IPAddress>();

        foreach (var entry in input.Split([',', ';', ' ', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (IPAddress.TryParse(entry, out var ip))
            {
                // "192.168.1" würde sonst stillschweigend als 192.168.0.1 gelesen.
                if (!entry.Contains(':') && ip.ToString() != entry)
                    throw new CaException($"„{entry}“ ist keine vollständige IP-Adresse.");
                if (!ips.Contains(ip)) ips.Add(ip);
                continue;
            }

            var name = entry.ToLowerInvariant();
            if (!DnsName().IsMatch(name) || name.Length > 253)
                throw new CaException($"„{entry}“ ist weder ein gültiger Rechnername noch eine IP-Adresse.");

            if (name.StartsWith("*."))
            {
                var parent = name[2..];
                if (parent == "home.arpa" || !parent.Contains('.'))
                    throw new CaException(
                        $"„{entry}“ lehnen Browser wie Chrome ab. Bitte die Namen einzeln angeben, z. B. sem.home.arpa.");
            }

            if (!dns.Contains(name)) dns.Add(name);
        }

        if (dns.Count == 0 && ips.Count == 0)
            throw new CaException("Bitte mindestens einen Rechnernamen oder eine IP-Adresse angeben.");

        return (dns, ips);
    }

    private static string FileNameFor(string name)
    {
        var cleaned = UnsafeFileChars().Replace(name.Replace("*", "wildcard"), "-");
        return cleaned.Length <= 60 ? cleaned : cleaned[..60];
    }

    private static void WriteNew(string path, string content)
    {
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write);
        using var writer = new StreamWriter(stream);
        writer.Write(content);
        writer.Write('\n');
    }

    private static DateTimeOffset Max(DateTimeOffset a, DateTime b) => a > b ? a : b;
    private static DateTimeOffset Min(DateTimeOffset a, DateTime b) => a < b ? a : b;

    [GeneratedRegex(@"^(\*\.)?[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$")]
    private static partial Regex DnsName();

    [GeneratedRegex(@"[^a-z0-9._-]")]
    private static partial Regex UnsafeFileChars();
}
