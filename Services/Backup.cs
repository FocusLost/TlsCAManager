using System.Text.RegularExpressions;
using ICSharpCode.SharpZipLib.Zip;

namespace TlsCAManager.Services;

/// <summary>
/// Komplettsicherung als ZIP mit AES-256 und deren Wiederherstellung: Stammzertifikate, Serverzertifikate,
/// HTTPS-Zertifikat, Einstellungen und Zugangspasswort.
/// </summary>
public sealed partial class CaService
{
    public const long MaxBackupBytes = 20 * 1024 * 1024;

    private const string Marker = "tlscamanager-sicherung.txt";
    private static readonly string[] BackupFolders = ["roots", "issued", "https"];
    private static readonly string[] BackupFiles = ["settings.json", "password.hash"];

    // Nur genau diese Dateien kommen aus einer Sicherung wieder ins Datenverzeichnis.
    [GeneratedRegex(@"^(roots/[^/\\:]+/root\.(crt|key)|issued/[^/\\:]+/[^/\\:]+\.(crt|key|pfx)|https/server\.pem|settings\.json|password\.hash)$")]
    private static partial Regex BackupEntry();

    public byte[] CreateBackup(string password)
    {
        if (password.Length < MinPasswordLength)
            throw new CaException($"Das Passwort braucht mindestens {MinPasswordLength} Zeichen.");

        lock (_lock)
        {
            using var buffer = new MemoryStream();
            using (var zip = new ZipOutputStream(buffer) { IsStreamOwner = false, Password = password })
            {
                void Add(string name, byte[] content)
                {
                    zip.PutNextEntry(new ZipEntry(name) { AESKeySize = 256, DateTime = DateTime.Now, Size = content.Length });
                    zip.Write(content, 0, content.Length);
                    zip.CloseEntry();
                }

                Add(Marker, "Komplettsicherung TlsCAManager\n"u8.ToArray());
                foreach (var file in BackupFiles.Select(f => Path.Combine(DataDirectory, f))
                    .Concat(BackupFolders.Select(f => Path.Combine(DataDirectory, f)).Where(Directory.Exists)
                        .SelectMany(f => Directory.GetFiles(f, "*", SearchOption.AllDirectories))))
                {
                    var name = Path.GetRelativePath(DataDirectory, file).Replace('\\', '/');
                    if (File.Exists(file) && BackupEntry().IsMatch(name)) Add(name, File.ReadAllBytes(file));
                }
            }
            return buffer.ToArray();
        }
    }

    /// <summary>
    /// Ersetzt den jetzigen Stand durch den der Sicherung. Erst wird alles gelesen und geprüft; der bisherige
    /// Stand bleibt in einem Unterordner des Datenverzeichnisses liegen. Enthält die Sicherung kein
    /// Zugangspasswort, bleibt das jetzige bestehen. Liefert den Namen dieses Unterordners.
    /// </summary>
    public string Restore(byte[] backup, string password)
    {
        var files = ReadBackup(backup, password);

        lock (_lock)
        {
            var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss-fff");
            var keep = "vor-wiederherstellung-" + stamp;
            var keepPath = Path.Combine(DataDirectory, keep);
            var staging = Path.Combine(DataDirectory, "wiederherstellung-" + stamp);

            foreach (var (name, content) in files)
            {
                var target = Path.Combine(staging, name);
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.WriteAllBytes(target, content);
            }

            var replaced = BackupFolders.Concat(BackupFiles)
                .Where(item => item != "password.hash" || files.ContainsKey(item)).ToList();
            var moves = new List<(string From, string To)>();
            void Move(string from, string to)
            {
                if (Directory.Exists(from)) Directory.Move(from, to);
                else if (File.Exists(from)) File.Move(from, to);
                else return;
                moves.Add((from, to));
            }

            try
            {
                Directory.CreateDirectory(keepPath);
                foreach (var item in replaced) Move(Path.Combine(DataDirectory, item), Path.Combine(keepPath, item));
                foreach (var item in replaced) Move(Path.Combine(staging, item), Path.Combine(DataDirectory, item));
            }
            catch
            {
                // Zurück auf den alten Stand, in umgekehrter Reihenfolge.
                foreach (var (from, to) in Enumerable.Reverse(moves))
                {
                    if (Directory.Exists(to)) Directory.Move(to, from);
                    else File.Move(to, from);
                }
                throw;
            }
            finally
            {
                if (Directory.Exists(staging)) Directory.Delete(staging, recursive: true);
            }
            return keep;
        }
    }

    private static Dictionary<string, byte[]> ReadBackup(byte[] backup, string password)
    {
        var files = new Dictionary<string, byte[]>();
        var isBackup = false;
        try
        {
            using var zip = new ZipFile(new MemoryStream(backup)) { Password = password };
            long total = 0;
            foreach (ZipEntry entry in zip)
            {
                if (!entry.IsFile) continue;
                total += entry.Size;
                if (total > MaxBackupBytes) throw new CaException("Die Sicherung ist zu groß.");
                if (entry.AESKeySize != 256) throw new CaException("Das ist keine Sicherung des TlsCAManagers.");

                using var content = new MemoryStream();
                using (var stream = zip.GetInputStream(entry))
                    stream.CopyTo(content);

                if (entry.Name == Marker) isBackup = true;
                else if (BackupEntry().IsMatch(entry.Name) && !entry.Name.Split('/').Any(part => part is "." or ".."))
                    files[entry.Name] = content.ToArray();
                else throw new CaException($"Unerwartete Datei in der Sicherung: {entry.Name}");
            }
        }
        catch (Exception ex) when (ex is not CaException)
        {
            throw new CaException("Das Passwort ist falsch, oder die Datei ist keine (unbeschädigte) Sicherung.");
        }
        return isBackup ? files : throw new CaException("Das ist keine Sicherung des TlsCAManagers.");
    }

    /// <summary>
    /// Im Container: liegt das Datenverzeichnis auf einem eingebundenen Ordner? Sonst ist mit dem Container
    /// auch alles weg.
    /// </summary>
    public bool DataIsMounted()
    {
        const string mounts = "/proc/self/mountinfo";
        if (!File.Exists(mounts)) return true;
        var points = File.ReadLines(mounts).Select(line => line.Split(' ')).Where(f => f.Length > 4)
            .Select(f => f[4]).Where(p => p != "/").ToHashSet();
        for (var path = DataDirectory; path is not null; path = Path.GetDirectoryName(path))
            if (points.Contains(path)) return true;
        return false;
    }
}
