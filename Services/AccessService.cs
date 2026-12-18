using System.Security.Cryptography;
using Microsoft.AspNetCore.Components.Server.Circuits;

namespace TlsCAManager.Services;

/// <summary>
/// Das Zugangspasswort, wie bei den Shellys: ist keins vergeben, darf jeder hinein. Gespeichert wird
/// nur ein Hash in data/password.hash. Vergessen? Die Datei löschen, dann ist der Zugang wieder offen.
/// </summary>
public sealed class AccessService(string dataDirectory)
{
    private const int Iterations = 600_000;
    private readonly string _file = Path.Combine(dataDirectory, "password.hash");

    /// <summary>Wird nach dem Setzen oder Entfernen ausgelöst, damit offene Seiten sich neu anmelden.</summary>
    public event Action? Changed;

    public bool HasPassword => File.Exists(_file);

    /// <summary>Ändert sich mit jedem neuen Passwort. Anmeldungen mit altem Stand gelten nicht mehr.</summary>
    public string Stamp => HasPassword ? Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(_file))) : "";

    public bool Verify(string password)
    {
        if (!HasPassword) return false;
        // Eine beschädigte Datei sperrt den Zugang, statt ihn zu öffnen.
        var parts = File.ReadAllText(_file).Trim().Split(':');
        if (parts.Length != 2) return false;
        try
        {
            var expected = Convert.FromBase64String(parts[1]);
            return CryptographicOperations.FixedTimeEquals(expected, Hash(password, Convert.FromBase64String(parts[0])));
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>Setzt, ändert oder entfernt (neues Passwort leer) das Zugangspasswort.</summary>
    public void Change(string current, string password, string repeat)
    {
        if (HasPassword && !Verify(current)) throw new CaException("Das bisherige Passwort ist falsch.");
        if (password != repeat) throw new CaException("Die beiden Passwörter stimmen nicht überein.");

        if (password.Length == 0)
        {
            File.Delete(_file);
        }
        else
        {
            if (password.Length < CaService.MinPasswordLength)
                throw new CaException($"Das Passwort braucht mindestens {CaService.MinPasswordLength} Zeichen.");
            var salt = RandomNumberGenerator.GetBytes(16);
            Directory.CreateDirectory(dataDirectory);
            File.WriteAllText(_file, $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(Hash(password, salt))}");
        }
        Changed?.Invoke();
    }

    /// <summary>Nach einer Wiederherstellung: hat sich das Passwort geändert, müssen sich alle neu anmelden.</summary>
    public bool ReloadAfterRestore(string previousStamp)
    {
        if (Stamp == previousStamp) return false;
        Changed?.Invoke();
        return true;
    }

    private static byte[] Hash(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32);
}

/// <summary>
/// Die Anmeldung wird nur beim Verbindungsaufbau geprüft. Damit eine schon offene Seite nach einem
/// Passwortwechsel nichts mehr ausrichten kann, werden ihre Eingaben hier verworfen.
/// </summary>
public sealed class AccessCircuitHandler(AccessService access) : CircuitHandler
{
    private string _stamp = "";

    public override Task OnCircuitOpenedAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        _stamp = access.Stamp;
        return Task.CompletedTask;
    }

    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(
        Func<CircuitInboundActivityContext, Task> next) =>
        context => access.Stamp == _stamp ? next(context) : Task.CompletedTask;
}
