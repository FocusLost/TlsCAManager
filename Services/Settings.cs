using System.Text.Json;

namespace TlsCAManager.Services;

/// <summary>Vorbelegungen für neue Zertifikate. Liegt als settings.json im Datenverzeichnis.</summary>
public sealed class Settings
{
    public int RootKeySize { get; set; } = 4096;
    public int ServerKeySize { get; set; } = 3072;
    public int RootYears { get; set; } = 10;
    public int ServerDays { get; set; } = 3650;

    // Vorbelegung für neue Serverzertifikate. Steht im Klartext in settings.json: die .key-Datei daneben
    // ist ohnehin unverschlüsselt. Das CA-Passwort wird dagegen nie gespeichert.
    public string PfxPassword { get; set; } = "";

    // HTTPS im Heimnetz. Ein/Aus und Port wirken erst nach einem Neustart.
    public bool HttpsEnabled { get; set; }
    public int HttpsPort { get; set; } = 8443;
    public bool RedirectToHttps { get; set; }

    // Angaben zum Inhaber, nur für neue Stammzertifikate. Serverzertifikate übernehmen sie aus der CA.
    public string Organization { get; set; } = "";
    public string OrganizationalUnit { get; set; } = "";
    public string Locality { get; set; } = "";
    public string State { get; set; } = "";
    public string Country { get; set; } = "";
    public string Email { get; set; } = "";
}

public sealed partial class CaService
{
    public static readonly IReadOnlyList<int> KeySizes = [2048, 3072, 4096];

    private string SettingsFile => Path.Combine(DataDirectory, "settings.json");

    /// <summary>Gespeicherte Vorbelegungen; fehlt die Datei oder ist sie unlesbar, die eingebauten Werte.</summary>
    public Settings LoadSettings()
    {
        lock (_lock)
        {
            try
            {
                if (File.Exists(SettingsFile))
                    return JsonSerializer.Deserialize<Settings>(File.ReadAllText(SettingsFile)) ?? new Settings();
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
            }
            return new Settings();
        }
    }

    public void SaveSettings(Settings settings)
    {
        CheckKeySize(settings.RootKeySize);
        CheckKeySize(settings.ServerKeySize);
        CheckYears(settings.RootYears);
        CheckDays(settings.ServerDays);
        if (settings.PfxPassword.Length > 0 && settings.PfxPassword.Length < MinPasswordLength)
            throw new CaException($"Das PFX-Passwort braucht mindestens {MinPasswordLength} Zeichen.");
        if (settings.HttpsPort is < 1 or > 65535 or 8080 || settings.HttpsPort == TransferService.Port)
            throw new CaException("Als HTTPS-Port bitte eine Zahl bis 65535 wählen, nicht 8080 oder 5260.");
        // Dieselben Regeln wie beim Erzeugen, damit nichts Ungültiges vorgeschlagen wird.
        BuildSubject(new RootSubject
        {
            Name = "Prüfung",
            Organization = settings.Organization,
            OrganizationalUnit = settings.OrganizationalUnit,
            Locality = settings.Locality,
            State = settings.State,
            Country = settings.Country,
            Email = settings.Email,
        });

        lock (_lock)
        {
            Directory.CreateDirectory(DataDirectory);
            File.WriteAllText(SettingsFile, JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true }));
        }
    }

    private static void CheckKeySize(int keySize)
    {
        if (!KeySizes.Contains(keySize)) throw new CaException("Die Schlüsselstärke muss 2048, 3072 oder 4096 Bit sein.");
    }

    private static void CheckYears(int years)
    {
        if (years is < 1 or > 30) throw new CaException("Die Gültigkeit muss zwischen 1 und 30 Jahren liegen.");
    }

    private static void CheckDays(int days)
    {
        if (days is < 1 or > 3650) throw new CaException("Die Gültigkeit muss zwischen 1 und 3650 Tagen liegen.");
    }
}
