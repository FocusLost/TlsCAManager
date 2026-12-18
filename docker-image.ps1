# Baut das Container-Image für das NAS als Datei docker\tlscamanager.tar (ohne Docker).
# Import: Container Manager -> Image -> Aktion -> Importieren.
$ErrorActionPreference = 'Stop'
$folder = Join-Path $PSScriptRoot 'docker'
$archive = Join-Path $folder 'tlscamanager.tar'

New-Item -ItemType Directory -Force $folder | Out-Null
Remove-Item $archive -ErrorAction SilentlyContinue

dotnet publish (Join-Path $PSScriptRoot 'TlsCAManager.csproj') -c Release -r linux-x64 --self-contained false `
    /t:PublishContainer "-p:ContainerArchiveOutputPath=$archive" --nologo
if ($LASTEXITCODE -ne 0) { throw 'Das Image konnte nicht gebaut werden.' }

Write-Host "Fertig: $archive ($([math]::Round((Get-Item $archive).Length / 1MB)) MB)"
