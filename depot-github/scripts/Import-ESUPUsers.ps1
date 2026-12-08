<#
.SYNOPSIS
    Import massif d'utilisateurs Active Directory depuis un fichier CSV (domaine esup.local).
.DESCRIPTION
    Pour chaque ligne du CSV : vérifie l'OU et l'absence du compte, crée l'utilisateur,
    crée son dossier personnel avec des droits NTFS restreints, et journalise le résultat.
#>
param(
    [string]$CsvPath     = "C:\Scripts\utilisateurs.csv",
    [string]$LogPath     = "C:\Scripts\import.log",
    [string]$Domaine     = "DC=esup,DC=local",
    [string]$RacinePerso = "C:\Partages\Perso"
)

Import-Module ActiveDirectory

# Écrit un message horodaté dans la console et dans le fichier journal
function Write-Log {
    param([string]$Message, [string]$Niveau = "INFO")
    $ligne = "{0} [{1}] {2}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Niveau, $Message
    Add-Content -Path $LogPath -Value $ligne
    if ($Niveau -eq "ERREUR") { Write-Host $ligne -ForegroundColor Red }
    else { Write-Host $ligne -ForegroundColor Green }
}

$ok = 0
$ko = 0

foreach ($u in (Import-Csv -Path $CsvPath -Delimiter ";" -Encoding UTF8)) {
    try {
        $ouDn = "OU=$($u.OU),$Domaine"

        # Contrôles préalables
        if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$ouDn'")) {
            throw "OU introuvable : $($u.OU)"
        }
        if (Get-ADUser -Filter "SamAccountName -eq '$($u.Login)'") {
            throw "Le compte existe déjà"
        }

        # Le mot de passe est converti en SecureString (jamais écrit dans le journal)
        $mdp = ConvertTo-SecureString $u.MotDePasse -AsPlainText -Force

        New-ADUser -Name "$($u.Prenom) $($u.Nom)" -GivenName $u.Prenom -Surname $u.Nom `
            -DisplayName "$($u.Prenom) $($u.Nom)" -SamAccountName $u.Login `
            -UserPrincipalName "$($u.Login)@esup.local" -Path $ouDn `
            -AccountPassword $mdp -Enabled $true -ErrorAction Stop

        # Dossier personnel : accessible uniquement par l'utilisateur, SYSTEM et l'administrateur
        $dossier = Join-Path $RacinePerso $u.Login
        New-Item -Path $dossier -ItemType Directory -Force | Out-Null
        icacls $dossier /inheritance:r /grant "SYSTEM:(OI)(CI)F" "ESUP\Administrateur:(OI)(CI)F" "ESUP\$($u.Login):(OI)(CI)M" | Out-Null

        Write-Log "Créé : $($u.Login) dans $($u.OU)"
        $ok++
    }
    catch {
        Write-Log "Échec pour $($u.Login) : $($_.Exception.Message)" "ERREUR"
        $ko++
    }
}

Write-Log "Terminé : $ok créé(s), $ko erreur(s)"
