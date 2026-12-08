<#
.SYNOPSIS
    Export automatique des éléments du dossier d'architecture ESUP.
.DESCRIPTION
    Produit dans C:\Livrables : arborescence des OU, utilisateurs, groupes,
    inventaire des GPO (avec leurs liens), délégation, droits des dossiers
    partagés, état de la réplication et politique de mots de passe.
    Aucun mot de passe n'est exporté.
#>
param([string]$Dest = "C:\Livrables")

Import-Module ActiveDirectory, GroupPolicy
New-Item -Path $Dest -ItemType Directory -Force | Out-Null
$domaine = (Get-ADDomain).DistinguishedName

# 1. Arborescence des OU
Get-ADOrganizationalUnit -Filter * | Sort-Object DistinguishedName | ForEach-Object {
    $base = $_.DistinguishedName
    [pscustomobject]@{
        OU           = $_.Name
        Chemin       = $base
        Utilisateurs = @(Get-ADUser -Filter * -SearchBase $base -SearchScope OneLevel).Count
        Groupes      = @(Get-ADGroup -Filter * -SearchBase $base -SearchScope OneLevel).Count
        Ordinateurs  = @(Get-ADComputer -Filter * -SearchBase $base -SearchScope OneLevel).Count
    }
} | Export-Csv "$Dest\1-Arborescence-OU.csv" -NoTypeInformation -Delimiter ';' -Encoding UTF8

# 2. Utilisateurs (hors comptes intégrés du conteneur Users)
Get-ADUser -Filter * -Properties MemberOf | Where-Object { $_.DistinguishedName -notlike '*,CN=Users,*' } | ForEach-Object {
    [pscustomobject]@{
        Nom     = $_.Name
        Login   = $_.SamAccountName
        OU      = ($_.DistinguishedName -split ',', 2)[1]
        Actif   = $_.Enabled
        Groupes = (($_.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=', '' }) -join ', ')
    }
} | Sort-Object OU, Login | Export-Csv "$Dest\2-Utilisateurs.csv" -NoTypeInformation -Delimiter ';' -Encoding UTF8

# 3. Groupes GG-* et leurs membres
Get-ADGroup -Filter "Name -like 'GG-*'" | ForEach-Object {
    $membres = @(Get-ADGroupMember $_ | Select-Object -ExpandProperty SamAccountName)
    [pscustomobject]@{ Groupe = $_.Name; NbMembres = $membres.Count; Membres = ($membres -join ', ') }
} | Export-Csv "$Dest\3-Groupes.csv" -NoTypeInformation -Delimiter ';' -Encoding UTF8

# 4. Inventaire des GPO avec leurs liens
Get-GPO -All | ForEach-Object {
    [xml]$rapport = Get-GPOReport -Guid $_.Id -ReportType Xml
    [pscustomobject]@{
        GPO          = $_.DisplayName
        Statut       = $_.GpoStatus
        Liens        = (@($rapport.GPO.LinksTo | ForEach-Object { $_.SOMPath }) -join ' ; ')
        FiltreWMI    = $_.WmiFilter.Name
        Modification = $_.ModificationTime
    }
} | Export-Csv "$Dest\4-Inventaire-GPO.csv" -NoTypeInformation -Delimiter ';' -Encoding UTF8
Get-GPOReport -All -ReportType Html -Path "$Dest\4-Rapport-GPO-detaille.html"

# 5. Délégation d'administration sur l'OU Etudiants
dsacls "OU=Etudiants,$domaine" | Select-String "Support-Pedagogique" -Context 0,2 | Out-File "$Dest\5-Delegation.txt" -Encoding UTF8

# 6. Droits des dossiers partagés
& {
    "=== Partages SMB ==="
    Get-SmbShare | Where-Object { $_.Name -in 'Perso','Pedagogique','Logiciels' } | Select-Object Name, Path | Format-Table -AutoSize | Out-String
    "=== Droits NTFS : Pedagogique ==="
    icacls "C:\Partages\Pedagogique"
    "=== Droits NTFS : Logiciels ==="
    icacls "C:\Partages\Logiciels"
    "=== Droits NTFS : dossier perso (exemple) ==="
    icacls "C:\Partages\Perso\dtoliver"
} | Out-File "$Dest\6-Droits-dossiers.txt" -Encoding UTF8

# 7. Contrôleurs de domaine et réplication
& {
    "=== Contrôleurs de domaine ==="
    Get-ADDomainController -Filter * | Select-Object Name, IPv4Address, Site, IsGlobalCatalog | Format-Table -AutoSize | Out-String
    "=== Résumé de la réplication ==="
    repadmin /replsummary
} | Out-File "$Dest\7-Replication.txt" -Encoding UTF8

# 8. Politique de mots de passe du domaine
Get-ADDefaultDomainPasswordPolicy | Out-File "$Dest\8-Politique-mots-de-passe.txt" -Encoding UTF8

Write-Host "Export terminé dans $Dest" -ForegroundColor Green
