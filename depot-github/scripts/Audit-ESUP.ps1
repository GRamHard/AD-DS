<#
.SYNOPSIS
    Audit de sécurité ESUP : détection de brute-force et de password spraying.
.DESCRIPTION
    Lit les journaux Sécurité des contrôleurs de domaine, compte les échecs
    d'authentification (4625 et 4771), repère les verrouillages (4740) et
    produit un rapport HTML, un export CSV et une ligne dans audit.log.
#>
param(
    [int]$Heures = 24,
    [int]$SeuilBruteForce = 5,
    [int]$SeuilSpraying = 5,
    [string[]]$Controleurs = @("DC01","DC02"),
    [string]$Sortie = "C:\Scripts\Rapports"
)

New-Item -Path $Sortie -ItemType Directory -Force | Out-Null
$debut = (Get-Date).AddHours(-$Heures)
$horodatage = Get-Date -Format "yyyyMMdd-HHmmss"
$fichierLog = Join-Path $Sortie "audit.log"

# 1. Collecte : une erreur de lecture sur un contrôleur n'arrête pas l'analyse
$evenements = foreach ($dc in $Controleurs) {
    try {
        Get-WinEvent -ComputerName $dc -FilterHashtable @{LogName='Security'; Id=4625,4771,4740; StartTime=$debut} -ErrorAction Stop | ForEach-Object {
            $d = @{}
            ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
            $source = @($d['WorkstationName'], $d['CallerComputerName'], $d['IpAddress']) | Where-Object { $_ -and $_ -ne '-' } | Select-Object -First 1
            [pscustomobject]@{
                Date   = $_.TimeCreated
                DC     = $dc
                ID     = $_.Id
                Compte = "$($d['TargetUserName'])".ToLower()
                Source = ("$source" -replace '^::ffff:','' -replace '^\\\\','').ToUpper()
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            $msg = "Lecture impossible sur $dc : $($_.Exception.Message)"
            Write-Warning $msg
            Add-Content -Path $fichierLog -Value ("{0} [AVERTISSEMENT] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg)
        }
    }
}

# 2. Tri : on ignore les comptes machine (nom finissant par $)
$evenements = @($evenements | Where-Object { $_.Compte -and $_.Compte -notlike '*$' })
$echecs     = @($evenements | Where-Object { $_.ID -in 4625,4771 })
$verrous    = @($evenements | Where-Object { $_.ID -eq 4740 })

# 3. Brute-force : beaucoup d'échecs sur un même compte
$bruteForce = @($echecs | Group-Object Compte | Where-Object { $_.Count -ge $SeuilBruteForce } | ForEach-Object {
    $compte = $_.Name
    $tries  = @($_.Group | Sort-Object Date)
    [pscustomobject]@{
        Compte       = $compte
        Echecs       = $_.Count
        Sources      = (($_.Group | Select-Object -ExpandProperty Source -Unique) -join ', ')
        PremierEchec = $tries[0].Date.ToString('dd/MM HH:mm:ss')
        DernierEchec = $tries[-1].Date.ToString('dd/MM HH:mm:ss')
        Verrouille   = if (@($verrous | Where-Object { $_.Compte -eq $compte }).Count -gt 0) { 'OUI' } else { 'non' }
    }
} | Sort-Object Echecs -Descending)

# 4. Password spraying : une même source vise beaucoup de comptes différents
$spraying = @($echecs | Group-Object Source | ForEach-Object {
    $comptes = @($_.Group | Select-Object -ExpandProperty Compte -Unique)
    if ($_.Name -and $comptes.Count -ge $SeuilSpraying) {
        [pscustomobject]@{
            Source       = $_.Name
            ComptesVises = $comptes.Count
            Echecs       = $_.Count
            Comptes      = ($comptes -join ', ')
        }
    }
} | Sort-Object ComptesVises -Descending)

# 5. Verrouillages (un événement 4740 par contrôleur concerné)
$verrousResume = @($verrous | Group-Object Compte | ForEach-Object {
    [pscustomobject]@{
        Compte      = $_.Name
        Evenements  = $_.Count
        Controleurs = (($_.Group | Select-Object -ExpandProperty DC -Unique) -join ', ')
    }
})

# 6. Niveau d'alerte
$niveau = if ($bruteForce.Count -gt 0 -or $spraying.Count -gt 0) { "ALERTE" }
          elseif ($verrous.Count -gt 0) { "ATTENTION" }
          else { "RAS" }

# 7. Rapport HTML
$css = '<style>body{font-family:Segoe UI,Arial,sans-serif;margin:30px;color:#222}h1{color:#1f3b63}h2{border-bottom:2px solid #1f3b63;padding-bottom:4px;margin-top:28px}table{border-collapse:collapse;width:100%}th{background:#1f3b63;color:#fff;text-align:left;padding:6px}td{border:1px solid #ccc;padding:6px}.alerte{color:#b00020;font-weight:bold}.ok{color:#2e7d32;font-weight:bold}</style>'

function New-Section {
    param([string]$Titre, $Donnees, [string]$Vide)
    $html = "<h2>$Titre</h2>"
    if (@($Donnees).Count -gt 0) { $html + ($Donnees | ConvertTo-Html -Fragment | Out-String) }
    else { $html + "<p class='ok'>$Vide</p>" }
}

$classe = if ($niveau -eq 'RAS') { 'ok' } else { 'alerte' }
$page = @"
<html><head><meta charset='utf-8'><title>Audit de sécurité ESUP</title>$css</head><body>
<h1>Rapport d'audit de sécurité - ESUP</h1>
<p>Généré le $(Get-Date -Format 'dd/MM/yyyy HH:mm') sur $env:COMPUTERNAME. Période analysée : $Heures heure(s). Contrôleurs : $($Controleurs -join ', ').</p>
<h2>Résumé</h2>
<p class='$classe'>Niveau d'alerte : $niveau</p>
<ul>
<li>Échecs d'authentification analysés : $($echecs.Count)</li>
<li>Comptes en brute-force probable : $($bruteForce.Count)</li>
<li>Sources de password spraying : $($spraying.Count)</li>
<li>Événements de verrouillage : $($verrous.Count)</li>
</ul>
$(New-Section 'Brute-force probable : nombreux échecs sur un même compte' $bruteForce 'Aucun compte ne dépasse le seuil.')
$(New-Section 'Password spraying probable : une même source vise de nombreux comptes' $spraying 'Aucune source ne dépasse le seuil.')
$(New-Section 'Comptes verrouillés (événement 4740)' $verrousResume 'Aucun verrouillage.')
</body></html>
"@

$fichierHtml = Join-Path $Sortie "Rapport-Audit-$horodatage.html"
$page | Set-Content -Path $fichierHtml -Encoding UTF8
$echecs | Sort-Object Date | Export-Csv -Path (Join-Path $Sortie "Echecs-$horodatage.csv") -NoTypeInformation -Delimiter ';' -Encoding UTF8
Add-Content -Path $fichierLog -Value ("{0} [INFO] Niveau {1} : {2} échec(s), {3} brute-force, {4} spraying, {5} verrouillage(s)" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $niveau, $echecs.Count, $bruteForce.Count, $spraying.Count, $verrous.Count)

# 8. Résumé à l'écran
$couleur = switch ($niveau) { 'ALERTE' {'Red'} 'ATTENTION' {'Yellow'} default {'Green'} }
Write-Host ""
Write-Host "Niveau d'alerte        : $niveau" -ForegroundColor $couleur
Write-Host "Echecs analyses        : $($echecs.Count)"
Write-Host "Brute-force probable   : $($bruteForce.Count) compte(s)"
Write-Host "Password spraying      : $($spraying.Count) source(s)"
Write-Host "Verrouillages          : $($verrous.Count) evenement(s)"
Write-Host "Rapport                : $fichierHtml"
