# Prompts IA utilisés

Chaque script a été généré avec un prompt, puis relu, testé sur un échantillon et validé par des tests négatifs.

## 1. Import d'utilisateurs depuis un CSV (Import-ESUPUsers.ps1)

> Agis comme un administrateur système Windows Server. Écris un script PowerShell qui importe des utilisateurs Active Directory depuis un CSV (colonnes : Prenom;Nom;Login;OU;MotDePasse, séparateur point-virgule) pour le domaine esup.local. Exigences : gestion d'erreurs try/catch par ligne, vérification de l'existence de l'OU et du compte avant création, mot de passe converti en SecureString, journal horodaté dans un fichier, création du dossier personnel dans C:\Partages\Perso avec droits NTFS limités à l'utilisateur, résumé final, commentaires en français, paramètres réutilisables.

Test de validation : 2 lignes volontairement fausses (compte en doublon, OU inexistante) doivent être refusées sans interrompre l'import.

## 2. Audit de sécurité (Audit-ESUP.ps1)

> Agis comme un administrateur système Windows Server. Écris un script PowerShell 5.1 qui analyse les journaux Sécurité de deux contrôleurs de domaine (DC01, DC02) pour le domaine esup.local. Il doit : lire les événements 4625, 4771 et 4740 sur une période paramétrable ; détecter un brute-force (nombre d'échecs par compte au-dessus d'un seuil) et un password spraying (nombre de comptes distincts visés par une même source au-dessus d'un seuil) ; indiquer si le compte est verrouillé ; ne compter qu'un événement par tentative pour ne pas gonfler les chiffres ; gérer les erreurs de lecture sans s'arrêter ; produire un rapport HTML lisible, un export CSV et un fichier journal ; afficher un niveau d'alerte (RAS, ATTENTION, ALERTE). Paramètres réutilisables, commentaires en français.

Test de validation : une attaque simulée (brute-force sur un compte, spraying sur 8 comptes) doit produire le niveau ALERTE, et une période vide le niveau RAS.
