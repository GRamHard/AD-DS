[README.md](https://github.com/user-attachments/files/36035813/README.md)
# Projet Active Directory - ESUP

Scripts d'administration du domaine esup.local (labo VMware : 2 contrôleurs de domaine Windows Server 2022, 1 poste Windows 11).

## Contenu
- `scripts/Import-ESUPUsers.ps1` : import massif d'utilisateurs depuis un CSV, avec journal et gestion d'erreurs
- `scripts/Audit-ESUP.ps1` : détection de brute-force et de password spraying, rapport HTML
- `scripts/Export-Livrables.ps1` : export de l'inventaire (OU, utilisateurs, GPO, droits, réplication)
- `exemples/` : CSV d'exemple (mots de passe à définir) et rapport d'audit généré
- `annexes/prompts-ia.md` : prompts IA utilisés pour générer les scripts

## Utilisation
1. Adapter le domaine et les chemins dans les paramètres des scripts.
2. Renseigner les mots de passe dans le CSV : ne jamais les publier.
3. Lancer les scripts en PowerShell administrateur sur un contrôleur de domaine.

Environnement de test uniquement : les comptes et les noms sont fictifs.
