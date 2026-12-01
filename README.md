# Korneev IDS

Moniteur de securite local pour Windows, en C. Il surveille les processus, les connexions TCP, les journaux d'evenements Windows et l'etat du systeme, puis signale ce qui merite une verification.

Korneev IDS est un outil de **detection non destructive** : il ne tue aucun processus, ne bloque aucune connexion et ne modifie pas le systeme. Il observe, journalise et alerte.

## Fonctionnalites

### Processus
- Detection d'outils offensifs ou a double usage connus par leur nom (mimikatz, lazagne, rubeus, nanodump, psexec, procdump, netcat...).
- Verification du chemin des binaires systeme (lsass, csrss, winlogon, services, smss, wininit, svchost, taskhostw, explorer) : un binaire systeme lance hors de son dossier attendu declenche une alerte CRITIQUE.
- Detection des instances multiples de processus qui doivent etre uniques (lsass, services, wininit, lsaiso).
- Detection des noms qui imitent un binaire systeme (par exemple `scvhost.exe` ou `lsas.exe`).
- Comptage des nouveaux processus d'un scan a l'autre.

### Reseau
- Inventaire des connexions TCP IPv4 et IPv6 (etablies, en ecoute).
- Alerte sur les ports souvent associes a des outils malveillants : 1337, 4444, 5555, 6666, 6667, 12345, 31337, 54321.
- Liste blanche de processus courants pour limiter les faux positifs.

### Journaux d'evenements Windows
- **Security** : journal efface (1102), echecs de connexion (4625), service installe (4697), tache planifiee creee (4698), politique d'audit modifiee (4719), creation, suppression ou verrouillage de compte, ajout a un groupe de securite.
- **System** : journal efface (104), arret inattendu (41, 6008), nouveau service installe (7045), service plante (7034), type de demarrage modifie (7040).
- **Application** : plantages d'applications, installations et desinstallations MSI.
- Detection de force brute : 10 echecs de connexion ou plus en un seul scan.
- Au demarrage, l'historique n'est pas rejoue : seuls les nouveaux evenements sont analyses.

### Systeme
- Memoire utilisee a 95 % ou plus.
- Disque systeme rempli a 98 % ou plus.
- Service Windows Defender arrete.

## Niveaux de gravite

| Niveau   | Signification                                         | Affichage                      |
|----------|-------------------------------------------------------|--------------------------------|
| INFO     | Information, ecrite uniquement dans le journal        | Fichier seulement              |
| FAIBLE   | Indicateur faible, souvent legitime                   | Tableau de bord                |
| MOYEN    | Merite une verification                               | Tableau de bord                |
| ELEVE    | Comportement suspect probable                         | Tableau de bord                |
| CRITIQUE | Forte suspicion (binaire systeme usurpe)              | Tableau de bord + fenetre popup |

Une meme alerte n'est pas repetee en boucle : les alertes ponctuelles ne sortent qu'une fois, et les alertes d'etat (memoire, disque, Defender, force brute) sont repetees au plus toutes les 10 a 60 minutes.

## Compilation

Prerequis : GCC MinGW-w64 (par exemple WinLibs) ou Microsoft Visual C++.

### MinGW depuis cmd.exe

```cmd
gcc -O2 -Wall -Wextra -Wno-format-truncation -D_FORTIFY_SOURCE=2 -fstack-protector-strong -static -Wl,--dynamicbase,--nxcompat,--high-entropy-va -o korneev_ids.exe korneev_ids.c -lws2_32 -ladvapi32 -lshell32 -luser32 -lssp
```

### MinGW depuis PowerShell

PowerShell interprete les virgules : l'option de l'editeur de liens doit etre entre apostrophes.

```powershell
gcc -O2 -Wall -Wextra -Wno-format-truncation -D_FORTIFY_SOURCE=2 -fstack-protector-strong -static '-Wl,--dynamicbase,--nxcompat,--high-entropy-va' -o korneev_ids.exe korneev_ids.c -lws2_32 -ladvapi32 -lshell32 -luser32 -lssp
```

### Visual C++

```cmd
cl /W4 /O2 /GS /guard:cf korneev_ids.c /link /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA
```

## Utilisation

Lancer `korneev_ids.exe` dans une console. Un scan complet est effectue toutes les 10 secondes.

| Touche   | Action                                   |
|----------|------------------------------------------|
| R ou 1   | Lancer un scan immediat                  |
| E        | Ouvrir l'Observateur d'evenements        |
| L        | Ouvrir le journal d'alertes              |
| Q        | Quitter (Ctrl+C fonctionne aussi)        |

### Droits administrateur ou standard

| Fonction                           | Standard              | Administrateur |
|------------------------------------|-----------------------|----------------|
| Journal Security                   | Inaccessible          | Oui            |
| Chemin de tous les processus       | Partiel               | Oui            |
| Journaux System et Application     | Oui                   | Oui            |
| Connexions TCP                     | Oui                   | Oui            |

Pour une surveillance complete, lancer le programme en tant qu'administrateur.

## Journal des alertes

| Mode           | Emplacement                                   |
|----------------|-----------------------------------------------|
| Administrateur | `%ProgramData%\KorneevIDS\alerts.log`         |
| Standard       | `%LOCALAPPDATA%\KorneevIDS\alerts.log`        |

Format d'une ligne :

```
[2026-12-01 13:15:42] [FAIBLE] Connexion TCP sur port surveille (ecoute) | ... 
```

Au-dela de 5 Mo, le fichier est renomme en `alerts.log.1` et un nouveau fichier est cree.

Si le dossier `%ProgramData%\KorneevIDS` existe deja mais n'appartient pas a SYSTEM ou au groupe Administrateurs (par exemple s'il a ete cree par une ancienne version lancee sans droits), le programme refuse de l'utiliser et desactive le journal. Il suffit de le supprimer :

```cmd
rmdir /s /q "%ProgramData%\KorneevIDS"
```

## Securite du programme

Le programme est concu pour tourner avec les droits administrateur sans ouvrir de nouvelle faille :

- **Dossier du journal protege** : en mode administrateur, le dossier est cree avec des droits verrouilles (seuls SYSTEM et Administrateurs peuvent y ecrire), ce qui empeche un utilisateur standard d'y placer des liens pour faire ecraser des fichiers systeme.
- **Pas de suivi des liens** : le fichier journal est ouvert sans suivre les liens symboliques ou points de jonction, et il est refuse s'il s'agit d'un lien ou d'un lien physique.
- **Chargement de DLL restreint a System32** : `iphlpapi.dll` est chargee par son chemin complet et tous les chargements suivants sont limites a System32. L'executable compile en statique ne depend que de DLL systeme.
- **Lecture bornee des journaux d'evenements** : la taille des enregistrements et la longueur des noms de source sont verifiees, et le tampon est plafonne a 1 Mo.
- **Nettoyage des messages** : les caracteres de controle sont remplaces avant ecriture, pour empecher l'injection de fausses lignes dans le journal ou la console.
- **Outils systeme lances par chemin complet** : `notepad.exe` et `eventvwr.msc` sont lances depuis System32, jamais depuis le dossier courant.
- **Protections a la compilation** : protection de pile, ASLR 64 bits et DEP.

## Limites

- Les detections par nom de processus ou par port sont des **indicateurs, pas des preuves**. Un programme legitime peut utiliser un port surveille (par exemple un logiciel Razer ecoute sur 127.0.0.1:1337), et un programme malveillant peut changer de nom.
- La liste blanche repose sur le nom du processus, qu'un programme malveillant peut imiter.
- Certains evenements Security (comme 4698) ne sont produits que si la strategie d'audit correspondante est activee dans Windows.
- Le programme n'est pas un antivirus et ne remplace pas Windows Defender ou une solution EDR.

## Personnalisation

Les listes et seuils sont regroupes en haut de `korneev_ids.c` :

| Element                     | Variable ou constante        |
|-----------------------------|------------------------------|
| Intervalle entre deux scans | `SCAN_INTERVAL_MS`           |
| Liste blanche               | `k_allowlist`                |
| Outils detectes             | `k_tools`                    |
| Ports surveilles            | `k_watched_ports`            |
| Binaires systeme verifies   | `k_system_bins`              |
| Evenements surveilles       | `k_rules_security`, `k_rules_system`, `k_rules_application` |
| Seuil de force brute        | `FAILED_LOGON_THRESHOLD`     |
| Taille maximale du journal  | `LOG_MAX_BYTES`              |

## Configuration requise

- Windows 7 SP1 ou plus recent (teste sur Windows 11).
- Architecture x64.
