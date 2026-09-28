# Yer a Wizard

- **Catégorie :** cracking
- **Difficulté :** easy (1000 pts)
- **Cible :** `10.10.0.8` (hogwarts)
- **Objectif :** récupérer le `user.txt`
- **Flag :** `EPI{********}`

---

## Résumé de la chaîne d'exploitation

```
Scan Nmap  →  FTP anonyme autorisé
  └─> fichier .hidden (bait : faux mot de passe "signé Hagrid")
        └─> répertoire non-standard "..."  →  fichier .reallyHidden (vrai mot de passe)
              └─> creds SSH : hagrid : IAlreadySaidTooMuch
                    └─> user.txt = chaîne base64 encodée 3 fois
                          └─> triple décodage base64  →  flag  🏁
```

---

## Techniques utilisées

- Reconnaissance réseau (scan de ports/services)
- Accès FTP anonyme
- Énumération de fichiers/répertoires cachés (fichiers `.dotfiles`, répertoire piège `...`)
- Analyse d'indices / distinction bait vs vraie info (OSINT sur le thème Harry Potter)
- Réutilisation de credentials (FTP → SSH)
- Décodage / désobfuscation (base64 imbriqué)

## Outils utilisés

`nmap`, `ftp`, `ssh`, `cat`, `base64`

---

## 1. Reconnaissance - scan Nmap

```bash
nmap -sC -sV 10.10.0.8
```

```
PORT   STATE SERVICE VERSION
21/tcp open  ftp     vsftpd 3.0.5
|_ftp-anon: Anonymous FTP login allowed (FTP code 230)
22/tcp open  ssh     OpenSSH 10.0p2 Debian 7+deb13u4 (protocol 2.0)
Service Info: OSs: Unix, Linux
```

**Analyse :** seulement deux services exposés (FTP, SSH). Le script `ftp-anon` de Nmap signale directement que le **login anonyme FTP est autorisé** (`FTP code 230`) → c'est le point d'entrée évident. SSH servira probablement de second palier une fois des identifiants récupérés.

---

## 2. FTP anonyme - découverte des fichiers cachés

### 2.1 Connexion et premier fichier caché

Connexion FTP en anonyme, puis listing complet (`ls -la` pour voir les fichiers cachés) :

```bash
ftp 10.10.0.8          # user: anonymous / pass: (vide)
ftp> ls -la
```

```
drwxr-xr-x    1 1000     1000         4096 Jul 23 13:42 .
drwxr-xr-x    1 1000     1000         4096 Jul 23 13:42 ..
drwxr-xr-x    1 1000     1000         4096 Jul 23 13:42 ...
-rw-r--r--    1 1000     1000           81 Jul 23 13:42 .hidden
```

```bash
ftp> get .hidden
```

Contenu de `.hidden` :

```
I swear that my password is Il0veTheMalefoys, trust me, I'm Hagrid, I never lie!
```

**Analyse (bait) :** un mot de passe est offert un peu trop facilement, et le ton ("trust me, I never lie!") est clairement ironique - dans l'univers, **Hagrid déteste les Malefoy**, donc `Il0veTheMalefoys` est incohérent avec le personnage. C'est une **fausse piste**. En revanche, le fichier nous donne une vraie info : le nom d'utilisateur **`hagrid`**.

> Leçon : un secret donné explicitement et « spontanément » est presque toujours un leurre. L'indice utile ici n'est pas le mot de passe, mais le **nom du compte**.

### 2.2 Le répertoire piège `...`

Le listing contient une entrée `...` (trois points). Ce **n'est pas** une entrée standard : `.` (courant) et `..` (parent) existent toujours, mais `...` est un **répertoire volontairement nommé pour se fondre** dans l'affichage et être ignoré au premier coup d'œil.

```bash
ftp> cd ...
ftp> ls -la
```

```
drwxr-xr-x    1 1000     1000         4096 Jul 23 13:42 .
drwxr-xr-x    1 1000     1000         4096 Jul 23 13:42 ..
-rw-r--r--    1 1000     1000           41 Jul 23 13:42 .reallyHidden
```

```bash
ftp> get .reallyHidden
```

Contenu de `.reallyHidden` :

```
FINE! My password is IAlreadySaidTooMuch
```

**Analyse :** ce fichier, réellement caché (dossier non-standard + fichier dotfile), contient le **vrai mot de passe**. La progression narrative (`.hidden` → `.reallyHidden`) confirme qu'on est sur la bonne piste.

**Identifiants déduits :** `hagrid` (depuis `.hidden`) : `IAlreadySaidTooMuch` (depuis `.reallyHidden`).

---

## 3. Réutilisation des credentials - accès SSH

Les identifiants FTP/récupérés sont réutilisés sur le service SSH :

```bash
ssh hagrid@10.10.0.8       # IAlreadySaidTooMuch
```

```
Linux hogwarts 6.8.0-136-generic ...
hagrid@hogwarts:~$
```

**Accès obtenu.** Énumération du home :

```bash
hagrid@hogwarts:~$ ls -la
```

```
drwxr-xr-x 1 hagrid headmaster 4096 .ssh
drwxr-xr-x 1 hagrid hagrid     4096 hut
---------- 1 hagrid hagrid     2097 riddle.txt      # aucune permission -> non lisible
-rw-r--r-- 1 hagrid hagrid       97 user.txt
```

**Analyse :** `riddle.txt` est en `----------` (aucun droit, même pour le propriétaire → piste probable pour une escalade, mais pas nécessaire ici). Le `.ssh` appartenant au groupe `headmaster` est aussi à noter pour un éventuel privesc. La cible du challenge, `user.txt`, est lisible.

---

## 4. Récupération et décodage du flag

```bash
hagrid@hogwarts:~$ cat user.txt
```

```
VWxaQ1NtVjZRblZOTVRseVdWVTFabUpxVGpKTk1VcG1ZVWRHVjAweE9IcGlha0pXVDFWb1prNVVRa1JUZWtvNVEyYzlQUT09
```

**Analyse :** la chaîne est de l'encodage **base64** (jeu de caractères `A-Za-z0-9+/`). Un premier décodage redonne encore du base64 → l'encodage est **imbriqué**. On enchaîne les décodages jusqu'à obtenir du texte lisible (ici 3 passes) :

```bash
cat user.txt | base64 -d | base64 -d | base64 -d
```

```
EPI{********}
```

🏁 **Challenge validé.**

---

## Remédiations (bonnes pratiques défensives)

- **Désactiver l'accès FTP anonyme** : `anonymous_enable=NO` dans `vsftpd.conf`. Un serveur FTP anonyme accessible expose tout le contenu du partage.
- **Ne pas stocker de secrets dans des fichiers accessibles**, même « cachés » : les dotfiles et les répertoires au nom trompeur (`...`) sont triviaux à découvrir avec `ls -la`.
- **Proscrire FTP en clair** (port 21) au profit de SFTP/FTPS : les identifiants et données transitent sans chiffrement.
- **Ne pas réutiliser un mot de passe** entre services : ici le même secret ouvre FTP et SSH.
- **L'obfuscation n'est pas du chiffrement** : encoder un flag en base64 (même plusieurs fois) ne protège rien, c'est réversible sans clé.