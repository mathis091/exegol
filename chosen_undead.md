# Chosen Undead

- **Catégorie :** reverse engineering / crypto (collision SHA-1)
- **Difficulté :** hard
- **Cible :** `lordran` - FTP `21`, service d'auth `27777`, web `11337`
- **Objectif :** récupérer le `user.txt`
- **Flag :** `EPI{********}`

> Thème **Dark Souls**. Le flag *« Grossly Incandescent »* est la réplique culte de
> **Solaire d'Astora** (« Praise the Sun! »). La chaîne rejoue le lore : le *Chosen Undead*,
> descendant du *furtive pygmy*, traverse **Anor Londo** (la cité des dieux) jusqu'à **Gwyn**.

---

## Résumé de la chaîne d'exploitation

```
FTP anonyme (21)  →  lore.txt (indice « furtive pygmy ») + .undead (fichier caché = binaire)
  └─> .undead = ELF x86-64 PIE non-strippé, service d'auth du port 27777
        └─> reverse (readelf/objdump/ltrace) : symboles USERNAME, PASSWORD, KEY_, xor, secret
              └─> credentials XOR à clé répétée "DARKSOULS"
                    ├─> USERNAME = chosen_undead
                    └─> PASSWORD = descendant_of_the_furtive_pigmy
                          └─> nc <ip> 27777 + auth  →  révèle une page cachée
                                └─> http://<ip>:11337/anor_londo_city_of_gods.php
                                      └─> puzzle SHA-1 : POST frampt/kaathe, il faut sha1(a)==sha1(b)
                                            ├─> hash magique 0e…  →  rejeté (=== strict)
                                            ├─> sha1(array)=NULL  →  rejeté (md5 aussi égal)
                                            ├─> PDF SHAttered  →  rejeté (différentiel blacklisté)
                                            └─> collision « SHA-1 is a Shambles » (chosen-prefix) → WIN
                                                  └─> 302 → the_age_of_dark_is_upon_us.php
                                                        └─> download gwyn_rsa_kiln_secret_key (clé privée RSA)
                                                              └─> ssh -i gwyn_key gwyn@<ip>  →  user.txt  🏁
```

---

## Techniques utilisées

- Énumération réseau + **FTP anonyme**, fichiers cachés (`ls -la`)
- Reverse d'un **ELF x86-64 PIE non-strippé** (`file`, `readelf -s`, `objdump -s`, `ltrace`)
- Décodage d'un secret **XOR à clé répétée** (« DARKSOULS ») planqué dans `.data`
- Interaction avec un **service TCP d'authentification** maison (`nc`)
- Énumération web / découverte de page cachée post-auth
- **Type juggling PHP** : hash magique `0e…`, `sha1(array)`→`NULL`, distinction `==` / `===`
- **Collisions SHA-1** : SHAttered (identical-prefix) vs **Shambles** (chosen-prefix)
- Contournement d'un **blacklist de différentiel de collision** (SHAttered filtré → Shambles)
- Réutilisation d'une **clé privée RSA (PEM)** exfiltrée → accès SSH

## Outils utilisés

`nmap`, `ftp`, `file`, `readelf`, `objdump`, `ltrace`, `python3`, `nc`, `curl`, `sha1sum`, `md5sum`, `ssh`

---

## 0. Reconnaissance

Trois services exposés : **FTP (21)**, un service d'auth maison sur **27777**, et un **HTTP sur 11337**.

```bash
nmap -sV <ip>
```

Le FTP autorise l'**anonyme** → première porte d'entrée.

---

## 1. FTP anonyme : `lore.txt` + `.undead` (fichier caché)

```bash
ftp <ip>
# Name: anonymous   (mot de passe : vide)
ftp> ls -la          # révèle un fichier CACHÉ : .undead
ftp> get lore.txt
ftp> get .undead
ftp> bye
```

- `lore.txt` = l'intro Dark Souls (*« Age of Ancients »*), mentionne **« the furtive pygmy »**.
  Indice thématique (cohérent avec le chemin `/home/pigmy/` côté serveur) - pas de secret direct.
- `.undead` = un **binaire** (le service d'auth du port 27777, récupéré ici pour être reversé
  hors-ligne).

---

## 2. Reverse de `.undead`

```bash
chmod +x .undead
file .undead
# ELF 64-bit LSB pie executable, x86-64, dynamically linked, not stripped
```

**Non-strippé** = les symboles sont présents. On les liste :

```bash
readelf -s .undead | grep -Ei 'USERNAME|PASSWORD|KEY|xor|secret'
```

```
OBJECT  14  USERNAME     @ 0x40a0
OBJECT  32  PASSWORD     @ 0x40c0
OBJECT      KEY_...
FUNC        xor
FUNC        secret
```

`ltrace` confirme le comportement : le binaire compare l'entrée à un `USERNAME`/`PASSWORD
déchiffrés via une fonction `xor` avec la clé **`DARKSOULS`**, et une fonction `secret` lit
`/home/pigmy/backdoor/secret.txt`.

> **Piège rencontré :** `ltrace` **segfault** (`fread(nil)`) car `/home/pigmy/backdoor/secret.txt`
> n'existe pas en local. Correctif - créer un leurre pour laisser le binaire tourner :
> ```bash
> sudo mkdir -p /home/pigmy/backdoor
> echo "dummy-secret" | sudo tee /home/pigmy/backdoor/secret.txt
> ```

On dump les deux buffers chiffrés de la section `.data` :

```bash
objdump -s -j .data .undead
```

```
USERNAME : 27 29 3d 38 36 21 0a 39 3d 20 24 33 2f
PASSWORD : 20 24 21 28 36 21 31 2d 3d 30 1e 3d 2d 0c 3b 3d 29 0c
           22 34 20 3f 3a 39 30 13 23 2d 26 3f 32 00
KEY      : "DARKSOULS"
```

---

## 3. Déchiffrement XOR (clé répétée « DARKSOULS »)

Le chiffrement est un simple **XOR à clé répétée** : chaque octet du chiffré est XORé avec la
clé `DARKSOULS` qui se répète. Réversible en une ligne :

```python
key = b"DARKSOULS"
user = bytes([0x27,0x29,0x3d,0x38,0x36,0x21,0x0a,0x39,0x3d,0x20,0x24,0x33,0x2f])
pw   = bytes([0x20,0x24,0x21,0x28,0x36,0x21,0x31,0x2d,0x3d,0x30,0x1e,0x3d,0x2d,0x0c,
              0x3b,0x3d,0x29,0x0c,0x22,0x34,0x20,0x3f,0x3a,0x39,0x30,0x13,0x23,0x2d,
              0x26,0x3f,0x32,0x00])
dec = lambda b: bytes(c ^ key[i % len(key)] for i, c in enumerate(b)).rstrip(b"\x00")
print(dec(user).decode())   # chosen_undead
print(dec(pw).decode())     # descendant_of_the_furtive_pigmy
```

**Identifiants du service :**
- `USERNAME = chosen_undead`
- `PASSWORD = descendant_of_the_furtive_pigmy`

---

## 4. Authentification sur le service 27777 → page cachée

```bash
nc <ip> 27777
# Username: chosen_undead
# Password: descendant_of_the_furtive_pigmy
```

Une fois authentifié, le service (la fonction `secret`) **révèle une page web cachée** du
serveur HTTP :

```
http://<ip>:11337/anor_londo_city_of_gods.php
```

---

## 5. Le puzzle SHA-1 (`anor_londo_city_of_gods.php`)

La page présente un formulaire POST avec deux champs, **`frampt`** et **`kaathe`** (les deux
serpents primordiaux de Dark Souls). Objectif déduit de la logique serveur : fournir **deux
entrées différentes ayant le même SHA-1** - une vraie **collision SHA-1** :

| Condition serveur | Message | Interprétation |
|---|---|---|
| `sha1($a) !== sha1($b)` | *« make the sha be 1 »* | il faut `sha1` **égaux** |
| `$a === $b` ou `md5($a) === md5($b)` | *« they are not the same snake »* | entrées **distinctes**, md5 **différents** |
| différentiel **SHAttered** détecté | *« look harder »* | SHAttered est **blacklisté** |
| sinon (collision valide) | **302** | **WIN** |

Le check final est un **`===` strict** (pas de type juggling possible).

**Pistes fermées (pour la trace) :**

- **Hash magique `0e…`** (type juggling `==`) → *« This is not it »*. Le serveur compare en
  **`===`**, l'astuce `"0e1234" == "0e5678"` ne marche pas.
- **`sha1(array)` → `NULL`** (deux tableaux donnent `sha1`=`NULL` égaux) → *« not the same
  snake »* : leur **md5 est aussi égal** (`NULL`), or WIN exige des **md5 différents**.
- **PDF SHAttered** (les deux PDF officiels de shattered.io, même sha1) → *« look harder »*.
  Le serveur **détecte le différentiel de collision de SHAttered** (indépendamment du suffixe
  ajouté ou du hash final) et le rejette.

**La solution : une collision *chosen-prefix* différente - « SHA-1 is a Shambles ».**
Comme SHAttered est blacklisté, on utilise l'autre collision publique connue
(<https://sha-mbles.github.io/>), dont le **différentiel est différent** et passe le filtre.
Ses deux messages partagent le même SHA-1 mais ont des **MD5 différents** :

```bash
sha1sum messageA messageB
# 8ac60ba76f1999a1ab70223f225aefdc78d4ddc0  messageA
# 8ac60ba76f1999a1ab70223f225aefdc78d4ddc0  messageB   ← sha1 identiques
md5sum messageA messageB
# ...différents...                                       ← md5 distincts → "same snake" évité
```

POST gagnant (on envoie le **contenu binaire** des deux fichiers, d'où `--data-urlencode @fichier`) :

```bash
curl -s -L -c jar.txt -b jar.txt \
  "http://<ip>:11337/anor_londo_city_of_gods.php" \
  --data-urlencode 'frampt@messageA' \
  --data-urlencode 'kaathe@messageB'
```

→ **302 redirect** vers `the_age_of_dark_is_upon_us.php`.

---

## 6. Récupération de la clé RSA → SSH

La page `the_age_of_dark_is_upon_us.php` (servie après le WIN) contient un lien de
téléchargement vers **`gwyn_rsa_kiln_secret_key`** - une **clé privée RSA** (Gwyn, *Lord of
Cinder*, gardien du *Kiln of the First Flame*) :

```bash
file gwyn_rsa_kiln_secret_key
# PEM RSA private key   (2048 bits, non chiffrée, ~1675 o)
# -----BEGIN RSA PRIVATE KEY-----
```

Connexion SSH en tant que **`gwyn`** :

```bash
chmod 600 gwyn_rsa_kiln_secret_key
ssh -i gwyn_rsa_kiln_secret_key -o IdentitiesOnly=yes gwyn@<ip>
```

```
gwyn@lordran:~$ cat user.txt
EPI{********}
```

> *« Grossly Incandescent »* → **Solaire d'Astora**, *« Praise the Sun! »* \o/

🏁 **Challenge validé (user).**

---

## Remédiations (bonnes pratiques défensives)

- **Désactiver le FTP anonyme** (ou n'y exposer aucune donnée) : il livrait ici le binaire du
  service d'auth, donc la clé de tout le reste.
- **Ne pas embarquer de secrets dans un binaire** : un simple XOR à clé statique (`DARKSOULS`)
  n'est **pas du chiffrement** - `readelf`/`objdump` + 3 lignes suffisent à le lever.
  L'authentification ne doit jamais reposer sur des identifiants codés en dur récupérables.
- **Ne pas utiliser SHA-1** pour quoi que ce soit de sécuritaire : il est **cassé en pratique**
  (SHAttered 2017, Shambles 2020 = collisions à préfixe choisi réalistes). Utiliser SHA-256/3.
- **Un blacklist de collision est illusoire** : filtrer *un* différentiel connu (SHAttered)
  n'empêche pas *un autre* (Shambles) - la seule remédiation correcte est d'abandonner SHA-1,
  pas de jouer au chat et à la souris avec les collisions publiques.
- **Comparaisons PHP** : toujours `===` (strict) sur des secrets/hashes, et se méfier des
  entrées non scalaires (`sha1(array)`→`NULL`) et des hashs magiques `0e…`.
- **Ne jamais distribuer une clé privée SSH via une page web** : la « découverte » de la page
  ne protège rien. Les clés privées doivent rester hors de tout canal accessible à un attaquant.
