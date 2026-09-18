# Jormungandr

- **Catégorie :** reverse engineering
- **Difficulté :** medium (1410 pts)
- **Cible :** `10.10.0.60` (jormungandr)
- **Objectif :** récupérer le `user.txt`
- **Flag :** `EPI{********}`

> Challenge en **trois couches** :
> 1. FTP anonyme → un fichier caché `.yggdrasil.cache` (suite de 0 et 1).
> 2. Ce fichier = un **pickle Python encodé en binaire** → contient les identifiants SSH `fenrir`.
> 3. En SSH, un service maison (`mjollnir.pyc`) **volontairement corrompu** cache
>    d'autres identifiants **encodés en gros entiers** (`bytes_to_long`) → shell `jormungandr` → flag.

---

## Résumé de la chaîne d'exploitation

```
nmap 10.10.0.60  →  21/ftp (anonyme) + 22/ssh
  └─> FTP anonyme : poem.txt (indice thématique) + .yggdrasil.cache (fichier caché, 5409 o)
        └─> .yggdrasil.cache = longue suite de 0 et 1  →  découpe en octets (8 bits)
              └─> octets commencent par \x80\x04\x95  →  signature PICKLE (protocole 4)
                    └─> pickletools.dis (inspection SANS exécuter) : liste de tuples (clé, char)
                          └─> clés = ssh_user0..N et ssh_pass0..N, DANS LE DÉSORDRE
                                └─> tri par l'indice numérique + jointure des chars :
                                      ├─> user = "fenrir"
                                      └─> pass = "I_will_kill_odin_during_ragnarok"
                                            └─> ssh fenrir@10.10.0.60
                                                  └─> service TCP local sur le port 7432 (mjollnir.pyc)
                                                        └─> .pyc saboté (magic 55, octets parasites)
                                                              └─> 2 constantes bytes_to_long extraites du hex brut
                                                                    ├─> user = "jormungandr"
                                                                    └─> pass = "Jag_ar_Jormungandr_midgardsormen"
                                                                          └─> nc 7432 + auth → shell → cat user.txt  🏁
```

---

## Techniques utilisées

- Énumération réseau (`nmap`), **FTP anonyme**, fichiers cachés
- Décodage **binaire (bitstring) → octets**
- Analyse de **pickle Python** : inspection sûre avec `pickletools.dis` (sans exécution)
- Reconstruction de données **désordonnées** (tri par indice de clé)
- Analyse de **bytecode Python compilé** (`.pyc`) et de la sérialisation **marshal**
- Reconnaissance d'un `.pyc` **corrompu** (magic altéré, insertions anti-reverse)
- Crypto : `bytes_to_long` / `long_to_bytes` — encodage texte↔entier
- Énumération de ports locaux (`ss -tlnp`)

## Outils utilisés

`nmap`, `ftp`, `python3` (`pickletools`, `pickle`), `ssh`, `ss`/`netstat`, `xxd`, `nc`

---

## 0. Reconnaissance

```bash
nmap -sV 10.10.0.60
```

```
21/tcp open  ftp     vsftpd 3.0.5
| ftp-anon: Anonymous FTP login allowed (FTP code 230)
|_-rw-r--r--    1 0  0  124 poem.txt
22/tcp open  ssh
```

Le **FTP autorise l'anonyme** → première porte d'entrée.

---

## 1. FTP anonyme : récupérer les fichiers

```bash
ftp 10.10.0.60
# Name: anonymous   (mot de passe : vide, entrée)
ftp> ls -la          # révèle un fichier CACHÉ : .yggdrasil.cache
ftp> get poem.txt
ftp> get .yggdrasil.cache
ftp> bye
```

- `poem.txt` = une strophe en **vieux norrois** (thème Fenrir / Ragnarök). Indice
  thématique surtout, pas de secret direct.
- `.yggdrasil.cache` (5409 octets) = **une longue suite de `0` et `1`** :

```bash
cat .yggdrasil.cache
# 100000000000010010010101...  (que du binaire texte)
```

---

## 2. `.yggdrasil.cache` → pickle → identifiants SSH

### a) Binaire → octets

On découpe la suite de bits en **paquets de 8** et on reconstruit les octets :

```python
bits = open('.yggdrasil.cache').read().strip()
b = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))
```

Les tout premiers octets sont `\x80\x04\x95` → **signature d'un pickle Python (protocole 4)**.
Quelqu'un a sérialisé un objet Python, puis converti chaque octet en binaire texte.

### b) Inspecter le pickle SANS l'exécuter (important !)

⚠️ Un `pickle.loads` sur un fichier inconnu peut **exécuter du code arbitraire**. On
regarde d'abord son contenu avec `pickletools.dis`, qui **désassemble sans exécuter** :

```python
# solve.py
import pickletools
bits = open('.yggdrasil.cache').read().strip()
b = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))
pickletools.dis(b)
```

```bash
python3 solve.py
```

Sortie : une **liste de tuples `(clé, caractère)`**, du genre :

```
SHORT_BINUNICODE 'ssh_pass0'   SHORT_BINUNICODE 'I'   TUPLE2
SHORT_BINUNICODE 'ssh_user0'   SHORT_BINUNICODE 'f'   TUPLE2
SHORT_BINUNICODE 'ssh_pass1'   SHORT_BINUNICODE '_'   TUPLE2
SHORT_BINUNICODE 'ssh_pass21'  SHORT_BINUNICODE 'n'   TUPLE2
...   (tout est MÉLANGÉ)
```

### c) Reconstruire user + pass (tri par indice)

Chaque caractère est étiqueté `ssh_userN` / `ssh_passN` mais **dans le désordre**. Il
faut trier par le numéro `N` et joindre les caractères :

```python
import pickle
data = dict(pickle.load(open('yggdrasil.pkl','rb')))   # {'ssh_user0':'f', 'ssh_pass0':'I', ...}

user = ''.join(data[f'ssh_user{i}'] for i in range(len([k for k in data if k.startswith('ssh_user')])))
pwd  = ''.join(data[f'ssh_pass{i}'] for i in range(len([k for k in data if k.startswith('ssh_pass')])))
print(user, pwd)
```

Résultat :

```
user = fenrir
pass = I_will_kill_odin_during_ragnarok
```

> (Pour l'étape (c) on fait bien un `pickle.load` cette fois, car `pickletools.dis`
> a confirmé qu'il n'y a que des données — aucun opcode d'exécution.)

### d) Connexion SSH

```bash
ssh fenrir@10.10.0.60
# password: I_will_kill_odin_during_ragnarok
```

---

## 3. En tant que fenrir : le service `mjollnir`

Une fois connecté, on liste les ports en écoute :

```bash
ss -tlnp
```

```
LISTEN 0 5   0.0.0.0:7432   0.0.0.0:*      ← service maison (mjollnir)
LISTEN 0 128 0.0.0.0:22     (SSH)
LISTEN 0 32  0.0.0.0:21     (FTP)
```

Le port **7432** est un serveur maison. Son code, `mjollnir.pyc`, se trouve sur la
machine (home de fenrir). En s'y connectant on tombe sur un portail :

```
Username:
Password:
```

Le `.pyc` est le fichier à reverser pour trouver ces identifiants.

---

## 4. Le `.pyc` est volontairement saboté

Un `.pyc` = **16 octets d'en-tête** (magic = version Python + date/taille) puis les
**données marshal** (le programme sérialisé). Python 3.13 → magic attendu `f3 0d 0d 0a`.

Ici, dump hex : magic = `55 0d 0d 0a` → **corrompu**. En plus, des octets parasites
`XX 00 00 00` ont été **insérés** avant plusieurs champs et des bits `FLAG_REF` effacés.

→ `marshal.loads` échoue (`bad argument to internal function`) et les décompilateurs
(`pycdc`, `decompyle3`) plantent. C'est de l'**anti-reversing** volontaire.

> Réparer juste le magic **ne suffit pas** sur ce fichier (il y a aussi les insertions
> et les bits REF). Inutile de tout réparer — voir étape 5.

---

## 5. Le déclic : les identifiants sont des entiers encodés

Le serveur ne compare pas des chaînes. Il utilise `bytes_to_long` (`Crypto.Util.number`)
qui transforme un texte en **un seul grand entier** :

```
"AB"  →  octets 0x41 0x42  →  nombre 0x4142 = 16706
```

Le check ressemble à :

```python
if bytes_to_long(username) == 128672430374905338731062386 and \
   bytes_to_long(password) == 33643248411776211125062560554130339746417025421355137140099645078910060553582:
    print("Successfully logged in!")
```

Ces deux nombres sont **écrits en dur** dans le `.pyc` (constantes marshal de type
`'l'` = long, code `0x6c`). La corruption touchait le *bytecode*, **pas les
constantes** → elles restent lisibles dans les octets bruts.

### Repérer les longs dans le fichier

```bash
xxd -s 0x110 -l 60 mjollnir.pyc
```

Motif à chercher : `6c` (type long) suivi de `XX 00 00 00` (nombre de blocs) :

| Offset | Octets | Signification |
|---|---|---|
| `0x111` | `6c 06 00 00 00` | long de **6 blocs** → username |
| `0x122` | `6c 11 00 00 00` | long de **17 blocs** (0x11) → password |

### Décoder (script)

Un long marshal = des **blocs de 15 bits**, chacun sur 2 octets little-endian ；
`valeur = Σ bloc[i] × 2^(15·i)`. Puis `long_to_bytes` (inverse de `bytes_to_long`) :

```python
d = open('mjollnir.pyc', 'rb').read()
for off in (0x111, 0x122):                       # positions des deux 'l'
    n = int.from_bytes(d[off+1:off+5], 'little', signed=True)   # nb de blocs
    v = sum(int.from_bytes(d[off+5+2*i:off+7+2*i], 'little') << (15*i) for i in range(abs(n)))
    print(v, '->', v.to_bytes((v.bit_length()+7)//8, 'big'))
```

Sortie :

```
128672430374905338731062386                                                       -> b'jormungandr'
33643248411776211125062560554130339746417025421355137140099645078910060553582    -> b'Jag_ar_Jormungandr_midgardsormen'
```

> `Jag är Jörmungandr, midgårdsormen` = « Je suis Jörmungandr, le serpent de
> Midgard » (thème nordique).

---

## 6. Connexion au service et flag

```bash
nc 10.10.0.60 7432        # ou nc 127.0.0.1 7432 depuis la session SSH fenrir
```

```
Username: jormungandr
Password: Jag_ar_Jormungandr_midgardsormen
Successfully logged in!
C:\User\Jormungandr> id
uid=1001(jormungandr) gid=1001(jormungandr) groups=1001(jormungandr)
```

> Le prompt affiche `C:\User\Jormungandr>` (cosmétique) mais c'est du **Linux** :
> chaque commande tourne dans un `subprocess` **séparé**, donc `cd` n'a aucun effet
> persistant (`cd /home` puis `ls` réaffiche `/`). Donner les chemins **absolus**.

```
C:\User\Jormungandr> cat /home/jormungandr/user.txt
EPI{********}
```

🏁 **Challenge validé.**

---

## Remédiations (bonnes pratiques défensives)

- **Désactiver le FTP anonyme** (ou au minimum n'y exposer aucune donnée sensible).
  Ici il donnait accès à un fichier cachant les identifiants SSH.
- **Ne jamais stocker de secret « encodé » et croire qu'il est protégé** : binaire→pickle
  et `bytes_to_long` sont de simples changements de représentation, réversibles en
  quelques lignes. Ce n'est pas du chiffrement.
- **Se méfier des pickles non fiables** : `pickle.load` peut exécuter du code. Toujours
  inspecter avec `pickletools.dis` avant. Côté défense, ne jamais désérialiser de
  données non authentifiées.
- **L'obfuscation n'est pas de la sécurité** : corrompre un `.pyc` ralentit un analyste
  mais laisse les constantes en clair dans le fichier.
- **Authentification serveur robuste** : hachage salé (bcrypt/argon2), comparaison à
  temps constant, jamais d'égalité sur un secret brut.
- **Ne pas exposer un service maison d'exécution de commandes** (shell distant après
  auth) ; le confiner (chroot/nsjail, liste blanche) et restreindre l'écoute réseau
  (`127.0.0.1` plutôt que `0.0.0.0`).
