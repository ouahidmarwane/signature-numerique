# Sujet 6 — Signature numérique de documents (SHA-256 + RSA)

Outil pour **signer** un fichier et **vérifier** son intégrité et son authenticité.

## Principe

```
SIGNATURE (expéditeur)                    VÉRIFICATION (destinataire)
document ──SHA-256──► empreinte H         document reçu ──SHA-256──► H'
H ──RSA (clé PRIVÉE)──► signature S       S ──RSA (clé PUBLIQUE)──► valide si S correspond à H'
```

- **SHA-256** : fonction de hachage, produit une empreinte de 256 bits. Le moindre
  changement dans le fichier change complètement l'empreinte → **intégrité**.
- **RSA** : seule la clé privée peut produire la signature, n'importe qui peut la
  vérifier avec la clé publique → **authenticité** et **non-répudiation**.
- Schéma utilisé : **RSA-PSS** (padding probabiliste recommandé, PKCS#1 v2.1),
  clés de 2048 à 4096 bits, exposant public e = 65537.
- La clé privée peut être chiffrée par mot de passe (PEM PKCS#8).

## Installation

```bash
pip install -r requirements.txt
```

## Utilisation

### Interface web (recommandée)
```bash
python web_server.py
```
Ouvre `http://127.0.0.1:8765` dans le navigateur. Trois étapes : **Clés** → **Signer** →
**Vérifier** (raccourcis clavier 1, 2, 3).

L'interface web produit de **vraies signatures**, reconnues par d'autres logiciels, grâce à
un certificat X.509 (auto-signé, au nom du titulaire, exportable en `.pfx` et `.cer`) :

| Fichier signé | Signature | Où la voir |
|---|---|---|
| PDF | PAdES, intégrée au PDF | panneau « Signatures » d'Acrobat Reader / Edge |
| `.exe`, `.dll`, `.sys`… (exécutables) | Authenticode, intégrée — aussi sur la version hébergée | Windows : Propriétés › Signatures numériques |
| `.msi`, `.ps1`, `.vbs`… (installeurs, scripts) | Authenticode, intégrée (version Windows locale) | Windows : Propriétés › Signatures numériques |
| Word, Excel, PowerPoint (`.docx`, `.xlsx`, `.pptx`…) | XML-DSig intégrée au paquet (`_xmlsignatures/`) | Office : Fichier › Informations › Afficher les signatures |
| tout autre fichier (`.txt`, images…) | CMS / PKCS#7 enveloppante (`.p7m`) | un seul fichier qui contient le document **et** sa signature ; lisible par OpenSSL (`openssl cms -verify`) |

Un fichier texte n'a aucun endroit où ranger une signature : le `.p7m` l'enveloppe avec
elle. **Vérifier** et **Inspecter** contrôlent un `.p7m` et proposent d'en extraire le
document d'origine. Les anciennes signatures détachées (`.p7s`) restent vérifiables.

Office n'affiche la signature comme « valide » que si la racine de l'autorité de la
plateforme (`/api/autorite.cer`) est installée dans les autorités racines de confiance
du PC ; sinon il la montre comme signature dont le certificat n'est pas approuvé.

**Onglet « Signatures numériques » de Windows pour TOUS les fichiers (PDF, Word…).**
Windows ne lit une signature *intégrée* que dans les formats qu'il connaît (exécutables,
scripts, MSI…) : pour un PDF ou un `.docx`, la liste « Signatures incorporées » reste vide
quoi qu'on écrive dans le fichier. En revanche, la liste **« Signatures de catalogue »**
fonctionne pour n'importe quel fichier : un catalogue (`.cat`) est une liste signée
d'empreintes SHA-256, et Windows affiche le signataire de tout catalogue installé qui
contient l'empreinte du fichier.

À chaque signature d'un PDF ou d'un fichier « autre », l'outil produit donc aussi un
catalogue signé par votre certificat (`SignatureNumerique_<empreinte>.cat`). Le bouton
**Afficher dans Windows** l'installe (demande d'autorisation administrateur). Ensuite :
clic droit sur le fichier › Propriétés › Signatures numériques › Signatures de catalogue.

- Le catalogue couvre le fichier **exact** : pour un PDF, le PDF signé téléchargé
  (`…-signe.pdf`) ; pour les autres, le document d'origine. Toute modification
  fait disparaître la signature de l'onglet.
- L'installation ne vaut que pour **ce PC** : un destinataire doit installer le `.cat`
  chez lui (`python main.py windows …` ou bouton `.cat`, puis installation).
- Ligne de commande :
  ```bash
  python main.py windows document.docx --cle moi.pfx --mdp secret
  python main.py windows-retirer SignatureNumerique_<empreinte>.cat
  ```

**Vérifier** accepte n'importe quel fichier reçu : ses signatures intégrées sont lues et
contrôlées (signataire, date, intégrité, confiance), ou celles du `.p7s` / `.sig` fourni.

**Inspecter** (4e étape) affiche le détail de toutes les signatures d'un document reçu :
signataire, date, motif, algorithme, émetteur, validité et numéro de série du certificat,
chaîne de certification, et statut (intégrité, autorité, révocation OCSP/CRL). Elle lit
les signatures intégrées des PDF, des exécutables (Windows) et des documents **Word,
Excel et PowerPoint** (`.docx`, `.xlsx`, `.pptx`… : XML-DSig dans `_xmlsignatures/`,
contrôlé partie par partie). Pour un fichier signé à part, on dépose le fichier et son
`.p7s` / `.sig` ensemble.

**Autorité de certification et révocation.** Pour chaque signature, la chaîne de
certificats est reconstruite jusqu'à une autorité racine (CA) reconnue : autorité de la
plateforme, magasin Windows (ou bundle du système sur un serveur Linux), en
téléchargeant si besoin les autorités intermédiaires (extension *Authority Information
Access*). Chaque certificat de la chaîne est ensuite contrôlé en ligne :
**OCSP** d'abord (réponse signée par l'autorité, vérifiée), puis la **CRL** (liste de
révocation signée) si OCSP ne répond pas. Résultat affiché :

| État | Signification |
|---|---|
| Valide | aucun certificat de la chaîne n'est révoqué (source : OCSP ou CRL) |
| Révoqué | date et raison (clé compromise, certificat remplacé…) ; la signature est rejetée |
| Inconnu | pas de réponse fiable : hors ligne, pas d'URL OCSP/CRL, réponse invalide ou périmée |
| Sans objet | certificat auto-signé : aucune autorité ne peut le révoquer |

Les adresses OCSP/CRL viennent du fichier reçu : seules les adresses Internet en http(s)
sont contactées, jamais le réseau local.

**Confiance : l'autorité de la plateforme.** On n'approuve plus chaque certificat un par
un (l'ancien bouton « Faire confiance » ajoutait n'importe quel certificat auto-signé au
magasin Windows, et ne pouvait pas fonctionner une fois le site hébergé). La plateforme a
désormais **une** autorité de certification :

- à l'étape Clés, le certificat du titulaire est **émis et signé par l'autorité** ; une clé
  importée avec un certificat auto-signé peut être **certifiée** (bouton « Faire
  certifier », qui exige la clé privée : on ne certifie pas la clé de quelqu'un d'autre) ;
- à la vérification, une signature est « approuvée » si sa chaîne remonte à l'autorité,
  sans rien installer ; un certificat auto-signé reste « non approuvé » ;
- l'autorité tient une **liste de révocation** (CRL signée, publiée sur
  `/api/autorite.crl` et référencée dans chaque certificat) : un certificat révoqué fait
  passer toutes ses signatures à « Révoqué » et ne peut plus signer. Le titulaire révoque
  lui-même son certificat (bouton « Révoquer » de l'étape Clés, qui exige sa clé privée :
  personne ne peut révoquer le certificat d'un autre). La liste des certificats révoqués
  s'affiche dans le Trousseau. En local, elle est enregistrée dans `autorite/revoques.json` ;
  sur Vercel, dans un stockage **Upstash Redis** (voir « Déploiement ») ;
- pour que Windows et Acrobat reconnaissent aussi les signatures hors de la plateforme,
  l'utilisateur peut installer **une fois** la racine (`/api/autorite.cer`) dans
  « Autorités de certification racines de confiance ». C'est une démarche volontaire,
  à faire seulement s'il fait confiance à la plateforme.

L'autorité ne peut émettre que des certificats de signataire (`pathLen=0`, `CA=false`
pour les titulaires, pas d'authentification de serveur). Limite : la plateforme ne
vérifie pas l'identité réelle, le nom du certificat est celui déclaré par le titulaire.

Le document est présenté comme une feuille
éclairée par une lampe qui suit la souris ; l'empreinte SHA-256 s'affiche en grille de
64 caractères, un sceau se pose à la signature, et à la vérification les caractères qui
diffèrent sont surlignés en rouge avec un tampon « Modifié ». Le serveur n'écoute que
sur 127.0.0.1 : fichiers et clés ne quittent pas l'ordinateur.

### Déploiement (Vercel)
`vercel.json` sert `web/` et route `/api/*` vers `api/index.py`, qui réutilise la logique
de `web_server.py`. Le disque d'une fonction n'est pas persistant : l'autorité est fournie
par variables d'environnement (à définir dans *Settings › Environment Variables*, en
secret) :

```bash
python -m signature_tool.autorite init        # crée l'autorité dans autorite/ et affiche :
#   AUTORITE_CLE=…   AUTORITE_CERT=…
python -m signature_tool.autorite revoquer 1a2b3c cle_compromise
#   affiche AUTORITE_REVOQUES=… à recopier sur Vercel, puis redéployer
```

**Révocation depuis l'application** : le disque de Vercel n'étant pas persistant, ajoutez
un stockage Redis au projet, *Storage › Create › Upstash for Redis* (offre gratuite), puis
*Connect* au projet et redéployez. Vercel crée `KV_REST_API_URL` et `KV_REST_API_TOKEN`
(ou `UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN`), lus automatiquement. Sans ce
stockage, le bouton « Révoquer » explique comment l'activer. `AUTORITE_REVOQUES` reste
possible pour une liste fixe, qui s'ajoute à celle de Redis.

`URL_PUBLIQUE` (facultatif) fixe l'adresse inscrite dans les certificats pour la CRL ;
par défaut, celle de production fournie par Vercel. Sans `AUTORITE_CLE`/`AUTORITE_CERT`,
la création de clé est refusée avec un message explicite. En local, l'autorité est créée
automatiquement dans `autorite/` (exclu de git, à ne jamais publier). Hors Windows, les
exécutables (`.exe`, `.dll`…) reçoivent la même signature Authenticode, produite en
Python (`signature_tool/authenticode.py`) ; scripts et installeurs (`.ps1`, `.msi`…) sont
enveloppés dans un `.p7m` (leur signature intégrée exige Windows), et Vercel limite chaque requête à 4,5 Mo.

### Interface graphique simple (Tkinter)
```bash
python gui.py
```

### Ligne de commande
```bash
python main.py keygen --dossier cles --taille 2048
python main.py sign document.pdf --cle cles/cle_privee.pem --nom "Alice"
python main.py verify document.pdf --cle cles/cle_publique.pem
python main.py hash document.pdf
```

La signature est enregistrée dans `document.pdf.sig` (JSON) : algorithme, SHA-256 du
fichier, nom du signataire, empreinte de la clé publique, date et signature en base64.

### Démonstration RSA « à la main » (pour le rapport)
```bash
python -m signature_tool.rsa_manuel
```
Implémente RSA sans librairie (Miller-Rabin, Euclide étendu, `s = H(m)^d mod n`,
`H(m) = s^e mod n`) pour illustrer les mathématiques. Non sécurisé (pas de padding) :
l'outil réel utilise RSA-PSS.

## Tests
```bash
python -m unittest discover -s tests -v
```
Couvrent : catalogues Windows (empreinte du fichier, signataire), vecteur de test SHA-256, signature valide, fichier modifié, mauvaise clé
publique, signature falsifiée, clé chiffrée par mot de passe, RSA manuel.

## Structure
```
signature_tool/crypto_core.py   hachage, clés, signature, vérification
signature_tool/signatures_integrees.py
                                certificat X.509, signatures PDF / Authenticode / .p7m, analyse
signature_tool/revocation.py    chaîne de certification, OCSP, CRL
signature_tool/authenticode.py  Authenticode des exécutables sans Windows (signature, vérification)
signature_tool/office.py        signatures intégrées Word / Excel / PowerPoint (XML-DSig)
signature_tool/autorite.py      autorité de certification de la plateforme, CRL, révocation
signature_tool/rsa_manuel.py    RSA pédagogique from scratch
main.py                         ligne de commande
gui.py                          interface graphique Tkinter
web_server.py                   serveur local + API JSON de l'interface web
web/                            interface web (index.html, styles.css, app.js)
api/index.py, vercel.json       version hébergée (fonction Vercel)
tests/test_signature.py         tests unitaires
```
