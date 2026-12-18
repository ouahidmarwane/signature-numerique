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
| `.exe`, `.dll`, `.msi`, `.ps1`, `.vbs`… | Authenticode, intégrée | Windows : Propriétés › Signatures numériques |
| tout autre fichier (`.txt`, `.docx`…) | CMS / PKCS#7 détachée (`.p7s`) | à joindre au fichier ; lisible par OpenSSL, etc. |

Un fichier texte n'a aucun endroit où ranger une signature, d'où le `.p7s` à côté.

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
  (`…-signe.pdf`) ; pour les autres, le document d'origine, inchangé. Toute modification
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

**Autorité de certification et révocation.** Pour chaque signature, la chaîne de
certificats est reconstruite jusqu'à une autorité racine (CA) du magasin Windows, en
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

**Confiance.** Un certificat auto-signé est inconnu de Windows : ses signatures sont
mathématiquement valides mais « non approuvées ». Le bouton **Faire confiance** (étape Clés)
l'ajoute aux certificats de confiance du compte Windows (Windows demande confirmation) ;
**Retirer** l'enlève. Le certificat est limité à la signature (pas d'autorité de
certification, pas d'authentification de serveur). Acrobat Reader utilise son propre
magasin de confiance : il faut l'y ajouter à part, ou activer l'intégration Windows dans
ses préférences. Le document est présenté comme une feuille
éclairée par une lampe qui suit la souris ; l'empreinte SHA-256 s'affiche en grille de
64 caractères, un sceau se pose à la signature, et à la vérification les caractères qui
diffèrent sont surlignés en rouge avec un tampon « Modifié ». Le serveur n'écoute que
sur 127.0.0.1 : fichiers et clés ne quittent pas l'ordinateur.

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
                                certificat X.509, signatures PDF / Authenticode / .p7s, analyse
signature_tool/revocation.py    chaîne de certification, OCSP, CRL
signature_tool/rsa_manuel.py    RSA pédagogique from scratch
main.py                         ligne de commande
gui.py                          interface graphique Tkinter
web_server.py                   serveur local + API JSON de l'interface web
web/                            interface web (index.html, styles.css, app.js)
tests/test_signature.py         tests unitaires
```
