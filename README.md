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
**Vérifier** (raccourcis clavier 1, 2, 3). Le document est présenté comme une feuille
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
Couvrent : vecteur de test SHA-256, signature valide, fichier modifié, mauvaise clé
publique, signature falsifiée, clé chiffrée par mot de passe, RSA manuel.

## Structure
```
signature_tool/crypto_core.py   hachage, clés, signature, vérification
signature_tool/rsa_manuel.py    RSA pédagogique from scratch
main.py                         ligne de commande
gui.py                          interface graphique Tkinter
web_server.py                   serveur local + API JSON de l'interface web
web/                            interface web (index.html, styles.css, app.js)
tests/test_signature.py         tests unitaires
```
