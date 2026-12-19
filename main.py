"""
Interface en ligne de commande.

Exemples :
    python main.py keygen --dossier cles --taille 2048 --mdp secret
    python main.py sign   document.pdf --cle cles/cle_privee.pem --mdp secret --nom "Alice"
    python main.py verify document.pdf --cle cles/cle_publique.pem
    python main.py hash   document.pdf
    python main.py windows document.docx --cle moi.pfx --mdp secret
          (signature visible dans Propriétés › Signatures numériques de Windows)
    python main.py gui
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from signature_tool import crypto_core as cc


def cmd_keygen(args: argparse.Namespace) -> int:
    mdp = args.mdp
    if mdp is None and not args.sans_mdp:
        mdp = getpass.getpass("Mot de passe pour protéger la clé privée (vide = aucun) : ") or None
    print(f"Génération d'une paire de clés RSA {args.taille} bits...")
    cle = cc.generer_cles(args.taille)
    prive = os.path.join(args.dossier, "cle_privee.pem")
    public = os.path.join(args.dossier, "cle_publique.pem")
    cc.sauvegarder_cles(cle, prive, public, mdp)
    print(f"Clé privée  : {prive} ({'chiffrée' if mdp else 'NON chiffrée'})")
    print(f"Clé publique: {public}")
    print(f"Empreinte   : {cc.empreinte_cle_publique(cle.public_key())}")
    return 0


def _charger_cle_privee(chemin: str, mdp: str | None):
    try:
        try:
            return cc.charger_cle_privee(chemin, mdp)
        except TypeError:
            if mdp:
                # Mot de passe fourni alors que la clé n'est pas chiffrée
                return cc.charger_cle_privee(chemin, None)
            # La clé est chiffrée et aucun mot de passe n'a été donné
            return cc.charger_cle_privee(chemin, getpass.getpass("Mot de passe de la clé privée : "))
    except ValueError:
        raise ValueError(f"Clé privée illisible ou mot de passe incorrect : {chemin}") from None


def _charger_cle_publique(chemin: str):
    try:
        return cc.charger_cle_publique(chemin)
    except ValueError:
        raise ValueError(f"Clé publique illisible : {chemin}") from None


def cmd_sign(args: argparse.Namespace) -> int:
    cle = _charger_cle_privee(args.cle, args.mdp)
    sortie = cc.signer_fichier(args.fichier, cle, args.sortie, args.nom or "")
    print(f"SHA-256   : {cc.sha256_fichier(args.fichier).hex()}")
    print(f"Signature : {sortie}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    cle = _charger_cle_publique(args.cle)
    res = cc.verifier_fichier(args.fichier, cle, args.signature)
    print(res.message)
    for a in res.avertissements:
        print(f"  ATTENTION : {a}")
    print(f"  SHA-256 actuel : {res.sha256_actuel}")
    print(f"  SHA-256 signé  : {res.sha256_signe}")
    if res.infos.get("signataire"):
        print(f"  Signataire     : {res.infos['signataire']}")
    print(f"  Date           : {res.infos.get('date', '?')}")
    return 0 if res.valide else 1


def cmd_windows(args: argparse.Namespace) -> int:
    """Signe le fichier avec un certificat X.509 et installe un catalogue signé :
    Windows affiche alors la signature dans Propriétés › Signatures numériques."""
    from signature_tool import signatures_integrees as si

    if args.cle.lower().endswith((".pfx", ".p12")):
        with open(args.cle, "rb") as f:
            cle, cert = si.charger_pfx(f.read(), args.mdp)
    else:
        cle = _charger_cle_privee(args.cle, args.mdp)
        cert = si.creer_certificat(cle, args.nom or "Signataire")
    with open(args.fichier, "rb") as f:
        donnees = f.read()
    try:
        r = si.signer(donnees, os.path.basename(args.fichier), cle, cert, args.motif or "")
    except si.ErreurSignature as e:
        raise ValueError(str(e)) from None
    dossier = os.path.dirname(os.path.abspath(args.fichier))
    sortie = os.path.join(dossier, r["nom"])
    with open(sortie, "wb") as f:
        f.write(r["contenu"])
    print(f"Format    : {r['format']}")
    print(f"Écrit     : {sortie}")
    if r["type"] == "authenticode":
        print("Signature intégrée : visible dans Propriétés › Signatures numériques.")
        return 0
    couvert = sortie if r["type"] == "pdf" else os.path.abspath(args.fichier)
    cat = os.path.join(dossier, r["nom_catalogue"])
    with open(cat, "wb") as f:
        f.write(r["catalogue"])
    print(f"Catalogue : {cat}")
    if args.sans_installation:
        return 0
    print("Installation du catalogue : acceptez la demande d'autorisation de Windows...")
    try:
        nom = si.installer_catalogue(r["catalogue"])
    except si.ErreurSignature as e:
        raise ValueError(str(e)) from None
    print(f"Installé  : {nom}")
    print(f"Clic droit sur « {couvert} » › Propriétés › Signatures numériques.")
    if not si.est_approuve(cert):
        print("Remarque : certificat auto-signé non approuvé sur ce PC (Windows l'indiquera "
              "dans « Détails »). Voir le bouton « Faire confiance » de l'interface web.")
    return 0


def cmd_windows_retirer(args: argparse.Namespace) -> int:
    from signature_tool import signatures_integrees as si

    try:
        si.retirer_catalogue(args.nom)
    except si.ErreurSignature as e:
        raise ValueError(str(e)) from None
    print(f"Catalogue retiré : {args.nom}")
    return 0


def cmd_hash(args: argparse.Namespace) -> int:
    print(f"{cc.sha256_fichier(args.fichier).hex()}  {args.fichier}")
    return 0


def cmd_gui(_args: argparse.Namespace) -> int:
    from gui import lancer
    lancer()
    return 0


def cmd_web(args: argparse.Namespace) -> int:
    from web_server import lancer
    lancer(args.port, not args.no_browser)
    return 0


def construire_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Signature numérique de documents (SHA-256 + RSA-PSS)")
    sub = p.add_subparsers(dest="commande", required=True)

    k = sub.add_parser("keygen", help="Générer une paire de clés RSA")
    k.add_argument("--dossier", default="cles")
    k.add_argument("--taille", type=int, default=2048, choices=[2048, 3072, 4096])
    k.add_argument("--mdp", help="Mot de passe de la clé privée")
    k.add_argument("--sans-mdp", action="store_true", help="Ne pas chiffrer la clé privée")
    k.set_defaults(func=cmd_keygen)

    s = sub.add_parser("sign", help="Signer un fichier")
    s.add_argument("fichier")
    s.add_argument("--cle", required=True, help="Clé privée PEM")
    s.add_argument("--mdp", help="Mot de passe de la clé privée")
    s.add_argument("--nom", help="Nom du signataire")
    s.add_argument("--sortie", help="Fichier de signature (défaut : <fichier>.sig)")
    s.set_defaults(func=cmd_sign)

    v = sub.add_parser("verify", help="Vérifier un fichier signé")
    v.add_argument("fichier")
    v.add_argument("--cle", required=True, help="Clé publique PEM")
    v.add_argument("--signature", help="Fichier de signature (défaut : <fichier>.sig)")
    v.set_defaults(func=cmd_verify)

    win = sub.add_parser("windows", help="Signer avec certificat X.509 et afficher la signature "
                                         "dans Propriétés › Signatures numériques")
    win.add_argument("fichier")
    win.add_argument("--cle", required=True, help="Clé privée PEM ou fichier .pfx")
    win.add_argument("--mdp", help="Mot de passe de la clé / du .pfx")
    win.add_argument("--nom", help="Titulaire du certificat (clé PEM uniquement)")
    win.add_argument("--motif", help="Motif de la signature (PDF)")
    win.add_argument("--sans-installation", action="store_true",
                     help="Créer le catalogue .cat sans l'installer")
    win.set_defaults(func=cmd_windows)

    wr = sub.add_parser("windows-retirer", help="Désinstaller un catalogue installé par cet outil")
    wr.add_argument("nom", help="Nom du catalogue (SignatureNumerique_....cat)")
    wr.set_defaults(func=cmd_windows_retirer)

    h = sub.add_parser("hash", help="Calculer le SHA-256 d'un fichier")
    h.add_argument("fichier")
    h.set_defaults(func=cmd_hash)

    g = sub.add_parser("gui", help="Lancer l'interface graphique")
    g.set_defaults(func=cmd_gui)

    w = sub.add_parser("web", help="Lancer l'interface web moderne")
    w.add_argument("--port", type=int, default=8765)
    w.add_argument("--no-browser", action="store_true")
    w.set_defaults(func=cmd_web)
    return p


def main(argv: list[str] | None = None) -> int:
    args = construire_parser().parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as e:
        print(f"Erreur : fichier introuvable : {e.filename}", file=sys.stderr)
    except PermissionError as e:
        print(f"Erreur : accès refusé au fichier : {e.filename} "
              "(droits insuffisants, ou fichier ouvert dans un autre programme)", file=sys.stderr)
    except IsADirectoryError as e:
        print(f"Erreur : « {e.filename} » est un dossier, pas un fichier.", file=sys.stderr)
    except OSError as e:
        print(f"Erreur de lecture/écriture : {e.strerror or e} ({e.filename})", file=sys.stderr)
    except ValueError as e:
        print(f"Erreur : {e}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
