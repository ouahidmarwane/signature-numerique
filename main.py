"""
Interface en ligne de commande.

Exemples :
    python main.py keygen --dossier cles --taille 2048 --mdp secret
    python main.py sign   document.pdf --cle cles/cle_privee.pem --mdp secret --nom "Alice"
    python main.py verify document.pdf --cle cles/cle_publique.pem
    python main.py hash   document.pdf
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
