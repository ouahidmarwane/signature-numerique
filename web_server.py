"""
Serveur local de l'interface web.

Lancement :
    python web_server.py              (ouvre le navigateur sur http://127.0.0.1:8765)
    python web_server.py --port 9000 --no-browser

Le serveur n'écoute que sur 127.0.0.1 : les fichiers et les clés ne quittent
jamais l'ordinateur. Il n'utilise que la bibliothèque standard + `cryptography`.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import threading
import webbrowser
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from signature_tool import crypto_core as cc

RACINE_WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
TAILLE_MAX_REQUETE = 72 * 1024 * 1024  # 48 Mo de fichier une fois encodé en base64
TAILLES_CLE = (2048, 3072, 4096)


class ErreurAPI(Exception):
    def __init__(self, message: str, statut: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.statut = statut


# ---------------------------------------------------------------------------
# Aides
# ---------------------------------------------------------------------------
def _requis(corps: dict, champ: str):
    valeur = corps.get(champ)
    if valeur in (None, ""):
        raise ErreurAPI(f"Champ manquant : {champ}")
    return valeur


def _depuis_b64(valeur: str, champ: str) -> bytes:
    try:
        return base64.b64decode(valeur, validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise ErreurAPI(f"Le champ « {champ} » est mal encodé.") from None


def _cle_privee(pem: str, mdp: str | None):
    donnees = pem.encode()
    try:
        return cc.cle_privee_depuis_pem(donnees, mdp or None)
    except TypeError:
        if mdp:  # mot de passe donné pour une clé non chiffrée
            return cc.cle_privee_depuis_pem(donnees, None)
        raise ErreurAPI("Cette clé privée est protégée : saisissez son mot de passe.") from None
    except ValueError:
        raise ErreurAPI("Clé privée illisible ou mot de passe incorrect.") from None


def _cle_publique(pem: str):
    try:
        return cc.cle_publique_depuis_pem(pem.encode())
    except ValueError:
        raise ErreurAPI("Clé publique illisible.") from None


def _description_cle(cle_publique) -> dict:
    return {
        "empreinte": cc.empreinte_cle_publique(cle_publique),
        "taille": cle_publique.key_size,
        "exposant": cle_publique.public_numbers().e,
        "cle_publique": cc.cle_publique_en_pem(cle_publique).decode(),
    }


# ---------------------------------------------------------------------------
# Routes de l'API
# ---------------------------------------------------------------------------
def api_keygen(corps: dict) -> dict:
    try:
        taille = int(corps.get("taille", 2048))
    except (TypeError, ValueError):
        raise ErreurAPI("Taille de clé invalide.") from None
    if taille not in TAILLES_CLE:
        raise ErreurAPI("Taille de clé non supportée (2048, 3072 ou 4096).")
    mdp = corps.get("mdp") or None
    cle = cc.generer_cles(taille)
    prive, _ = cc.cles_en_pem(cle, mdp)
    return {
        **_description_cle(cle.public_key()),
        "cle_privee": prive.decode(),
        "chiffree": bool(mdp),
    }


def api_inspect_key(corps: dict) -> dict:
    """Lit une clé PEM importée. Une clé privée donne aussi sa clé publique."""
    pem = str(_requis(corps, "pem"))
    if "PRIVATE KEY" in pem:
        mdp = corps.get("mdp") or None
        cle = _cle_privee(pem, mdp)
        chiffree = "ENCRYPTED" in pem
        return {
            **_description_cle(cle.public_key()),
            "type": "privee",
            "cle_privee": pem,
            "chiffree": chiffree,
        }
    if "PUBLIC KEY" in pem:
        return {**_description_cle(_cle_publique(pem)), "type": "publique", "chiffree": False}
    raise ErreurAPI("Ce fichier ne contient pas de clé PEM.")


def api_sign(corps: dict) -> dict:
    donnees = _depuis_b64(_requis(corps, "fichier"), "fichier")
    cle = _cle_privee(str(_requis(corps, "cle_privee")), corps.get("mdp"))
    infos = cc.signer_donnees(
        donnees,
        str(corps.get("nom") or "document"),
        cle,
        str(corps.get("signataire") or ""),
    )
    return {"signature": infos}


def api_verify(corps: dict) -> dict:
    donnees = _depuis_b64(_requis(corps, "fichier"), "fichier")
    infos = _requis(corps, "signature")
    if isinstance(infos, str):
        try:
            infos = json.loads(infos)
        except json.JSONDecodeError:
            raise ErreurAPI("Fichier de signature illisible (JSON invalide).") from None
    cle = _cle_publique(str(_requis(corps, "cle_publique")))
    try:
        res = cc.verifier_donnees(donnees, infos, cle)
    except ValueError as e:
        raise ErreurAPI(str(e)) from None
    return {
        "valide": res.valide,
        "message": res.message,
        "fichier_modifie": res.fichier_modifie,
        "sha256_actuel": res.sha256_actuel,
        "sha256_signe": res.sha256_signe,
        "cle_concorde": res.infos.get("cle_publique_sha256") == cc.empreinte_cle_publique(cle),
    }


ROUTES = {
    "/api/keygen": api_keygen,
    "/api/inspect-key": api_inspect_key,
    "/api/sign": api_sign,
    "/api/verify": api_verify,
}


# ---------------------------------------------------------------------------
# Serveur HTTP
# ---------------------------------------------------------------------------
class Gestionnaire(SimpleHTTPRequestHandler):
    # Windows associe parfois .js à text/plain dans le registre : on force les types.
    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".html": "text/html; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".svg": "image/svg+xml",
    }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=RACINE_WEB, **kwargs)

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def do_POST(self) -> None:  # noqa: N802 (nom imposé par http.server)
        route = ROUTES.get(self.path)
        if route is None:
            self._json({"erreur": "Route inconnue."}, 404)
            return
        try:
            longueur = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            longueur = -1
        if longueur < 0 or longueur > TAILLE_MAX_REQUETE:
            self.close_connection = True
            self._json({"erreur": "Fichier trop volumineux (48 Mo maximum)."}, 413)
            return
        try:
            corps = json.loads(self.rfile.read(longueur) or b"{}")
            if not isinstance(corps, dict):
                raise ErreurAPI("Requête invalide.")
            self._json(route(corps))
        except ErreurAPI as e:
            self._json({"erreur": e.message}, e.statut)
        except json.JSONDecodeError:
            self._json({"erreur": "Requête JSON invalide."}, 400)
        except Exception as e:  # noqa: BLE001
            self._json({"erreur": f"Erreur interne : {e}"}, 500)

    def _json(self, objet: dict, statut: int = 200) -> None:
        donnees = json.dumps(objet, ensure_ascii=False).encode("utf-8")
        self.send_response(statut)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(donnees)))
        self.end_headers()
        self.wfile.write(donnees)


def lancer(port: int = 8765, ouvrir_navigateur: bool = True) -> None:
    serveur = ThreadingHTTPServer(("127.0.0.1", port), Gestionnaire)
    url = f"http://127.0.0.1:{port}/"
    print(f"Interface disponible sur {url}  (Ctrl+C pour arrêter)")
    if ouvrir_navigateur:
        threading.Timer(0.6, webbrowser.open, args=(url,)).start()
    try:
        serveur.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du serveur.")
    finally:
        serveur.server_close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Interface web de signature numérique")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--no-browser", action="store_true", help="Ne pas ouvrir le navigateur")
    a = p.parse_args()
    lancer(a.port, not a.no_browser)
