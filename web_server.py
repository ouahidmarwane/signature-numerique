"""
Serveur local de l'interface web.

Lancement :
    python web_server.py              (ouvre le navigateur sur http://127.0.0.1:8765)
    python web_server.py --port 9000 --no-browser

Le serveur n'écoute que sur 127.0.0.1 : les fichiers et les clés ne quittent
jamais l'ordinateur. Le même code sert la version hébergée (api/index.py).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import threading
import traceback
import webbrowser
from urllib.parse import urlsplit
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from signature_tool import autorite
from signature_tool import crypto_core as cc
from signature_tool import signatures_integrees as si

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


def _fichier(corps: dict) -> bytes:
    """Contenu du document. Un fichier vide arrive comme "" : ce n'est pas un champ manquant."""
    valeur = corps.get("fichier")
    if valeur is None:
        raise ErreurAPI("Champ manquant : fichier")
    if not isinstance(valeur, str):
        raise ErreurAPI("Le champ « fichier » est mal encodé.")
    return _depuis_b64(valeur, "fichier")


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
def _description_certificat(cert) -> dict:
    return {
        "certificat": si.certificat_en_pem(cert).decode(),
        "cert": si.info_certificat(cert),
        "approuve": si.est_approuve(cert),
        "confiance": si.etat_confiance(cert),
    }


def _certificat(corps: dict, cle_privee=None):
    """Certificat envoyé par l'interface ; vérifie qu'il correspond à la clé privée."""
    pem = corps.get("certificat")
    if not pem:
        return None
    cert = si.certificat_depuis_octets(str(pem).encode())
    if cle_privee is not None and cc.empreinte_cle_publique(cert.public_key()) != \
            cc.empreinte_cle_publique(cle_privee.public_key()):
        raise ErreurAPI("Le certificat ne correspond pas à la clé privée.")
    return cert


def api_keygen(corps: dict) -> dict:
    try:
        taille = int(corps.get("taille", 2048))
    except (TypeError, ValueError):
        raise ErreurAPI("Taille de clé invalide.") from None
    if taille not in TAILLES_CLE:
        raise ErreurAPI("Taille de clé non supportée (2048, 3072 ou 4096).")
    mdp = corps.get("mdp") or None
    nom = str(corps.get("nom") or "").strip()
    if not nom:
        raise ErreurAPI("Indiquez le nom du titulaire : il apparaîtra comme signataire.")
    cle = cc.generer_cles(taille)
    cert = si.creer_certificat(cle, nom, str(corps.get("organisation") or "") or None)
    prive, _ = cc.cles_en_pem(cle, mdp)
    return {
        **_description_cle(cle.public_key()),
        **_description_certificat(cert),
        "cle_privee": prive.decode(),
        "pfx": base64.b64encode(si.exporter_pfx(cle, cert, mdp, nom)).decode(),
        "chiffree": bool(mdp),
    }


def api_inspect_key(corps: dict) -> dict:
    """Lit une clé ou un certificat importé : .pem, .key, .pfx/.p12, .cer/.crt.

    Accepte {"pem": texte} (ancien format) ou {"fichier": base64, "nom": ...}.
    Une clé privée sans certificat en reçoit un, auto-signé, au nom donné.
    """
    mdp = corps.get("mdp") or None
    if corps.get("fichier") is not None:
        donnees = _fichier(corps)
        nom = str(corps.get("nom") or "").lower()
    else:
        donnees = str(_requis(corps, "pem")).encode()
        nom = ""
    if not donnees:
        raise ErreurAPI("Le fichier de clé est vide.")

    est_cert = nom.endswith((".cer", ".crt", ".der"))
    if nom.endswith((".pfx", ".p12")) or (donnees[:1] == b"\x30" and not est_cert):
        try:
            cle, cert = si.charger_pfx(donnees, mdp)
        except si.ErreurSignature as e:
            try:  # un certificat DER sans extension reconnue
                cert = si.certificat_depuis_octets(donnees)
            except si.ErreurSignature:
                raise ErreurAPI(str(e)) from None
            return {**_description_cle(cert.public_key()), **_description_certificat(cert),
                    "type": "publique", "chiffree": False}
        prive, _ = cc.cles_en_pem(cle, mdp)
        return {
            **_description_cle(cle.public_key()), **_description_certificat(cert),
            "type": "privee", "cle_privee": prive.decode(), "chiffree": bool(mdp),
            "pfx": base64.b64encode(donnees).decode(),
        }

    texte = donnees.decode("utf-8", "replace")
    if "PRIVATE KEY" in texte:
        cle = _cle_privee(texte, mdp)
        cert = si.creer_certificat(cle, str(corps.get("titulaire") or "") or "Signataire")
        return {
            **_description_cle(cle.public_key()), **_description_certificat(cert),
            "type": "privee", "cle_privee": texte, "chiffree": "ENCRYPTED" in texte,
            "pfx": base64.b64encode(si.exporter_pfx(cle, cert, mdp)).decode(),
            "certificat_cree": True,
        }
    if "PUBLIC KEY" in texte and "CERTIFICATE" not in texte:
        return {**_description_cle(_cle_publique(texte)), "type": "publique", "chiffree": False}
    try:
        cert = si.certificat_depuis_octets(donnees)
    except si.ErreurSignature:
        raise ErreurAPI("Ce fichier ne contient ni clé ni certificat reconnu.") from None
    return {
        **_description_cle(cert.public_key()), **_description_certificat(cert),
        "type": "publique", "chiffree": False,
    }


def api_sign(corps: dict) -> dict:
    """Signe pour de vrai : PDF et exécutables reçoivent une signature intégrée,
    les autres fichiers une signature CMS détachée (.p7s)."""
    donnees = _fichier(corps)
    if not donnees:
        raise ErreurAPI(cc.MSG_FICHIER_VIDE)
    cle = _cle_privee(str(_requis(corps, "cle_privee")), corps.get("mdp"))
    cert = _certificat(corps, cle) or si.creer_certificat(cle, str(corps.get("signataire") or ""))
    if autorite.est_emis_par_autorite(cert) and autorite.etat(cert)["etat"] == "revoque":
        raise ErreurAPI("Ce certificat est révoqué : il ne peut plus signer. Créez une nouvelle clé.")
    nom = str(corps.get("nom") or "document")
    try:
        r = si.signer(donnees, nom, cle, cert, str(corps.get("motif") or ""))
    except (si.ErreurSignature, ValueError) as e:
        raise ErreurAPI(str(e)) from None
    return {
        "type": r["type"],
        "format": r["format"],
        "nom": r["nom"],
        "contenu": base64.b64encode(r["contenu"]).decode(),
        "catalogue": base64.b64encode(r["catalogue"]).decode() if r.get("catalogue") else None,
        "nom_catalogue": r.get("nom_catalogue"),
        "signataire": si.info_certificat(cert)["titulaire"],
        "taille_cle": cle.key_size,
        "sha256": cc.sha256_donnees(donnees).hex(),
        "approuve": si.est_approuve(cert),
    }


def api_analyze(corps: dict) -> dict:
    """Liste les signatures d'un fichier reçu (intégrées, ou .p7s / .sig fourni à part)."""
    donnees = _fichier(corps)
    signature = None
    if corps.get("signature_fichier") is not None:
        signature = _depuis_b64(str(corps["signature_fichier"]), "signature_fichier")
        if not signature:
            raise ErreurAPI("Le fichier de signature est vide.")
    return si.analyser(donnees, str(corps.get("nom") or "document"), signature,
                       str(corps.get("nom_signature") or "") or None)


def api_certifier(corps: dict) -> dict:
    """Fait émettre par l'autorité un certificat pour une clé importée (auto-signée).

    Envoyer la clé privée prouve qu'on la possède : l'autorité ne certifie
    jamais une clé publique seule, qui pourrait appartenir à quelqu'un d'autre.
    """
    mdp = corps.get("mdp") or None
    cle = _cle_privee(str(_requis(corps, "cle_privee")), mdp)
    nom = str(corps.get("nom") or "").strip()
    if not nom:
        raise ErreurAPI("Indiquez le nom du titulaire.")
    cert = si.creer_certificat(cle, nom)
    return {**_description_certificat(cert),
            "pfx": base64.b64encode(si.exporter_pfx(cle, cert, mdp, nom)).decode()}


def api_autorite(corps: dict) -> dict:
    """Informations sur l'autorité de certification de la plateforme."""
    cert = autorite.certificat()
    if cert is None:
        return {"disponible": False,
                "detail": "Autorité non configurée sur ce serveur (voir README, « Déploiement »)."}
    try:
        nb = len(autorite.revoques())
    except autorite.ListeIndisponible:
        nb = None
    return {"disponible": True, "cert": si.info_certificat(cert),
            "revoques": nb, "url_crl": "/api/autorite.crl"}


def api_revoquer(corps: dict) -> dict:
    """Révoque le certificat de la clé active (clé compromise, remplacée…).

    Comme pour la certification, la clé privée prouve que le demandeur est
    bien le titulaire : personne ne peut révoquer le certificat d'un autre.
    """
    cle = _cle_privee(str(_requis(corps, "cle_privee")), corps.get("mdp"))
    cert = _certificat(corps, cle)
    if cert is None:
        raise ErreurAPI("Champ manquant : certificat")
    if not autorite.est_emis_par_autorite(cert):
        raise ErreurAPI("Seul un certificat émis par l'autorité de la plateforme peut être révoqué ici. "
                        "Un certificat auto-signé ne se révoque pas : cessez simplement d'utiliser la clé.")
    raison = str(corps.get("raison") or "cle_compromise")
    if raison not in autorite.RAISONS:
        raise ErreurAPI("Raison de révocation inconnue.")
    try:
        autorite.revoquer(cert.serial_number, raison, si.info_certificat(cert)["titulaire"])
    except autorite.RevocationImpossible as e:
        raise ErreurAPI(str(e), 409) from None
    except autorite.ListeIndisponible as e:
        raise ErreurAPI(f"Révocation non enregistrée : {e}. Réessayez.", 503) from None
    return {**_description_certificat(cert), "revocation": autorite.etat(cert)}


def api_revoques(corps: dict) -> dict:
    """Liste publique des certificats révoqués par l'autorité (la CRL, lisible)."""
    if not autorite.disponible():
        return {"disponible": False, "revoques": []}
    try:
        liste = autorite.liste_revoques()
    except autorite.ListeIndisponible as e:
        raise ErreurAPI(f"Liste de révocation indisponible : {e}.", 503) from None
    return {"disponible": True, "revoques": liste, "modifiable": autorite.modifiable()}


def api_catalogue(corps: dict) -> dict:
    """Installe (ou retire) un catalogue signé dans Windows : la signature apparaît
    alors dans Propriétés › Signatures numériques du fichier couvert."""
    action = corps.get("action")
    try:
        if action == "installer":
            cat = _depuis_b64(str(_requis(corps, "catalogue")), "catalogue")
            if not si.est_catalogue_outil(cat):
                raise ErreurAPI("Ce fichier n'est pas un catalogue signé produit par cet outil.")
            return {"nom": si.installer_catalogue(cat)}
        if action == "retirer":
            si.retirer_catalogue(str(_requis(corps, "nom")))
            return {"retire": True}
    except si.ErreurSignature as e:
        raise ErreurAPI(str(e)) from None
    raise ErreurAPI("Action inconnue.")


def api_verify(corps: dict) -> dict:
    donnees = _fichier(corps)
    infos = _requis(corps, "signature")
    if isinstance(infos, str):
        try:
            infos = json.loads(infos)
        except json.JSONDecodeError:
            raise ErreurAPI("Fichier de signature illisible (JSON invalide).") from None
    cle = _cle_publique(str(_requis(corps, "cle_publique")))
    try:
        res = cc.verifier_donnees(donnees, infos, cle, str(corps.get("nom") or "") or None)
    except ValueError as e:
        raise ErreurAPI(str(e)) from None
    return {
        "valide": res.valide,
        "message": res.message,
        "fichier_modifie": res.fichier_modifie,
        "sha256_actuel": res.sha256_actuel,
        "sha256_signe": res.sha256_signe,
        "cle_concorde": res.cle_concorde,
        "avertissements": res.avertissements,
    }


ROUTES = {
    "/api/keygen": api_keygen,
    "/api/inspect-key": api_inspect_key,
    "/api/sign": api_sign,
    "/api/verify": api_verify,
    "/api/analyze": api_analyze,
    "/api/certifier": api_certifier,
    "/api/autorite": api_autorite,
    "/api/catalogue": api_catalogue,
    "/api/revoquer": api_revoquer,
    "/api/revoques": api_revoques,
}


def fichier_autorite(chemin: str) -> tuple[bytes, str, str] | None:
    """Contenu, type MIME et nom pour GET /api/autorite.cer et /api/autorite.crl."""
    try:
        if chemin == "/api/autorite.cer":
            cert = autorite.charger()[1]
            return si.certificat_en_der(cert), "application/pkix-cert", "autorite-signature-numerique.cer"
        if chemin == "/api/autorite.crl":
            return autorite.crl(), "application/pkix-crl", "autorite-signature-numerique.crl"
    except (autorite.AutoriteIndisponible, autorite.ListeIndisponible):
        return None
    return None


def origine_autorisee(entetes, hotes_locaux: tuple[str, ...] | None) -> bool:
    """Garde contre les requêtes envoyées par une autre page web (CSRF).

    On exige du JSON, ce qui force le navigateur à demander une autorisation
    préalable (CORS) que ce serveur n'accorde jamais, et une origine identique
    à l'hôte. En local (`hotes_locaux`), on n'accepte en plus que les noms
    locaux : un site piégé peut faire pointer son domaine vers 127.0.0.1
    (DNS rebinding).
    """
    if not (entetes.get("Content-Type") or "").startswith("application/json"):
        return False
    hote = entetes.get("Host") or ""
    if hotes_locaux is not None:
        if hote not in hotes_locaux:
            return False
        schemas = ("http",)  # le serveur local écoute en clair
    else:
        hote = entetes.get("X-Forwarded-Host") or hote
        if not hote:
            return False
        schemas = ("https", "http")
    origine = entetes.get("Origin")
    if origine is None:
        return True
    url = urlsplit(origine)
    return url.scheme in schemas and url.netloc == hote and not url.path


def traiter(chemin: str, entetes, lire_corps, hotes_locaux) -> tuple[int, dict]:
    """Traite un POST de l'API ; commun au serveur local et à la fonction hébergée."""
    route = ROUTES.get(chemin.split("?")[0])
    if route is None:
        return 404, {"erreur": "Route inconnue."}
    if not origine_autorisee(entetes, hotes_locaux):
        return 403, {"erreur": "Requête refusée : origine non autorisée."}
    try:
        longueur = int(entetes.get("Content-Length") or 0)
    except ValueError:
        longueur = -1
    if longueur < 0 or longueur > TAILLE_MAX_REQUETE:
        return 413, {"erreur": "Fichier trop volumineux (48 Mo maximum)."}
    try:
        corps = json.loads(lire_corps(longueur) or b"{}")
        if not isinstance(corps, dict):
            raise ErreurAPI("Requête invalide.")
        return 200, route(corps)
    except ErreurAPI as e:
        return e.statut, {"erreur": e.message}
    except si.ErreurSignature as e:
        return 400, {"erreur": str(e)}
    except json.JSONDecodeError:
        return 400, {"erreur": "Requête JSON invalide."}
    except Exception:  # noqa: BLE001
        # Le détail technique reste dans le journal du serveur.
        traceback.print_exc()
        return 500, {"erreur": "Erreur interne du serveur (détails dans le journal)."}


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

    def _requete_locale(self) -> bool:
        port = self.server.server_address[1]
        return origine_autorisee(self.headers, (f"127.0.0.1:{port}", f"localhost:{port}"))

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/api/"):
            f = fichier_autorite(self.path.split("?")[0])
            if f is None:
                self._json({"erreur": "Introuvable."}, 404)
                return
            contenu, mime, nom = f
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Disposition", f'attachment; filename="{nom}"')
            self.send_header("Content-Length", str(len(contenu)))
            self.end_headers()
            self.wfile.write(contenu)
            return
        super().do_GET()

    def do_POST(self) -> None:  # noqa: N802 (nom imposé par http.server)
        port = self.server.server_address[1]
        statut, reponse = traiter(self.path, self.headers, self.rfile.read,
                                  (f"127.0.0.1:{port}", f"localhost:{port}"))
        if statut in (403, 413):
            self.close_connection = True
        self._json(reponse, statut)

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
