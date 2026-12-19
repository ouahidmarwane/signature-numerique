"""
Chaîne de certification et contrôle de révocation (OCSP, puis CRL).

Une signature mathématiquement correcte ne suffit pas : il faut savoir si le
certificat du signataire est encore digne de confiance.

    1. Chaîne : signataire -> autorités intermédiaires -> autorité racine (CA).
       La chaîne est approuvée si elle aboutit à une racine reconnue : magasin
       Windows (ou bundle du système ailleurs) et autorité de la plateforme.
       Les intermédiaires manquants sont téléchargés via l'extension
       « Authority Information Access » (caIssuers).
    2. Révocation de chaque certificat de la chaîne (sauf la racine) :
         - OCSP (RFC 6960) : on demande à l'autorité « ce certificat est-il
           révoqué ? » ; la réponse est signée et vérifiée ici ;
         - CRL (RFC 5280), si OCSP ne répond pas : on télécharge la liste des
           certificats révoqués publiée par l'autorité et on y cherche le numéro
           de série. La signature de la liste est vérifiée.
    3. Verdict : « bon » (non révoqué), « revoque » (avec date et raison),
       « inconnu » (aucune réponse fiable : hors ligne, pas d'URL…), ou
       « sans_objet » pour un certificat auto-signé, qu'aucune autorité ne peut révoquer.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, ExtensionOID

DELAI = 8                       # secondes par requête réseau
TAILLE_MAX_CRL = 20 * 1024 * 1024
TAILLE_MAX_REPONSE = 1024 * 1024
DUREE_CACHE = 600               # secondes
_cache: dict[tuple, tuple[float, dict]] = {}

RAISONS = {
    "unspecified": "non précisée",
    "key_compromise": "clé privée compromise",
    "ca_compromise": "autorité de certification compromise",
    "affiliation_changed": "changement d'affiliation",
    "superseded": "certificat remplacé",
    "cessation_of_operation": "cessation d'activité",
    "certificate_hold": "certificat suspendu",
    "privilege_withdrawn": "privilège retiré",
    "aa_compromise": "autorité d'attributs compromise",
    "remove_from_crl": "retiré de la liste",
}


# ---------------------------------------------------------------------------
# Réseau (les URL viennent du fichier reçu : on refuse le réseau local)
# ---------------------------------------------------------------------------
def _url_autorisee(url: str) -> bool:
    """N'autorise que http(s) vers Internet : un fichier piégé ne doit pas pouvoir
    faire contacter par ce PC des machines du réseau local (attaque SSRF)."""
    try:
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            return False
        for info in socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == "https" else 80)):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved \
                    or ip.is_multicast or ip.is_unspecified:
                return False
        return True
    except (OSError, ValueError):
        return False


def _http(url: str, donnees: bytes | None = None, type_contenu: str | None = None,
          taille_max: int = TAILLE_MAX_REPONSE) -> bytes:
    if not _url_autorisee(url):
        raise OSError("adresse refusée ou introuvable")
    entetes = {"User-Agent": "signature-numerique/1.0"}
    if type_contenu:
        entetes["Content-Type"] = type_contenu
    req = urllib.request.Request(url, data=donnees, headers=entetes, method="POST" if donnees else "GET")
    with urllib.request.urlopen(req, timeout=DELAI) as r:  # noqa: S310 (schéma contrôlé ci-dessus)
        contenu = r.read(taille_max + 1)
    if len(contenu) > taille_max:
        raise OSError("réponse trop volumineuse")
    return contenu


def _http_get(url: str, taille_max: int = TAILLE_MAX_REPONSE) -> bytes:
    return _http(url, taille_max=taille_max)


def _http_post(url: str, donnees: bytes, type_contenu: str) -> bytes:
    return _http(url, donnees, type_contenu)


# ---------------------------------------------------------------------------
# Extensions utiles
# ---------------------------------------------------------------------------
def _aia(cert: x509.Certificate, methode) -> list[str]:
    try:
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
    except x509.ExtensionNotFound:
        return []
    return [d.access_location.value for d in aia
            if d.access_method == methode and isinstance(d.access_location, x509.UniformResourceIdentifier)]


def urls_ocsp(cert: x509.Certificate) -> list[str]:
    return _aia(cert, AuthorityInformationAccessOID.OCSP)


def urls_emetteur(cert: x509.Certificate) -> list[str]:
    return _aia(cert, AuthorityInformationAccessOID.CA_ISSUERS)


def urls_crl(cert: x509.Certificate) -> list[str]:
    try:
        points = cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS).value
    except x509.ExtensionNotFound:
        return []
    urls = []
    for p in points:
        for nom in p.full_name or []:
            if isinstance(nom, x509.UniformResourceIdentifier) and nom.value.lower().startswith("http"):
                urls.append(nom.value)
    return urls


def _nom(n: x509.Name) -> str:
    for attr in n:
        if attr.oid == x509.NameOID.COMMON_NAME:
            return str(attr.value)
    return n.rfc4514_string() or "?"


def _auto_signe(cert: x509.Certificate) -> bool:
    if cert.subject != cert.issuer:
        return False
    try:
        cert.verify_directly_issued_by(cert)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def _emis_par(cert: x509.Certificate, emetteur: x509.Certificate) -> bool:
    if cert.issuer != emetteur.subject:
        return False
    try:
        cert.verify_directly_issued_by(emetteur)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


# ---------------------------------------------------------------------------
# Magasins Windows et construction de la chaîne
# ---------------------------------------------------------------------------
_magasins: dict[str, tuple[float, tuple[x509.Certificate, ...]]] = {}


def vider_cache_magasins() -> None:
    """À appeler après avoir ajouté ou retiré un certificat de confiance."""
    _magasins.clear()


def _bundle_systeme() -> tuple[x509.Certificate, ...]:
    """Hors Windows (serveur Linux, Vercel…) : autorités racines du système ou de certifi."""
    chemins = [ssl.get_default_verify_paths().cafile]
    try:
        import certifi
        chemins.append(certifi.where())
    except ImportError:
        pass
    for chemin in chemins:
        if chemin:
            try:
                with open(chemin, "rb") as f:
                    return tuple(x509.load_pem_x509_certificates(f.read()))
            except (OSError, ValueError):
                continue
    return ()


def _magasin(nom: str) -> tuple[x509.Certificate, ...]:
    """Certificats d'un magasin Windows, relus au plus toutes les 30 secondes."""
    if sys.platform != "win32":
        if nom != "ROOT":
            return ()
        if nom not in _magasins:
            _magasins[nom] = (time.time(), _bundle_systeme())
        return _magasins[nom][1]
    if nom in _magasins and time.time() - _magasins[nom][0] < 30:
        return _magasins[nom][1]
    certs = []
    try:
        for der, encodage, _usage in ssl.enum_certificates(nom):
            if encodage == "x509_asn":
                try:
                    certs.append(x509.load_der_x509_certificate(der))
                except ValueError:
                    pass
    except OSError:
        pass
    _magasins[nom] = (time.time(), tuple(certs))
    return _magasins[nom][1]


def autorite_plateforme() -> x509.Certificate | None:
    from . import autorite
    return autorite.certificat()


def racines() -> tuple[x509.Certificate, ...]:
    """Racines de confiance : celles du système + l'autorité de la plateforme."""
    ca = autorite_plateforme()
    return _magasin("ROOT") + ((ca,) if ca is not None else ())


def intermediaires() -> tuple[x509.Certificate, ...]:
    return _magasin("CA")


def _certs_depuis_octets(donnees: bytes) -> list[x509.Certificate]:
    """Certificat(s) téléchargé(s) via caIssuers : DER, PEM ou PKCS#7 (.p7c)."""
    for charger in (lambda d: [x509.load_der_x509_certificate(d)],
                    lambda d: [x509.load_pem_x509_certificate(d)],
                    pkcs7.load_der_pkcs7_certificates,
                    pkcs7.load_pem_pkcs7_certificates):
        try:
            return list(charger(donnees))
        except ValueError:
            continue
    return []


def construire_chaine(
    feuille: x509.Certificate,
    supplementaires: list[x509.Certificate] | tuple = (),
    telecharger: bool = True,
) -> tuple[list[x509.Certificate], bool]:
    """Remonte de `feuille` jusqu'à une racine. Retourne (chaîne, approuvée)."""
    der_racines = {c.public_bytes(serialization.Encoding.DER) for c in racines()}
    reserve = list(supplementaires) + list(intermediaires()) + list(racines())
    chaine = [feuille]
    courant = feuille
    while len(chaine) < 10:
        if courant.public_bytes(serialization.Encoding.DER) in der_racines:
            return chaine, True
        if _auto_signe(courant):
            break
        emetteur = next((c for c in reserve if _emis_par(courant, c)), None)
        if emetteur is None and telecharger:
            for url in urls_emetteur(courant):
                try:
                    candidats = _certs_depuis_octets(_http_get(url))
                except (OSError, urllib.error.URLError, ValueError):
                    continue
                emetteur = next((c for c in candidats if _emis_par(courant, c)), None)
                if emetteur:
                    break
        if emetteur is None or emetteur in chaine:
            break
        chaine.append(emetteur)
        courant = emetteur
    approuvee = chaine[-1].public_bytes(serialization.Encoding.DER) in der_racines
    return chaine, approuvee


# ---------------------------------------------------------------------------
# OCSP
# ---------------------------------------------------------------------------
def _verifier_signature(cle, signature: bytes, donnees: bytes, algo) -> None:
    if isinstance(cle, rsa.RSAPublicKey):
        cle.verify(signature, donnees, padding.PKCS1v15(), algo)
    elif isinstance(cle, ec.EllipticCurvePublicKey):
        cle.verify(signature, donnees, ec.ECDSA(algo))
    elif isinstance(cle, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        cle.verify(signature, donnees)
    else:
        raise InvalidSignature("type de clé non pris en charge")


def _signataire_ocsp(rep: ocsp.OCSPResponse, emetteur: x509.Certificate) -> x509.Certificate | None:
    """La réponse OCSP doit être signée par l'autorité elle-même, ou par un
    répondeur qu'elle a délégué (usage « OCSP Signing »)."""
    candidats = [emetteur]
    for c in rep.certificates:
        if not _emis_par(c, emetteur):
            continue
        try:
            eku = c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            continue
        if ExtendedKeyUsageOID.OCSP_SIGNING in eku:
            candidats.append(c)
    for c in candidats:
        try:
            _verifier_signature(c.public_key(), rep.signature, rep.tbs_response_bytes, rep.signature_hash_algorithm)
            return c
        except (InvalidSignature, ValueError, TypeError):
            continue
    return None


def verifier_ocsp(cert: x509.Certificate, emetteur: x509.Certificate) -> dict:
    urls = urls_ocsp(cert)
    if not urls:
        return {"etat": "inconnu", "detail": "pas de serveur OCSP indiqué"}
    requete = ocsp.OCSPRequestBuilder().add_certificate(cert, emetteur, hashes.SHA1()).build()
    corps = requete.public_bytes(serialization.Encoding.DER)
    erreurs = []
    for url in urls:
        try:
            rep = ocsp.load_der_ocsp_response(_http_post(url, corps, "application/ocsp-request"))
        except (OSError, urllib.error.URLError, ValueError) as e:
            erreurs.append(f"{urllib.parse.urlsplit(url).hostname} injoignable ({_court(e)})")
            continue
        if rep.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
            erreurs.append(f"réponse OCSP « {rep.response_status.name.lower()} »")
            continue
        if _signataire_ocsp(rep, emetteur) is None:
            erreurs.append("réponse OCSP dont la signature est invalide (ignorée)")
            continue
        if rep.serial_number != cert.serial_number:
            erreurs.append("réponse OCSP pour un autre certificat (ignorée)")
            continue
        maintenant = dt.datetime.now(dt.timezone.utc)
        if rep.next_update_utc and rep.next_update_utc < maintenant - dt.timedelta(minutes=5):
            erreurs.append("réponse OCSP périmée")
            continue
        base = {"source": "OCSP", "serveur": url, "verifie_le": maintenant.isoformat(timespec="seconds")}
        if rep.certificate_status == ocsp.OCSPCertStatus.GOOD:
            return {**base, "etat": "bon"}
        if rep.certificate_status == ocsp.OCSPCertStatus.REVOKED:
            raison = rep.revocation_reason.name if rep.revocation_reason else "unspecified"
            return {**base, "etat": "revoque", "date": rep.revocation_time_utc.isoformat(timespec="seconds"),
                    "raison": RAISONS.get(raison, raison)}
        erreurs.append("le serveur OCSP ne connaît pas ce certificat")
    return {"etat": "inconnu", "detail": "; ".join(erreurs)}


# ---------------------------------------------------------------------------
# CRL
# ---------------------------------------------------------------------------
def verifier_crl(cert: x509.Certificate, emetteur: x509.Certificate) -> dict:
    urls = urls_crl(cert)
    if not urls:
        return {"etat": "inconnu", "detail": "pas de liste de révocation (CRL) indiquée"}
    erreurs = []
    for url in urls:
        try:
            donnees = _http_get(url, TAILLE_MAX_CRL)
            try:
                crl = x509.load_der_x509_crl(donnees)
            except ValueError:
                crl = x509.load_pem_x509_crl(donnees)
        except (OSError, urllib.error.URLError, ValueError) as e:
            erreurs.append(f"CRL {urllib.parse.urlsplit(url).hostname} injoignable ({_court(e)})")
            continue
        if crl.issuer != emetteur.subject or not crl.is_signature_valid(emetteur.public_key()):
            erreurs.append("CRL dont la signature est invalide (ignorée)")
            continue
        maintenant = dt.datetime.now(dt.timezone.utc)
        if crl.next_update_utc and crl.next_update_utc < maintenant - dt.timedelta(hours=1):
            erreurs.append("CRL périmée")
            continue
        base = {"source": "CRL", "serveur": url, "verifie_le": maintenant.isoformat(timespec="seconds"),
                "publiee_le": crl.last_update_utc.isoformat(timespec="seconds")}
        entree = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
        if entree is None:
            return {**base, "etat": "bon"}
        raison = "unspecified"
        try:
            raison = entree.extensions.get_extension_for_class(x509.CRLReason).value.reason.name
        except x509.ExtensionNotFound:
            pass
        if raison == "remove_from_crl":
            return {**base, "etat": "bon"}
        return {**base, "etat": "revoque", "date": entree.revocation_date_utc.isoformat(timespec="seconds"),
                "raison": RAISONS.get(raison, raison)}
    return {"etat": "inconnu", "detail": "; ".join(erreurs)}


def _court(e: Exception) -> str:
    texte = str(getattr(e, "reason", None) or e) or type(e).__name__
    return texte[:80]


def verifier_revocation(cert: x509.Certificate, emetteur: x509.Certificate | None) -> dict:
    """OCSP d'abord (réponse à jour, légère), puis CRL en secours."""
    if emetteur is None:
        return {"etat": "inconnu", "detail": "autorité émettrice introuvable"}
    if emetteur == autorite_plateforme():
        from . import autorite
        return autorite.etat(cert)  # liste tenue par la plateforme : réponse directe, sans réseau
    cle = (cert.serial_number, cert.issuer.rfc4514_string())
    if cle in _cache and time.time() - _cache[cle][0] < DUREE_CACHE:
        return _cache[cle][1]
    r_ocsp = verifier_ocsp(cert, emetteur)
    if r_ocsp["etat"] in ("bon", "revoque"):
        resultat = r_ocsp
    else:
        r_crl = verifier_crl(cert, emetteur)
        if r_crl["etat"] in ("bon", "revoque"):
            resultat = r_crl
        else:
            resultat = {"etat": "inconnu", "detail": f"OCSP : {r_ocsp['detail']} — CRL : {r_crl['detail']}"}
    if resultat["etat"] != "inconnu":
        _cache[cle] = (time.time(), resultat)
    return resultat


# ---------------------------------------------------------------------------
# Synthèse pour une signature
# ---------------------------------------------------------------------------
def analyser_chaine(
    feuille: x509.Certificate,
    supplementaires: list[x509.Certificate] | tuple = (),
    date_signature: dt.datetime | None = None,
) -> dict:
    """Chaîne, confiance et révocation du certificat d'un signataire."""
    if _auto_signe(feuille):
        der = feuille.public_bytes(serialization.Encoding.DER)
        approuvee = der in {c.public_bytes(serialization.Encoding.DER) for c in racines()}
        return {
            "chaine": [_element(feuille, "auto-signé", approuvee,
                                {"etat": "sans_objet", "detail": "certificat auto-signé"})],
            "approuvee": approuvee,
            "revocation": {"etat": "sans_objet",
                           "detail": "Certificat auto-signé : aucune autorité de certification "
                                     "ne l'a émis, il ne peut donc pas être révoqué (ni OCSP, ni CRL)."},
        }

    chaine, approuvee = construire_chaine(feuille, supplementaires)
    elements = []
    for i, c in enumerate(chaine):
        derniere = i == len(chaine) - 1
        role = "signataire" if i == 0 else ("racine" if derniere and _auto_signe(c) else "intermédiaire")
        if role == "racine":
            source = "l'autorité de la plateforme" if c == autorite_plateforme() else "le magasin du système"
            rev = {"etat": "sans_objet", "detail": f"autorité racine : sa confiance vient de {source}"}
        else:
            rev = verifier_revocation(c, chaine[i + 1] if not derniere else None)
        elements.append(_element(c, role, approuvee and derniere, rev))

    revocs = [e["revocation"] for e in elements if e["revocation"]["etat"] != "sans_objet"]
    revoque = next((e for e in elements if e["revocation"]["etat"] == "revoque"), None)
    if revoque:
        r = revoque["revocation"]
        qui = "Le certificat du signataire" if revoque["role"] == "signataire" \
            else f"L'autorité « {revoque['titulaire']} »"
        detail = f"{qui} a été révoqué le {r['date'][:10]} ({r['raison']}), selon {r['source']}."
        if date_signature and r.get("date"):
            date_rev = dt.datetime.fromisoformat(r["date"])
            if date_signature.tzinfo is None:
                date_signature = date_signature.replace(tzinfo=dt.timezone.utc)
            detail += (" La révocation est postérieure à la signature." if date_rev > date_signature
                       else " La révocation est antérieure à la signature.")
        globale = {"etat": "revoque", "detail": detail, "source": r["source"], "date": r.get("date"),
                   "raison": r.get("raison")}
    elif revocs and all(r["etat"] == "bon" for r in revocs):
        sources = sorted({r["source"] for r in revocs})
        globale = {"etat": "bon", "source": " + ".join(sources),
                   "detail": f"Aucun certificat de la chaîne n'est révoqué (vérifié par {' et '.join(sources)})."}
    else:
        incertain = next((e for e in elements if e["revocation"]["etat"] == "inconnu"), None)
        globale = {"etat": "inconnu",
                   "detail": "Révocation non vérifiable"
                             + (f" pour « {incertain['titulaire']} » : {incertain['revocation']['detail']}."
                                if incertain else " : chaîne incomplète.")}
    if not approuvee and len(chaine) > 0 and not _auto_signe(chaine[-1]):
        globale.setdefault("remarque", "Chaîne incomplète : autorité racine introuvable.")
    return {"chaine": elements, "approuvee": approuvee, "revocation": globale}


def _element(c: x509.Certificate, role: str, racine_approuvee: bool, revocation: dict) -> dict:
    return {
        "titulaire": _nom(c.subject),
        "emetteur": _nom(c.issuer),
        "role": role,
        "debut": c.not_valid_before_utc.isoformat(timespec="seconds"),
        "fin": c.not_valid_after_utc.isoformat(timespec="seconds"),
        "expire": c.not_valid_after_utc < dt.datetime.now(dt.timezone.utc),
        "racine_approuvee": racine_approuvee,
        "ocsp": urls_ocsp(c),
        "crl": urls_crl(c),
        "revocation": revocation,
    }
