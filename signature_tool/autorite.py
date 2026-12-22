"""
Autorité de certification (CA) de la plateforme.

Pourquoi : un certificat auto-signé ne prouve rien, et demander à chaque
visiteur d'« approuver » le certificat de chaque signataire revient à faire
confiance à n'importe qui. Ici, la plateforme possède UNE autorité :

    - à la création d'une clé, elle émet le certificat du titulaire
      (au lieu d'un certificat auto-signé) ;
    - à la vérification, une signature est « approuvée » si la chaîne
      remonte à cette autorité (ou à une autorité reconnue du système) ;
    - elle publie une liste de révocation (CRL) : un certificat compromis
      est révoqué et toutes ses signatures sont signalées « Révoqué ».

Pour que Windows ou Adobe reconnaissent aussi les signatures en dehors de la
plateforme, il suffit d'installer UNE fois le certificat racine de l'autorité,
démarche volontaire et manuelle de l'utilisateur.

Limite à connaître : la plateforme ne vérifie pas l'identité réelle (pièce
d'identité…). Le nom du certificat est celui déclaré par le titulaire.

Configuration :
    - en local : l'autorité est créée au premier lancement dans le dossier
      `autorite/` (exclu de git) ;
    - sur un hébergement (Vercel…), le disque n'est pas persistant : on fournit
      la clé et le certificat par variables d'environnement, produites par
          python -m signature_tool.autorite init
      AUTORITE_CLE, AUTORITE_CERT (PEM, ou PEM encodé en base64)
      AUTORITE_REVOQUES             (facultatif) « serie:AAAA-MM-JJ:raison,… »
      URL_PUBLIQUE                  (facultatif) adresse du site, pour la CRL
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import json
import os
import sys
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

DOSSIER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "autorite")
NOM_AUTORITE = "Autorite de signature - Signature numerique"
DUREE_CRL = dt.timedelta(days=7)

RAISONS = {
    "cle_compromise": x509.ReasonFlags.key_compromise,
    "remplace": x509.ReasonFlags.superseded,
    "cessation": x509.ReasonFlags.cessation_of_operation,
    "affiliation": x509.ReasonFlags.affiliation_changed,
    "non_precise": x509.ReasonFlags.unspecified,
}


class AutoriteIndisponible(Exception):
    """L'autorité n'est pas configurée sur cet hébergement."""


_verrou = threading.Lock()
_charge: tuple[rsa.RSAPrivateKey, x509.Certificate] | None = None


def _pem(valeur: str) -> bytes:
    """Accepte un PEM tel quel, avec des « \\n » littéraux, ou encodé en base64."""
    valeur = valeur.strip()
    if "-----BEGIN" in valeur:
        return valeur.replace("\\n", "\n").encode()
    try:
        return base64.b64decode(valeur, validate=True)
    except (binascii.Error, ValueError):
        raise AutoriteIndisponible("Variable d'environnement de l'autorité illisible.") from None


def _heberge() -> bool:
    """Vrai sur un hébergement sans disque persistant."""
    return bool(os.environ.get("VERCEL") or os.environ.get("AUTORITE_EXIGEE"))


def creer_autorite(nom: str = NOM_AUTORITE, annees: int = 10) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    cle = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    sujet = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, nom),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Signature numerique"),
    ])
    maintenant = dt.datetime.now(dt.timezone.utc)
    publique = cle.public_key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(sujet)
        .issuer_name(sujet)
        .public_key(publique)
        .serial_number(x509.random_serial_number())
        .not_valid_before(maintenant - dt.timedelta(hours=1))
        .not_valid_after(maintenant + dt.timedelta(days=365 * annees))
        # path_length=0 : l'autorité ne peut pas créer d'autres autorités.
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(publique), critical=False)
        .sign(cle, hashes.SHA256())
    )
    return cle, cert


def charger() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """Clé et certificat de l'autorité (variables d'environnement, sinon dossier local)."""
    global _charge
    if _charge is not None:
        return _charge
    with _verrou:
        if _charge is not None:
            return _charge
        env_cle, env_cert = os.environ.get("AUTORITE_CLE"), os.environ.get("AUTORITE_CERT")
        if env_cle and env_cert:
            cle = serialization.load_pem_private_key(_pem(env_cle), None)
            cert = x509.load_pem_x509_certificate(_pem(env_cert))
        else:
            chemin_cle = os.path.join(DOSSIER, "cle.pem")
            chemin_cert = os.path.join(DOSSIER, "certificat.pem")
            if os.path.exists(chemin_cle) and os.path.exists(chemin_cert):
                with open(chemin_cle, "rb") as f:
                    cle = serialization.load_pem_private_key(f.read(), None)
                with open(chemin_cert, "rb") as f:
                    cert = x509.load_pem_x509_certificate(f.read())
            elif _heberge():
                raise AutoriteIndisponible(
                    "Autorité de certification non configurée sur le serveur : définissez "
                    "AUTORITE_CLE et AUTORITE_CERT (voir README, « Déploiement »)."
                )
            else:
                cle, cert = creer_autorite()
                _enregistrer(cle, cert)
        if not isinstance(cle, rsa.RSAPrivateKey) or cle.public_key().public_numbers() != \
                cert.public_key().public_numbers():
            raise AutoriteIndisponible("La clé de l'autorité ne correspond pas à son certificat.")
        _charge = (cle, cert)
        return _charge


def _enregistrer(cle: rsa.RSAPrivateKey, cert: x509.Certificate) -> None:
    os.makedirs(DOSSIER, exist_ok=True)
    chemin_cle = os.path.join(DOSSIER, "cle.pem")
    descripteur = os.open(chemin_cle, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descripteur, "wb") as f:
        f.write(cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(os.path.join(DOSSIER, "certificat.pem"), "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def reinitialiser_cache() -> None:
    global _charge
    _charge = None


def certificat() -> x509.Certificate | None:
    """Certificat racine de l'autorité, ou None si elle n'est pas disponible."""
    try:
        return charger()[1]
    except AutoriteIndisponible:
        return None


def disponible() -> bool:
    return certificat() is not None


def url_publique() -> str | None:
    url = os.environ.get("URL_PUBLIQUE") or os.environ.get("VERCEL_PROJECT_PRODUCTION_URL")
    if not url:
        return None
    url = url.rstrip("/")
    return url if url.startswith(("http://", "https://")) else "https://" + url


def est_emis_par_autorite(cert: x509.Certificate) -> bool:
    ca = certificat()
    if ca is None or cert.issuer != ca.subject:
        return False
    try:
        cert.verify_directly_issued_by(ca)
        return True
    except Exception:  # noqa: BLE001
        return False


def est_autorite(cert: x509.Certificate) -> bool:
    ca = certificat()
    return ca is not None and cert == ca


# ---------------------------------------------------------------------------
# Émission
# ---------------------------------------------------------------------------
def emettre(publique: rsa.RSAPublicKey, extensions_titulaire, sujet: x509.Name,
            jours: int = 3 * 365) -> x509.Certificate:
    """Émet un certificat de signature pour `publique`, signé par l'autorité.

    `extensions_titulaire` : liste (extension, critique) propres au titulaire
    (usages de la clé…), fournie par signatures_integrees.
    """
    cle_ca, cert_ca = charger()
    maintenant = dt.datetime.now(dt.timezone.utc)
    fin = min(maintenant + dt.timedelta(days=jours), cert_ca.not_valid_after_utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(sujet)
        .issuer_name(cert_ca.subject)
        .public_key(publique)
        .serial_number(x509.random_serial_number())
        .not_valid_before(maintenant - dt.timedelta(hours=1))
        .not_valid_after(fin)
    )
    for ext, critique in extensions_titulaire:
        b = b.add_extension(ext, critical=critique)
    b = b.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(cle_ca.public_key()), critical=False
    )
    url = url_publique()
    if url:
        b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            full_name=[x509.UniformResourceIdentifier(f"{url}/api/autorite.crl")],
            relative_name=None, reasons=None, crl_issuer=None,
        )]), critical=False)
        b = b.add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
            x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
            x509.UniformResourceIdentifier(f"{url}/api/autorite.cer"),
        )]), critical=False)
    return b.sign(cle_ca, hashes.SHA256())


# ---------------------------------------------------------------------------
# Révocation
# ---------------------------------------------------------------------------
def _fichier_revoques() -> str:
    return os.path.join(DOSSIER, "revoques.json")


class RevocationImpossible(Exception):
    """La liste de révocation ne peut pas être modifiée sur ce serveur."""


class ListeIndisponible(Exception):
    """Le stockage de la liste de révocation ne répond pas."""


CLE_REDIS = "autorite:revoques"


def _redis() -> tuple[str, str] | None:
    """Stockage persistant pour l'hébergement : Upstash Redis (API REST).

    Variables créées par l'intégration Upstash de Vercel (KV_REST_API_*)
    ou par Upstash directement (UPSTASH_REDIS_REST_*).
    """
    for prefixe in ("UPSTASH_REDIS_REST", "KV_REST_API"):
        url, jeton = os.environ.get(f"{prefixe}_URL"), os.environ.get(f"{prefixe}_TOKEN")
        if url and jeton:
            return url.rstrip("/"), jeton
    return None


def _commande_redis(*args: str):
    import urllib.request

    url, jeton = _redis()
    req = urllib.request.Request(url, data=json.dumps(list(args)).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {jeton}",
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as rep:
            corps = json.loads(rep.read())
    except Exception as e:  # noqa: BLE001
        raise ListeIndisponible(f"stockage de la liste de révocation injoignable ({type(e).__name__})") from None
    if "error" in corps:
        raise ListeIndisponible(f"stockage de la liste de révocation : {corps['error']}")
    return corps.get("result")


def modifiable() -> bool:
    """Vrai si l'application peut enregistrer une révocation de façon durable."""
    return _redis() is not None or not (os.environ.get("AUTORITE_REVOQUES") or _heberge())


def _lire_fichier_revoques() -> list[dict]:
    if not os.path.exists(_fichier_revoques()):
        return []
    with open(_fichier_revoques(), encoding="utf-8") as f:
        return json.load(f)


def _date(texte: str | None) -> dt.datetime:
    try:
        d = dt.datetime.fromisoformat(texte) if texte else dt.datetime(2000, 1, 1)
    except ValueError:
        d = dt.datetime(2000, 1, 1)
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def _ajouter(liste: dict, serie_hex: str, date: str | None, raison: str | None, titulaire=None) -> None:
    try:
        serie = int(serie_hex, 16)
    except (TypeError, ValueError):
        return
    liste.setdefault(serie, {"date": _date(date), "raison": raison if raison in RAISONS else "non_precise",
                             "titulaire": titulaire})


def revoques() -> dict[int, dict]:
    """{numéro de série: {"date": datetime, "raison": clé de RAISONS, "titulaire": str | None}}

    Réunit la liste fixe (AUTORITE_REVOQUES, sinon le fichier local) et les
    révocations enregistrées depuis l'application dans Redis.
    Lève ListeIndisponible si Redis ne répond pas : mieux vaut « inconnu »
    qu'un « non révoqué » à tort.
    """
    liste: dict[int, dict] = {}
    brut = os.environ.get("AUTORITE_REVOQUES", "")
    if brut:
        for e in brut.replace(";", ",").split(","):
            morceaux = e.strip().split(":")
            if morceaux[0]:
                _ajouter(liste, morceaux[0], morceaux[1] if len(morceaux) > 1 else None,
                         morceaux[2] if len(morceaux) > 2 else None)
    else:
        for e in _lire_fichier_revoques():
            _ajouter(liste, e.get("serie"), e.get("date"), e.get("raison"), e.get("titulaire"))
    if _redis():
        brut = _commande_redis("HGETALL", CLE_REDIS) or []
        if isinstance(brut, dict):
            brut = [x for kv in brut.items() for x in kv]
        for serie_hex, valeur in zip(brut[::2], brut[1::2]):
            try:
                v = json.loads(valeur)
            except (TypeError, ValueError):
                v = {}
            _ajouter(liste, serie_hex, v.get("date"), v.get("raison"), v.get("titulaire"))
    return liste


def revoquer(serie: int, raison: str = "non_precise", titulaire: str | None = None) -> dict:
    """Ajoute un certificat à la liste de révocation (Redis si configuré, sinon revoques.json)."""
    if raison not in RAISONS:
        raise ValueError("Raison de révocation inconnue.")
    hexa = f"{serie:x}"
    # Format ISO compact (sans « : ») : la ligne AUTORITE_REVOQUES sépare ses champs par « : ».
    entree = {"serie": hexa, "date": dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
              "raison": raison}
    if titulaire:
        entree["titulaire"] = titulaire
    if _redis():
        valeur = json.dumps({k: v for k, v in entree.items() if k != "serie"}, ensure_ascii=False)
        _commande_redis("HSETNX", CLE_REDIS, hexa, valeur)  # une révocation ne se réécrit pas
        return entree
    if not modifiable():
        raise RevocationImpossible(
            "La révocation n'est pas encore activée sur la version hébergée : ajoutez un stockage "
            "Upstash Redis au projet Vercel (Storage › Upstash for Redis › Connect), puis redéployez.")
    with _verrou:
        os.makedirs(DOSSIER, exist_ok=True)
        liste = _lire_fichier_revoques()
        existant = next((e for e in liste if int(e["serie"], 16) == serie), None)
        if existant is not None:
            return existant
        liste.append(entree)
        with open(_fichier_revoques(), "w", encoding="utf-8") as f:
            json.dump(liste, f, indent=2, ensure_ascii=False)
    return entree


def liste_revoques() -> list[dict]:
    """Certificats révoqués, du plus récent au plus ancien, pour l'affichage."""
    from .revocation import RAISONS as LIBELLES

    lignes = [{
        "serie": f"{serie:x}",
        "date": r["date"].isoformat(timespec="seconds"),
        "raison": LIBELLES.get(RAISONS[r["raison"]].name, "non précisée"),
        "titulaire": r.get("titulaire"),
    } for serie, r in revoques().items()]
    return sorted(lignes, key=lambda e: e["date"], reverse=True)


def etat(cert: x509.Certificate) -> dict:
    """État de révocation d'un certificat émis par l'autorité (contrôle direct)."""
    try:
        r = revoques().get(cert.serial_number)
    except ListeIndisponible as e:
        return {"etat": "inconnu", "source": "CRL de la plateforme", "detail": str(e)}
    if r is None:
        return {"etat": "bon", "source": "CRL de la plateforme",
                "detail": "non révoqué par l'autorité de la plateforme"}
    from .revocation import RAISONS as LIBELLES

    raison = LIBELLES.get(RAISONS[r["raison"]].name, "non précisée")
    return {"etat": "revoque", "source": "CRL de la plateforme",
            "date": r["date"].isoformat(timespec="seconds"), "raison": raison,
            "detail": f"révoqué le {r['date']:%d/%m/%Y} ({raison})"}


def crl() -> bytes:
    """Liste de révocation signée par l'autorité (DER), publiée sur /api/autorite.crl."""
    cle_ca, cert_ca = charger()
    maintenant = dt.datetime.now(dt.timezone.utc)
    b = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(cert_ca.subject)
        .last_update(maintenant - dt.timedelta(minutes=5))
        .next_update(maintenant + DUREE_CRL)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cle_ca.public_key()),
                       critical=False)
        .add_extension(x509.CRLNumber(int(maintenant.timestamp())), critical=False)
    )
    for serie, r in revoques().items():
        b = b.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serie)
            .revocation_date(r["date"])
            .add_extension(x509.CRLReason(RAISONS[r["raison"]]), critical=False)
            .build()
        )
    return b.sign(cle_ca, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


# ---------------------------------------------------------------------------
# Ligne de commande : python -m signature_tool.autorite …
# ---------------------------------------------------------------------------
def _une_ligne(pem: bytes) -> str:
    return base64.b64encode(pem).decode()


def _main(args: list[str]) -> int:
    commande = args[0] if args else "aide"
    if commande == "init":
        if os.path.exists(os.path.join(DOSSIER, "cle.pem")) and "--forcer" not in args:
            print("Une autorité existe déjà dans", DOSSIER, "(ajoutez --forcer pour la remplacer :")
            print("tous les certificats déjà émis deviendraient non approuvés).")
            cle, cert = charger()
        else:
            cle, cert = creer_autorite()
            _enregistrer(cle, cert)
            reinitialiser_cache()
        pem_cle = cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        print("\nVariables d'environnement à définir sur l'hébergement (secrètes !) :\n")
        print("AUTORITE_CLE=" + _une_ligne(pem_cle))
        print("\nAUTORITE_CERT=" + _une_ligne(cert.public_bytes(serialization.Encoding.PEM)))
        print("\nEmpreinte SHA-1 de la racine :", cert.fingerprint(hashes.SHA1()).hex().upper())
        return 0
    if commande == "revoquer" and len(args) >= 2:
        serie = args[1].lower().removeprefix("0x")
        int(serie, 16)
        raison = args[2] if len(args) > 2 else "non_precise"
        if raison not in RAISONS:
            print("Raison inconnue. Choix :", ", ".join(RAISONS))
            return 1
        os.environ.pop("AUTORITE_REVOQUES", None)  # la commande écrit toujours le fichier local
        os.environ.pop("AUTORITE_EXIGEE", None)
        os.environ.pop("VERCEL", None)
        revoquer(int(serie, 16), raison)
        liste = _lire_fichier_revoques()
        print(f"Certificat {serie} révoqué localement.")
        print("Sur l'hébergement, définissez :")
        print("AUTORITE_REVOQUES=" + ",".join(f"{e['serie']}:{e['date']}:{e['raison']}" for e in liste))
        return 0
    if commande == "liste":
        for serie, r in revoques().items():
            print(f"{serie:x}  {r['date']:%Y-%m-%d}  {r['raison']}")
        return 0
    print(__doc__)
    print("Commandes : init [--forcer] | revoquer <numéro de série hex> [raison] | liste")
    print("Raisons :", ", ".join(RAISONS))
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
