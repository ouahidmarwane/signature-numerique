"""
Cœur cryptographique de l'outil de signature numérique.

Principe :
    1. On calcule l'empreinte SHA-256 du fichier (lecture par blocs).
    2. On signe cette empreinte avec la clé privée RSA (schéma RSA-PSS).
    3. Pour vérifier, on recalcule l'empreinte du fichier et on vérifie la
       signature avec la clé publique. Si un seul octet du fichier change,
       l'empreinte change et la vérification échoue.

Les fonctions existent en deux versions : sur des fichiers (ligne de commande,
interface Tkinter) et sur des octets en mémoire (interface web).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

ALGORITHME = "RSA-PSS-SHA256"
TAILLE_BLOC = 64 * 1024  # 64 Ko
EXTENSION_SIGNATURE = ".sig"
MSG_FICHIER_VIDE = "Le fichier est vide : il n'y a rien à signer."
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


# ---------------------------------------------------------------------------
# Hachage
# ---------------------------------------------------------------------------
def sha256_fichier(chemin: str) -> bytes:
    """Retourne l'empreinte SHA-256 (32 octets) d'un fichier, lu par blocs."""
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        for bloc in iter(lambda: f.read(TAILLE_BLOC), b""):
            h.update(bloc)
    return h.digest()


def sha256_donnees(donnees: bytes) -> bytes:
    """Retourne l'empreinte SHA-256 (32 octets) de données en mémoire."""
    return hashlib.sha256(donnees).digest()


def _padding_pss() -> padding.PSS:
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


# ---------------------------------------------------------------------------
# Gestion des clés
# ---------------------------------------------------------------------------
def generer_cles(taille: int = 2048) -> rsa.RSAPrivateKey:
    """Génère une paire de clés RSA (e = 65537)."""
    if taille < 2048:
        raise ValueError("La taille de clé doit être d'au moins 2048 bits.")
    return rsa.generate_private_key(public_exponent=65537, key_size=taille)


def cles_en_pem(cle_privee: rsa.RSAPrivateKey, mot_de_passe: str | None = None) -> tuple[bytes, bytes]:
    """Retourne (clé privée PEM, clé publique PEM). La clé privée peut être chiffrée."""
    if mot_de_passe:
        chiffrement = serialization.BestAvailableEncryption(mot_de_passe.encode())
    else:
        chiffrement = serialization.NoEncryption()
    pem_prive = cle_privee.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=chiffrement,
    )
    return pem_prive, cle_publique_en_pem(cle_privee.public_key())


def cle_publique_en_pem(cle_publique: rsa.RSAPublicKey) -> bytes:
    return cle_publique.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def sauvegarder_cles(
    cle_privee: rsa.RSAPrivateKey,
    chemin_prive: str,
    chemin_public: str,
    mot_de_passe: str | None = None,
) -> None:
    """Enregistre les clés au format PEM. La clé privée peut être chiffrée."""
    pem_prive, pem_public = cles_en_pem(cle_privee, mot_de_passe)
    for chemin in (chemin_prive, chemin_public):
        os.makedirs(os.path.dirname(os.path.abspath(chemin)), exist_ok=True)
    with open(chemin_prive, "wb") as f:
        f.write(pem_prive)
    with open(chemin_public, "wb") as f:
        f.write(pem_public)


def cle_privee_depuis_pem(donnees: bytes, mot_de_passe: str | None = None) -> rsa.RSAPrivateKey:
    """Charge une clé privée PEM.

    Lève TypeError si la clé est chiffrée sans mot de passe (ou l'inverse),
    ValueError si le mot de passe est faux ou le contenu illisible.
    """
    mdp = mot_de_passe.encode() if mot_de_passe else None
    cle = serialization.load_pem_private_key(donnees, password=mdp)
    if not isinstance(cle, rsa.RSAPrivateKey):
        raise ValueError("Le fichier ne contient pas une clé privée RSA.")
    return cle


def cle_publique_depuis_pem(donnees: bytes) -> rsa.RSAPublicKey:
    cle = serialization.load_pem_public_key(donnees)
    if not isinstance(cle, rsa.RSAPublicKey):
        raise ValueError("Le fichier ne contient pas une clé publique RSA.")
    return cle


def charger_cle_privee(chemin: str, mot_de_passe: str | None = None) -> rsa.RSAPrivateKey:
    with open(chemin, "rb") as f:
        return cle_privee_depuis_pem(f.read(), mot_de_passe)


def charger_cle_publique(chemin: str) -> rsa.RSAPublicKey:
    with open(chemin, "rb") as f:
        return cle_publique_depuis_pem(f.read())


def empreinte_cle_publique(cle_publique: rsa.RSAPublicKey) -> str:
    """Empreinte SHA-256 de la clé publique (pour identifier le signataire)."""
    der = cle_publique.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


# ---------------------------------------------------------------------------
# Signature
# ---------------------------------------------------------------------------
def _controler_fichier(chemin: str) -> None:
    """Contrôles communs avant lecture : existence et type (pas un dossier)."""
    if os.path.isdir(chemin):
        raise ValueError(f"« {chemin} » est un dossier, pas un fichier.")
    if not os.path.exists(chemin):
        raise FileNotFoundError(2, "Fichier introuvable", chemin)


def _signer_empreinte(
    empreinte: bytes,
    nom_fichier: str,
    taille_fichier: int,
    cle_privee: rsa.RSAPrivateKey,
    signataire: str,
) -> dict:
    """Signe une empreinte SHA-256 et retourne le contenu du fichier .sig."""
    signature = cle_privee.sign(
        empreinte, _padding_pss(), utils.Prehashed(hashes.SHA256())
    )
    return {
        "algorithme": ALGORITHME,
        "fichier": nom_fichier,
        "taille_fichier": taille_fichier,
        "sha256": empreinte.hex(),
        "signataire": signataire,
        "cle_publique_sha256": empreinte_cle_publique(cle_privee.public_key()),
        "taille_cle": cle_privee.key_size,
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def signer_donnees(
    donnees: bytes,
    nom_fichier: str,
    cle_privee: rsa.RSAPrivateKey,
    signataire: str = "",
) -> dict:
    """Signe des octets en mémoire et retourne le contenu du fichier .sig.

    Lève ValueError si les données sont vides.
    """
    if not donnees:
        raise ValueError(MSG_FICHIER_VIDE)
    return _signer_empreinte(
        sha256_donnees(donnees), nom_fichier, len(donnees), cle_privee, signataire
    )


def signer_fichier(
    chemin_fichier: str,
    cle_privee: rsa.RSAPrivateKey,
    chemin_signature: str | None = None,
    signataire: str = "",
) -> str:
    """Signe un fichier et écrit la signature dans un fichier .sig (JSON).

    Retourne le chemin du fichier de signature créé. Lève ValueError si le
    fichier est vide ou si le chemin désigne un dossier.
    """
    _controler_fichier(chemin_fichier)
    taille = os.path.getsize(chemin_fichier)
    if taille == 0:
        raise ValueError(MSG_FICHIER_VIDE)
    contenu = _signer_empreinte(
        sha256_fichier(chemin_fichier),
        os.path.basename(chemin_fichier),
        taille,
        cle_privee,
        signataire,
    )
    if chemin_signature is None:
        chemin_signature = chemin_fichier + EXTENSION_SIGNATURE
    with open(chemin_signature, "w", encoding="utf-8") as f:
        json.dump(contenu, f, indent=2, ensure_ascii=False)
    return chemin_signature


# ---------------------------------------------------------------------------
# Vérification
# ---------------------------------------------------------------------------
@dataclass
class ResultatVerification:
    valide: bool
    message: str
    sha256_actuel: str
    sha256_signe: str
    infos: dict
    avertissements: list[str] = field(default_factory=list)
    cle_concorde: bool | None = None  # None : empreinte de clé absente du .sig

    @property
    def fichier_modifie(self) -> bool:
        return self.sha256_actuel != self.sha256_signe


def valider_infos_signature(contenu: object) -> dict:
    """Contrôle la structure du contenu d'un fichier .sig."""
    if not isinstance(contenu, dict):
        raise ValueError("Fichier de signature invalide.")
    champs = {"algorithme", "sha256", "signature"}
    manquants = champs - contenu.keys()
    if manquants:
        raise ValueError(f"Fichier de signature invalide, champs manquants : {manquants}")
    if contenu["algorithme"] != ALGORITHME:
        raise ValueError(f"Algorithme non supporté : {contenu['algorithme']}")
    if not isinstance(contenu["sha256"], str) or not _HEX64.fullmatch(contenu["sha256"]):
        raise ValueError(
            "Fichier de signature corrompu : l'empreinte SHA-256 doit faire "
            "64 caractères hexadécimaux."
        )
    if not isinstance(contenu["signature"], str) or not contenu["signature"]:
        raise ValueError("Fichier de signature corrompu : la signature est vide.")
    taille = contenu.get("taille_fichier")
    if taille is not None and (not isinstance(taille, int) or isinstance(taille, bool) or taille < 0):
        raise ValueError("Fichier de signature corrompu : taille de fichier invalide.")
    return contenu


def lire_signature(chemin_signature: str) -> dict:
    if os.path.isdir(chemin_signature):
        raise ValueError(f"« {chemin_signature} » est un dossier, pas un fichier de signature.")
    if os.path.exists(chemin_signature) and os.path.getsize(chemin_signature) == 0:
        raise ValueError("Le fichier de signature est vide.")
    with open(chemin_signature, "r", encoding="utf-8") as f:
        try:
            contenu = json.load(f)
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ValueError("Fichier de signature illisible (JSON invalide).") from e
    return valider_infos_signature(contenu)


def _avertissements(
    infos: dict,
    nom_fichier: str | None,
    taille_fichier: int | None,
    cle_concorde: bool | None,
) -> list[str]:
    """Incohérences à signaler à l'utilisateur, même si la signature est valide."""
    avert = []
    if taille_fichier == 0:
        avert.append("Le fichier vérifié est vide.")
    taille_signee = infos.get("taille_fichier")
    if taille_fichier is not None and taille_signee is not None and taille_signee != taille_fichier:
        avert.append(
            f"Taille différente : {taille_signee} octets attendus, {taille_fichier} reçus "
            "(fichier modifié ou tronqué)."
        )
    nom_signe = infos.get("fichier")
    if nom_fichier and nom_signe and os.path.basename(nom_fichier) != nom_signe:
        avert.append(f"Cette signature a été faite pour « {nom_signe} », pas pour « {os.path.basename(nom_fichier)} ».")
    if cle_concorde is False:
        avert.append("Cette clé publique n'est pas celle qui a servi à signer.")
    return avert


def verifier_empreinte(
    empreinte: bytes,
    infos: dict,
    cle_publique: rsa.RSAPublicKey,
    nom_fichier: str | None = None,
    taille_fichier: int | None = None,
) -> ResultatVerification:
    """Vérifie une empreinte SHA-256 contre le contenu d'un fichier .sig.

    `nom_fichier` et `taille_fichier` (facultatifs) servent à détecter une
    signature appliquée au mauvais fichier ou un fichier tronqué.
    """
    infos = valider_infos_signature(infos)
    sha_actuel = empreinte.hex()
    sha_signe = infos["sha256"].lower()
    emp_signee = infos.get("cle_publique_sha256")
    cle_concorde = None if not emp_signee else emp_signee == empreinte_cle_publique(cle_publique)
    avert = _avertissements(infos, nom_fichier, taille_fichier, cle_concorde)

    def resultat(valide: bool, msg: str) -> ResultatVerification:
        return ResultatVerification(valide, msg, sha_actuel, sha_signe, infos, avert, cle_concorde)

    try:
        signature = base64.b64decode(infos["signature"], validate=True)
    except (binascii.Error, ValueError, TypeError):
        return resultat(False, "ÉCHEC : fichier de signature corrompu (base64 invalide).")

    try:
        cle_publique.verify(
            signature, empreinte, _padding_pss(), utils.Prehashed(hashes.SHA256())
        )
    except InvalidSignature:
        if sha_actuel != sha_signe:
            msg = "ÉCHEC : le fichier a été MODIFIÉ depuis sa signature."
        elif cle_concorde is False:
            msg = "ÉCHEC : cette clé publique n'est pas celle du signataire."
        else:
            msg = "ÉCHEC : signature invalide (falsifiée ou corrompue)."
        return resultat(False, msg)

    return resultat(True, "SUCCÈS : signature valide, le fichier est intègre et authentique.")


def verifier_donnees(
    donnees: bytes,
    infos: dict,
    cle_publique: rsa.RSAPublicKey,
    nom_fichier: str | None = None,
) -> ResultatVerification:
    """Vérifie des octets en mémoire."""
    return verifier_empreinte(sha256_donnees(donnees), infos, cle_publique,
                              nom_fichier, len(donnees))


def verifier_fichier(
    chemin_fichier: str,
    cle_publique: rsa.RSAPublicKey,
    chemin_signature: str | None = None,
) -> ResultatVerification:
    """Vérifie l'intégrité et l'authenticité d'un fichier."""
    _controler_fichier(chemin_fichier)
    if chemin_signature is None:
        chemin_signature = chemin_fichier + EXTENSION_SIGNATURE
    if not os.path.exists(chemin_signature):
        raise ValueError(
            f"Aucune signature trouvée pour « {os.path.basename(chemin_fichier)} » "
            f"(attendu : {chemin_signature})."
        )
    infos = lire_signature(chemin_signature)
    return verifier_empreinte(sha256_fichier(chemin_fichier), infos, cle_publique,
                              chemin_fichier, os.path.getsize(chemin_fichier))
