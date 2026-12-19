"""
Signatures « réelles », reconnues par d'autres logiciels que cet outil.

Une signature RSA brute (fichier .sig de crypto_core) ne dit pas QUI a signé :
Windows et les lecteurs PDF exigent un certificat X.509, qui lie la clé
publique à une identité. Ce module :

    - fait émettre par l'autorité de la plateforme (module autorite) un
      certificat X.509 pour une clé RSA, l'exporte en .cer et en .pfx (PKCS#12) ;
    - signe selon le format du fichier :
        * PDF                      -> signature PAdES intégrée au PDF
                                      (panneau « Signatures » d'Acrobat / Edge) ;
        * .exe, .dll, .msi, .ps1…  -> signature Authenticode intégrée
                                      (onglet « Signatures numériques » de Windows) ;
        * tout autre fichier       -> signature CMS/PKCS#7 détachée (.p7s),
                                      un .txt n'ayant aucun endroit où la ranger ;
    - analyse un fichier reçu et liste les signatures qu'il contient ; une
      signature est approuvée si son certificat remonte à l'autorité de la
      plateforme ou à une autorité reconnue du système.

Le cœur mathématique reste le même que crypto_core : SHA-256 puis RSA.
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import json
import logging
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
from io import BytesIO

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from . import autorite
from . import crypto_core as cc
from . import revocation

# Extensions signées par Authenticode (gérées par les SIP de Windows).
EXT_AUTHENTICODE = {
    ".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".efi",
    ".msi", ".msp", ".mst", ".cab", ".cat", ".appx", ".msix",
    ".ps1", ".psm1", ".psd1", ".ps1xml", ".vbs", ".wsf", ".js",
}
OID_SIGNATURE_DOCUMENT = ObjectIdentifier("1.3.6.1.4.1.311.10.3.12")  # Microsoft Document Signing
_SANS_FENETRE = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# pyHanko journalise chaque certificat non approuvé avec sa trace complète :
# c'est un résultat attendu ici (rapporté à l'utilisateur), pas une erreur.
for _journal in ("pyhanko", "pyhanko_certvalidator"):
    logging.getLogger(_journal).setLevel(logging.CRITICAL)


class ErreurSignature(Exception):
    """Erreur présentable telle quelle à l'utilisateur."""


def type_fichier(nom: str, donnees: bytes | None = None) -> str:
    """'pdf', 'authenticode' ou 'autre' (signature détachée .p7s)."""
    ext = os.path.splitext(nom or "")[1].lower()
    if ext == ".pdf" or (donnees is not None and donnees[:5] == b"%PDF-"):
        return "pdf"
    if ext in EXT_AUTHENTICODE:
        return "authenticode"
    return "autre"


# ---------------------------------------------------------------------------
# Certificats
# ---------------------------------------------------------------------------
def _extensions_signataire(publique: rsa.RSAPublicKey) -> list:
    """Usages d'un certificat de signataire : pas une autorité (CA=false), pas
    d'« authentification serveur » ; il ne peut servir qu'à signer des fichiers."""
    return [
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (x509.KeyUsage(
            digital_signature=True, content_commitment=True, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False,
        ), True),
        (x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.CODE_SIGNING,
            ExtendedKeyUsageOID.EMAIL_PROTECTION,
            OID_SIGNATURE_DOCUMENT,
        ]), False),
        (x509.SubjectKeyIdentifier.from_public_key(publique), False),
    ]


def creer_certificat(
    cle_privee: rsa.RSAPrivateKey,
    nom: str,
    organisation: str | None = None,
    jours: int = 3 * 365,
    auto_signe: bool = False,
) -> x509.Certificate:
    """Certificat de signature pour `cle_privee`.

    Par défaut il est émis (signé) par l'autorité de la plateforme : toute
    signature faite avec est alors reconnue, et révocable. `auto_signe=True`
    produit un certificat qui ne garantit rien (usage hors ligne, tests).
    """
    nom = (nom or "").strip() or "Signataire"
    attributs = [x509.NameAttribute(NameOID.COMMON_NAME, nom[:64])]
    if organisation:
        attributs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organisation[:64]))
    sujet = x509.Name(attributs)
    publique = cle_privee.public_key()
    extensions = _extensions_signataire(publique)
    if not auto_signe:
        try:
            return autorite.emettre(publique, extensions, sujet, jours)
        except autorite.AutoriteIndisponible as e:
            raise ErreurSignature(str(e)) from None
    maintenant = dt.datetime.now(dt.timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(sujet)
        .issuer_name(sujet)
        .public_key(publique)
        .serial_number(x509.random_serial_number())
        .not_valid_before(maintenant - dt.timedelta(hours=1))
        .not_valid_after(maintenant + dt.timedelta(days=jours))
    )
    for ext, critique in extensions:
        b = b.add_extension(ext, critical=critique)
    b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(publique), critical=False)
    return b.sign(cle_privee, hashes.SHA256())


def certificat_en_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def certificat_en_der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def certificat_depuis_octets(donnees: bytes) -> x509.Certificate:
    """Lit un certificat PEM ou DER (.cer, .crt)."""
    try:
        if b"-----BEGIN CERTIFICATE-----" in donnees:
            return x509.load_pem_x509_certificate(donnees)
        return x509.load_der_x509_certificate(donnees)
    except ValueError:
        raise ErreurSignature("Certificat illisible.") from None


def exporter_pfx(
    cle_privee: rsa.RSAPrivateKey,
    cert: x509.Certificate,
    mot_de_passe: str | None,
    nom: str = "Signature numerique",
    compatible: bool = False,
) -> bytes:
    """Fichier .pfx (clé privée + certificat), importable dans Windows.

    `compatible` choisit le chiffrement 3DES/SHA-1 que comprennent tous les
    outils Windows ; sinon AES-256 (Windows 10 1709 et plus récents).
    """
    if not mot_de_passe:
        chiffrement = serialization.NoEncryption()
    elif compatible:
        chiffrement = (
            serialization.PrivateFormat.PKCS12.encryption_builder()
            .kdf_rounds(2048)
            .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())
            .build(mot_de_passe.encode())
        )
    else:
        chiffrement = (
            serialization.PrivateFormat.PKCS12.encryption_builder()
            .kdf_rounds(100_000)
            .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
            .hmac_hash(hashes.SHA256())
            .build(mot_de_passe.encode())
        )
    # Joindre la racine de l'autorité : Windows et Acrobat reconstruisent ainsi la chaîne.
    chaine = [autorite.certificat()] if autorite.est_emis_par_autorite(cert) else None
    return pkcs12.serialize_key_and_certificates(nom.encode(), cle_privee, cert, chaine, chiffrement)


def charger_pfx(donnees: bytes, mot_de_passe: str | None) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    try:
        cle, cert, _ = pkcs12.load_key_and_certificates(
            donnees, mot_de_passe.encode() if mot_de_passe else None
        )
    except ValueError:
        if not mot_de_passe:
            raise ErreurSignature("Ce fichier .pfx est protégé : saisissez son mot de passe.") from None
        raise ErreurSignature("Fichier .pfx illisible ou mot de passe incorrect.") from None
    if cle is None or cert is None:
        raise ErreurSignature("Le fichier .pfx doit contenir une clé privée et son certificat.")
    if not isinstance(cle, rsa.RSAPrivateKey):
        raise ErreurSignature("Seules les clés RSA sont prises en charge.")
    return cle, cert


def _nom_commun(nom: x509.Name) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        valeurs = nom.get_attributes_for_oid(oid)
        if valeurs:
            return str(valeurs[0].value)
    return nom.rfc4514_string() or "?"


def info_certificat(cert: x509.Certificate) -> dict:
    return {
        "titulaire": _nom_commun(cert.subject),
        "emetteur": _nom_commun(cert.issuer),
        "sujet_complet": cert.subject.rfc4514_string(),
        "serie": format(cert.serial_number, "x"),
        "debut": cert.not_valid_before_utc.isoformat(timespec="seconds"),
        "fin": cert.not_valid_after_utc.isoformat(timespec="seconds"),
        "empreinte_sha1": cert.fingerprint(hashes.SHA1()).hex().upper(),  # « Empreinte numérique » de Windows
        "empreinte_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "auto_signe": cert.subject == cert.issuer,
    }


# ---------------------------------------------------------------------------
# Confiance
# ---------------------------------------------------------------------------
def racines_windows() -> list[bytes]:
    """Racines de confiance (DER) : système + autorité de la plateforme."""
    return [certificat_en_der(c) for c in revocation.racines()]


def est_approuve(cert: x509.Certificate) -> bool:
    """Vrai si le certificat remonte à une racine de confiance."""
    if certificat_en_der(cert) in set(racines_windows()):
        return True
    try:
        _chaine, approuvee = revocation.construire_chaine(cert, telecharger=False)
    except Exception:  # noqa: BLE001
        return False
    return approuvee


def etat_confiance(cert: x509.Certificate) -> dict:
    """Résumé affiché à côté de la clé active."""
    if autorite.est_emis_par_autorite(cert):
        rev = autorite.etat(cert)
        if rev["etat"] == "revoque":
            return {"etat": "revoque", "approuve": False,
                    "detail": f"Certificat {rev['detail']} : ses signatures ne sont plus valides."}
        return {"etat": "plateforme", "approuve": True,
                "detail": "Émis par l'autorité de la plateforme : vos signatures sont reconnues "
                          "et peuvent être révoquées en cas de compromission."}
    if est_approuve(cert):
        return {"etat": "reconnu", "approuve": True,
                "detail": "Émis par une autorité de certification reconnue."}
    if cert.subject == cert.issuer:
        return {"etat": "auto_signe", "approuve": False,
                "detail": "Certificat auto-signé : rien ne garantit l'identité du signataire. "
                          "Créez une clé ici pour obtenir un certificat de l'autorité."}
    return {"etat": "inconnu", "approuve": False,
            "detail": "Émis par une autorité qui n'est pas reconnue ici."}


# ---------------------------------------------------------------------------
# Signature
# ---------------------------------------------------------------------------
def _signataire_pyhanko(cle: rsa.RSAPrivateKey, cert: x509.Certificate):
    from asn1crypto import keys as a_keys
    from asn1crypto import x509 as a_x509
    from pyhanko.sign import signers
    from pyhanko_certvalidator.registry import SimpleCertificateStore

    cert_a = a_x509.Certificate.load(certificat_en_der(cert))
    cle_a = a_keys.PrivateKeyInfo.load(cle.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    certs = [cert_a]
    # La racine de l'autorité voyage avec la signature : un lecteur PDF peut
    # reconstruire la chaîne (il ne l'approuvera que si la racine est installée).
    if autorite.est_emis_par_autorite(cert):
        certs.append(a_x509.Certificate.load(certificat_en_der(autorite.certificat())))
    return signers.SimpleSigner(
        signing_cert=cert_a, signing_key=cle_a,
        cert_registry=SimpleCertificateStore.from_certs(certs),
    )


def signer_pdf(
    donnees: bytes,
    cle: rsa.RSAPrivateKey,
    cert: x509.Certificate,
    motif: str = "",
    lieu: str = "",
) -> bytes:
    """Ajoute une signature PAdES (invisible) au PDF, par mise à jour incrémentale."""
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign import signers
    from pyhanko.sign.fields import SigSeedSubFilter

    try:
        lecteur = PdfFileReader(BytesIO(donnees), strict=False)
        existantes = len(lecteur.embedded_signatures)
        ecrivain = IncrementalPdfFileWriter(BytesIO(donnees), strict=False)
    except Exception as e:  # noqa: BLE001 — pyhanko lève plusieurs types
        raise ErreurSignature(f"PDF illisible : {e}") from None
    if ecrivain.security_handler is not None:
        raise ErreurSignature("Ce PDF est chiffré par mot de passe : impossible de le signer.")
    meta = signers.PdfSignatureMetadata(
        field_name=f"Signature{existantes + 1}",
        md_algorithm="sha256",
        subfilter=SigSeedSubFilter.PADES,
        reason=motif or None,
        location=lieu or None,
        name=_nom_commun(cert.subject),
    )
    sortie = signers.sign_pdf(ecrivain, meta, signer=_signataire_pyhanko(cle, cert))
    return sortie.getvalue()


def signer_cms(donnees: bytes, cle: rsa.RSAPrivateKey, cert: x509.Certificate) -> bytes:
    """Signature CMS/PKCS#7 détachée (contenu du fichier .p7s, DER)."""
    if not donnees:
        raise ErreurSignature(cc.MSG_FICHIER_VIDE)
    from pyhanko.sign.signers.pdf_cms import PdfCMSSignedAttributes

    signataire = _signataire_pyhanko(cle, cert)
    attributs = PdfCMSSignedAttributes(signing_time=dt.datetime.now(dt.timezone.utc))
    info = asyncio.run(signataire.async_sign_general_data(
        donnees, "sha256", detached=True, signed_attr_settings=attributs
    ))
    return info.dump()


def _powershell(script: str, env: dict) -> dict:
    """Exécute un script PowerShell qui écrit un objet JSON sur sa sortie."""
    if sys.platform != "win32":
        raise ErreurSignature("Les signatures Authenticode nécessitent Windows.")
    r = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script],
        capture_output=True, timeout=120, env={**os.environ, **env},
        creationflags=_SANS_FENETRE,
    )
    sortie = r.stdout.decode("utf-8", "replace").strip()
    try:
        return json.loads(sortie.splitlines()[-1]) if sortie else {}
    except (json.JSONDecodeError, IndexError):
        erreur = r.stderr.decode("utf-8", "replace").strip() or sortie
        raise ErreurSignature(f"Échec de PowerShell : {erreur[:300]}") from None


_PS_SIGNER = r"""
$ErrorActionPreference = 'Stop'
try {
  $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
  $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2($env:SIG_PFX, $env:SIG_MDP, $flags)
  $r = Set-AuthenticodeSignature -LiteralPath $env:SIG_FICHIER -Certificate $c -HashAlgorithm SHA256
  $ok = $r.SignerCertificate -ne $null
  @{ ok = $ok; statut = [string]$r.Status; message = $r.StatusMessage } | ConvertTo-Json -Compress
} catch {
  @{ ok = $false; statut = 'Erreur'; message = $_.Exception.Message } | ConvertTo-Json -Compress
}
"""


def signer_authenticode(donnees: bytes, nom_fichier: str, cle: rsa.RSAPrivateKey, cert: x509.Certificate) -> bytes:
    """Signature Authenticode intégrée (outil intégré de Windows, Set-AuthenticodeSignature)."""
    ext = os.path.splitext(nom_fichier)[1].lower() or ".exe"
    mdp = secrets.token_urlsafe(24)
    with tempfile.TemporaryDirectory() as d:
        fichier = os.path.join(d, "fichier" + ext)
        pfx = os.path.join(d, "cle.pfx")
        with open(fichier, "wb") as f:
            f.write(donnees)
        with open(pfx, "wb") as f:
            f.write(exporter_pfx(cle, cert, mdp, compatible=True))
        r = _powershell(_PS_SIGNER, {"SIG_PFX": pfx, "SIG_MDP": mdp, "SIG_FICHIER": fichier})
        if not r.get("ok"):
            msg = r.get("message") or r.get("statut") or "erreur inconnue"
            raise ErreurSignature(f"Windows n'a pas pu signer ce fichier : {msg}")
        with open(fichier, "rb") as f:
            signe = f.read()
    if signe == donnees:
        raise ErreurSignature("Windows n'a pas pu signer ce fichier (format non reconnu ou corrompu).")
    return signe


def signer(
    donnees: bytes,
    nom_fichier: str,
    cle: rsa.RSAPrivateKey,
    cert: x509.Certificate,
    motif: str = "",
) -> dict:
    """Signe selon le format. Retourne {type, nom, contenu (octets), format}."""
    if not donnees:
        raise ErreurSignature(cc.MSG_FICHIER_VIDE)
    nom = os.path.basename(nom_fichier or "document")
    t = type_fichier(nom, donnees)
    if t == "pdf":
        base, ext = os.path.splitext(nom)
        return {"type": "pdf", "format": "PAdES (signature intégrée au PDF)",
                "nom": f"{base}-signe{ext or '.pdf'}", "contenu": signer_pdf(donnees, cle, cert, motif)}
    if t == "authenticode" and sys.platform == "win32":
        base, ext = os.path.splitext(nom)
        return {"type": "authenticode", "format": "Authenticode (signature intégrée, reconnue par Windows)",
                "nom": f"{base}-signe{ext}", "contenu": signer_authenticode(donnees, nom, cle, cert)}
    fmt = "CMS / PKCS#7 détachée"
    if t == "authenticode":  # serveur hors Windows : pas d'outil Authenticode
        fmt += " (la signature intégrée Authenticode nécessite la version Windows locale)"
    return {"type": "cms", "format": fmt,
            "nom": f"{nom}.p7s", "contenu": signer_cms(donnees, cle, cert)}


# ---------------------------------------------------------------------------
# Analyse d'un fichier reçu
# ---------------------------------------------------------------------------
def _contexte_validation():
    from asn1crypto import x509 as a_x509
    from pyhanko_certvalidator import ValidationContext

    racines = []
    for der in racines_windows():
        try:
            racines.append(a_x509.Certificate.load(der))
        except ValueError:
            pass
    return ValidationContext(trust_roots=racines, allow_fetching=False)


def _cert_pyhanko_info(cert_a) -> dict:
    return info_certificat(x509.load_der_x509_certificate(cert_a.dump()))


def _date(d) -> str | None:
    return d.isoformat(timespec="seconds") if d else None


def _confiance(entree: dict, cert_der: bytes | None, extras_der: list[bytes], date) -> bool | None:
    """Chaîne de certification + révocation (OCSP / CRL). Retourne « chaîne approuvée »."""
    if not cert_der:
        return None
    try:
        feuille = x509.load_der_x509_certificate(cert_der)
        extras = []
        for der in extras_der:
            try:
                extras.append(x509.load_der_x509_certificate(der))
            except ValueError:
                pass
        conf = revocation.analyser_chaine(feuille, extras, date)
    except Exception as e:  # noqa: BLE001 — le contrôle réseau ne doit jamais casser l'analyse
        entree["revocation"] = {"etat": "inconnu", "detail": f"Contrôle impossible : {str(e)[:120]}"}
        return None
    entree["chaine"] = conf["chaine"]
    entree["revocation"] = conf["revocation"]
    return conf["approuvee"]


def _verdict(integre: bool, valide: bool, approuve: bool, revoc: dict | None = None) -> tuple[str, str]:
    if not integre:
        return "modifie", "Le fichier a été modifié après la signature."
    if not valide:
        return "invalide", "Signature invalide (falsifiée ou certificat inutilisable)."
    if revoc and revoc.get("etat") == "revoque":
        return "revoque", f"Certificat révoqué : {revoc['detail']}"
    if not approuve:
        return "non_approuve", ("Signature mathématiquement valide, mais le certificat n'est émis "
                                "ni par l'autorité de la plateforme ni par une autorité reconnue : "
                                "l'identité du signataire n'est pas garantie.")
    return "valide", "Signature valide : fichier intact et signataire approuvé."


def _analyser_pdf(donnees: bytes) -> tuple[list[dict], str | None]:
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature

    try:
        lecteur = PdfFileReader(BytesIO(donnees), strict=False)
        sigs = list(lecteur.embedded_signatures)
    except Exception as e:  # noqa: BLE001
        return [], f"PDF illisible : {e}"
    resultats = []
    contexte = _contexte_validation()
    for sig in sigs:
        entree = {"format": "PAdES (intégrée au PDF)", "champ": sig.field_name}
        try:
            st = validate_pdf_signature(sig, contexte)
            integre = bool(st.intact)
            valide = bool(st.intact and st.valid)
            extras = [c.chosen.dump() for c in sig.signed_data["certificates"] or []]
            approuve = _confiance(entree, st.signing_cert.dump(), extras, st.signer_reported_dt)
            if approuve is None:
                approuve = bool(st.trusted)
            couverture = getattr(st.coverage, "name", str(st.coverage))
            entree.update({
                "certificat": _cert_pyhanko_info(st.signing_cert),
                "date": _date(st.signer_reported_dt),
                "algorithme": f"{st.md_algorithm.upper()} + {st.pkcs7_signature_mechanism}",
                "couverture": "Document entier" if couverture == "ENTIRE_FILE" else
                              "Document entier lors de la signature (modifié ensuite par mise à jour)"
                              if couverture == "ENTIRE_REVISION" else couverture,
            })
            if couverture != "ENTIRE_FILE" and integre and valide:
                entree["avertissement"] = "Le PDF a reçu des ajouts après cette signature."
        except Exception as e:  # noqa: BLE001
            integre, valide, approuve = False, False, False
            entree["erreur"] = str(e)[:200]
        entree["statut"], entree["message"] = _verdict(integre, valide, approuve, entree.get("revocation"))
        resultats.append(entree)
    return resultats, None


_PS_LIRE = r"""
try {
  $s = Get-AuthenticodeSignature -LiteralPath $env:SIG_FICHIER
  $c = $s.SignerCertificate
  $o = @{ statut = [string]$s.Status; message = $s.StatusMessage; type = [string]$s.SignatureType }
  if ($c) {
    $o.der = [Convert]::ToBase64String($c.RawData)
    # Chaîne construite par Windows (intermédiaires du magasin ou téléchargés).
    # La révocation est contrôlée ensuite en Python (OCSP puis CRL).
    $ch = New-Object Security.Cryptography.X509Certificates.X509Chain
    $ch.ChainPolicy.RevocationMode = 'NoCheck'
    [void]$ch.Build($c)
    $o.chaine = @($ch.ChainElements | ForEach-Object { [Convert]::ToBase64String($_.Certificate.RawData) })
  }
  if ($s.TimeStamperCertificate) { $o.horodatage = $s.TimeStamperCertificate.Subject }
  $o | ConvertTo-Json -Compress
} catch {
  @{ statut = 'Erreur'; message = $_.Exception.Message } | ConvertTo-Json -Compress
}
"""


def _analyser_authenticode(donnees: bytes, nom: str) -> tuple[list[dict], str | None]:
    ext = os.path.splitext(nom)[1].lower() or ".exe"
    with tempfile.TemporaryDirectory() as d:
        fichier = os.path.join(d, "fichier" + ext)
        with open(fichier, "wb") as f:
            f.write(donnees)
        r = _powershell(_PS_LIRE, {"SIG_FICHIER": fichier})
    statut = r.get("statut")
    if statut == "NotSigned" or (not r.get("der") and statut in (None, "UnknownError")):
        return [], None
    if statut == "Erreur":
        return [], f"Lecture impossible : {r.get('message')}"
    message = (r.get("message") or "").replace(fichier, nom)
    entree = {"format": "Authenticode (intégrée, Windows)", "message_windows": message}
    if r.get("der"):
        der = base64.b64decode(r["der"])
        entree["certificat"] = info_certificat(x509.load_der_x509_certificate(der))
        chaine = r.get("chaine") or []
        if isinstance(chaine, str):
            chaine = [chaine]
        _confiance(entree, der, [base64.b64decode(c) for c in chaine], None)
    if r.get("horodatage"):
        entree["horodatage"] = r["horodatage"]
    integre = statut != "HashMismatch"
    valide = statut in ("Valid", "NotTrusted", "UnknownError")
    approuve = statut == "Valid"  # verdict de Windows, qui fait foi pour Authenticode
    entree["statut"], entree["message"] = _verdict(integre, valide, approuve, entree.get("revocation"))
    if statut not in ("Valid", "HashMismatch", "NotTrusted", "UnknownError"):
        entree["statut"], entree["message"] = "invalide", f"Windows : {message or statut}"
    return [entree], None


def _analyser_cms(donnees: bytes, p7s: bytes) -> dict:
    from asn1crypto import cms
    from pyhanko.sign.validation import async_validate_detached_cms

    entree = {"format": "CMS / PKCS#7 détachée (.p7s)"}
    try:
        info = cms.ContentInfo.load(p7s)
        signed = info["content"]
        _ = signed["signer_infos"][0]
    except Exception:  # noqa: BLE001
        entree.update(statut="invalide", message="Fichier .p7s illisible ou corrompu.")
        return entree
    try:
        st = asyncio.run(async_validate_detached_cms(
            donnees, signed, signer_validation_context=_contexte_validation()
        ))
        integre, valide = bool(st.intact), bool(st.intact and st.valid)
        extras = [c.chosen.dump() for c in signed["certificates"] or []]
        approuve = _confiance(entree, st.signing_cert.dump(), extras, getattr(st, "signer_reported_dt", None))
        if approuve is None:
            approuve = bool(st.trusted)
        entree.update({
            "certificat": _cert_pyhanko_info(st.signing_cert),
            "date": _date(getattr(st, "signer_reported_dt", None)),
            "algorithme": f"{st.md_algorithm.upper()} + {st.pkcs7_signature_mechanism}",
        })
    except Exception as e:  # noqa: BLE001
        integre = valide = approuve = False
        entree["erreur"] = str(e)[:200]
    entree["statut"], entree["message"] = _verdict(integre, valide, approuve, entree.get("revocation"))
    return entree


def lire_p7s(p7s: bytes) -> dict | None:
    """Certificat et date d'une signature .p7s, sans le fichier d'origine."""
    from asn1crypto import cms

    try:
        signed = cms.ContentInfo.load(p7s)["content"]
        si = signed["signer_infos"][0]
        sid = si["sid"].chosen
        cert = None
        for c in signed["certificates"]:
            c = c.chosen
            if getattr(sid, "native", None) and isinstance(sid, cms.IssuerAndSerialNumber):
                if c.serial_number == sid["serial_number"].native:
                    cert = c
                    break
            elif c.key_identifier == sid.native:
                cert = c
                break
        date = None
        for attr in si["signed_attrs"]:
            if attr["type"].native == "signing_time":
                date = attr["values"][0].native
        return {
            "certificat": _cert_pyhanko_info(cert) if cert else None,
            "date": _date(date),
        }
    except Exception:  # noqa: BLE001
        return None


def _est_p7s(octets: bytes) -> bool:
    return len(octets) > 2 and octets[0] == 0x30


def analyser(
    donnees: bytes,
    nom: str,
    signature: bytes | None = None,
    nom_signature: str | None = None,
) -> dict:
    """Liste les signatures d'un fichier : intégrées, ou fournies à part (.p7s / .sig)."""
    nom = os.path.basename(nom or "document")
    t = type_fichier(nom, donnees)
    rapport = {
        "fichier": nom, "taille": len(donnees), "type": t,
        "sha256": hashlib.sha256(donnees).hexdigest(),
        "signatures": [], "remarques": [],
    }
    if not donnees:
        rapport["remarques"].append("Le fichier est vide.")

    # Le fichier déposé est lui-même une signature détachée ?
    if signature is None and nom.lower().endswith((".p7s", ".p7m")) and _est_p7s(donnees):
        info = lire_p7s(donnees)
        if info:
            rapport["type"] = "signature_seule"
            rapport["signatures"].append({
                "format": "CMS / PKCS#7 détachée (.p7s)", **info, "statut": "a_completer",
                "message": "C'est un fichier de signature : ajoutez le document d'origine pour la vérifier.",
            })
            return rapport

    if t == "pdf":
        sigs, erreur = _analyser_pdf(donnees)
        rapport["signatures"] += sigs
        if erreur:
            rapport["remarques"].append(erreur)
    elif t == "authenticode":
        try:
            sigs, erreur = _analyser_authenticode(donnees, nom)
        except ErreurSignature as e:
            sigs, erreur = [], str(e)
        rapport["signatures"] += sigs
        if erreur:
            rapport["remarques"].append(erreur)

    if signature is not None:
        if _est_p7s(signature):
            entree = _analyser_cms(donnees, signature)
            nom_signe = _nom_document_signe(nom_signature)
        else:
            entree = _analyser_sig_json(donnees, nom, signature)
            nom_signe = (entree.get("infos_sig") or {}).get("fichier") or _nom_document_signe(nom_signature)
        _comparer_noms(entree, nom, nom_signe)
        rapport["signatures"].append(entree)

    if not rapport["signatures"]:
        if t == "autre":
            rapport["remarques"].append(
                "Ce type de fichier ne peut pas contenir de signature intégrée : "
                "ajoutez sa signature détachée (.p7s ou .sig) pour la vérifier."
            )
        else:
            rapport["remarques"].append("Aucune signature intégrée dans ce fichier.")
    return rapport


def _nom_document_signe(nom_signature: str | None) -> str | None:
    """« contrat.pdf.p7s » -> « contrat.pdf » : un .p7s ne stocke pas le nom du fichier signé,
    mais l'outil le nomme d'après lui."""
    if not nom_signature:
        return None
    base = os.path.basename(nom_signature)
    racine, ext = os.path.splitext(base)
    if ext.lower() in (".p7s", ".p7m", ".sig") and os.path.splitext(racine)[1]:
        return racine
    return None


def _comparer_noms(entree: dict, nom: str, nom_signe: str | None) -> None:
    """Distingue « fichier modifié » de « signature d'un autre fichier »."""
    if not nom_signe or nom_signe.lower() == nom.lower():
        return
    if entree.get("statut") == "modifie":
        entree["statut"] = "autre_fichier"
        entree["message"] = (f"Cette signature a été faite pour « {nom_signe} », pas pour « {nom} » : "
                             "le contenu ne correspond pas, ce n'est pas le document signé.")
    elif entree.get("statut") in ("valide", "non_approuve", "cle_requise"):
        entree["avertissement"] = (f"Contenu identique, mais la signature porte le nom « {nom_signe} » "
                                   "(fichier renommé ?).")


def _analyser_sig_json(donnees: bytes, nom: str, signature: bytes) -> dict:
    """Ancien format .sig (RSA brut, sans certificat) : on ne peut que comparer l'empreinte."""
    entree = {"format": "RSA-PSS (.sig, sans certificat)"}
    try:
        infos = cc.valider_infos_signature(json.loads(signature.decode("utf-8")))
    except (ValueError, UnicodeDecodeError) as e:
        entree.update(statut="invalide", message=f"Fichier de signature illisible : {e}")
        return entree
    entree.update({
        "certificat": {"titulaire": infos.get("signataire") or "Anonyme", "emetteur": "—"},
        "date": infos.get("date"),
        "algorithme": infos.get("algorithme"),
        "sha256_signe": infos["sha256"].lower(),
        "infos_sig": infos,
    })
    if hashlib.sha256(donnees).hexdigest() != infos["sha256"].lower():
        entree["statut"], entree["message"] = "modifie", "Le fichier a été modifié depuis sa signature."
    else:
        entree["statut"] = "cle_requise"
        entree["message"] = ("Empreinte identique. Ce format ne contient pas de certificat : "
                             "chargez la clé publique du signataire pour prouver qui a signé.")
    return entree
