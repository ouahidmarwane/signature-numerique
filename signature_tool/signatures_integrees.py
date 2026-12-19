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
                                      hors Windows, les exécutables (.exe, .dll…)
                                      sont signés en Python (module authenticode) ;
        * Word, Excel, PowerPoint  -> signature XML-DSig intégrée au paquet
                                      (volet « Signatures » d'Office) ;
        * tout autre fichier       -> enveloppe CMS/PKCS#7 (.p7m) : un seul
                                      fichier contenant le document ET sa
                                      signature, un .txt n'ayant aucun endroit
                                      où la ranger ;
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

from . import authenticode
from . import autorite
from . import office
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
SOUS_WINDOWS = sys.platform == "win32"  # outils Windows (PowerShell) disponibles

# pyHanko journalise chaque certificat non approuvé avec sa trace complète :
# c'est un résultat attendu ici (rapporté à l'utilisateur), pas une erreur.
for _journal in ("pyhanko", "pyhanko_certvalidator"):
    logging.getLogger(_journal).setLevel(logging.CRITICAL)


class ErreurSignature(Exception):
    """Erreur présentable telle quelle à l'utilisateur."""


def type_fichier(nom: str, donnees: bytes | None = None) -> str:
    """'pdf', 'authenticode', 'office' ou 'autre' (enveloppe .p7m)."""
    ext = os.path.splitext(nom or "")[1].lower()
    if ext == ".pdf" or (donnees is not None and donnees[:5] == b"%PDF-"):
        return "pdf"
    if ext in EXT_AUTHENTICODE:
        return "authenticode"
    if office.est_office(nom):
        return "office"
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


def signer_cms(donnees: bytes, cle: rsa.RSAPrivateKey, cert: x509.Certificate, detache: bool = True) -> bytes:
    """Signature CMS/PKCS#7 (DER) : détachée (.p7s) ou enveloppant le document (.p7m)."""
    if not donnees:
        raise ErreurSignature(cc.MSG_FICHIER_VIDE)
    from pyhanko.sign.signers.pdf_cms import PdfCMSSignedAttributes

    signataire = _signataire_pyhanko(cle, cert)
    attributs = PdfCMSSignedAttributes(signing_time=dt.datetime.now(dt.timezone.utc))
    info = asyncio.run(signataire.async_sign_general_data(
        donnees, "sha256", detached=detache, signed_attr_settings=attributs
    ))
    return info.dump()


def _powershell(script: str, env: dict, delai: int = 120) -> dict:
    """Exécute un script PowerShell qui écrit un objet JSON sur sa sortie."""
    if sys.platform != "win32":
        raise ErreurSignature("Les signatures Authenticode nécessitent Windows.")
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script],
            capture_output=True, timeout=delai, env={**os.environ, **env},
            creationflags=_SANS_FENETRE,
        )
    except subprocess.TimeoutExpired:
        raise ErreurSignature(
            f"Windows n'a pas répondu en {delai // 60} min (demande d'autorisation restée sans réponse ?)."
        ) from None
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


# ---------------------------------------------------------------------------
# Catalogue de signatures (.cat) : onglet « Signatures numériques » pour
# n'importe quel fichier (PDF, Word, texte…)
# ---------------------------------------------------------------------------
# Windows ne sait lire une signature INTÉGRÉE que dans les formats pour
# lesquels un module SIP est installé (exécutables, scripts, MSI…). Pour les
# autres fichiers, il consulte sa base de catalogues : un catalogue est une
# liste signée d'empreintes SHA-256. Si l'empreinte du fichier figure dans un
# catalogue installé sur le PC, le signataire du catalogue apparaît dans
# Propriétés › Signatures numériques › « Signatures de catalogue ».
#
# L'installation se fait dans la base système (%WINDIR%\System32\CatRoot) :
# elle exige les droits administrateur (Windows affiche une demande UAC) et
# ne vaut que pour CE PC. Un destinataire doit installer le .cat chez lui.
PREFIXE_CATALOGUE = "SignatureNumerique_"

_PS_CATALOGUE = r"""
$ErrorActionPreference = 'Stop'
try {
  $src = Join-Path $env:SIG_DOSSIER 'source'
  New-FileCatalog -Path $src -CatalogFilePath $env:SIG_CAT -CatalogVersion 2 | Out-Null
  $t = Test-FileCatalog -Path $src -CatalogFilePath $env:SIG_CAT
  @{ ok = ([string]$t -eq 'Valid'); statut = [string]$t } | ConvertTo-Json -Compress
} catch {
  @{ ok = $false; statut = 'Erreur'; message = $_.Exception.Message } | ConvertTo-Json -Compress
}
"""

# Exécuté dans un PowerShell élevé (Start-Process -Verb RunAs) : écrit son
# résultat JSON dans un fichier, car la sortie d'un processus élevé n'est pas
# récupérable depuis un processus non élevé.
_PS_ADMIN_CATALOGUE = r"""
param([string]$Action, [string]$Chemin, [string]$Nom, [string]$Sortie)
$ErrorActionPreference = 'Stop'
try {
  Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CatAdmin {
  [DllImport("wintrust.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern bool CryptCATAdminAcquireContext2(out IntPtr h, IntPtr subsystem, string hashAlg, IntPtr policy, uint flags);
  [DllImport("wintrust.dll", SetLastError=true)]
  public static extern bool CryptCATAdminReleaseContext(IntPtr h, uint flags);
  [DllImport("wintrust.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern IntPtr CryptCATAdminAddCatalog(IntPtr h, string path, string baseName, uint flags);
  [DllImport("wintrust.dll", SetLastError=true)]
  public static extern bool CryptCATAdminReleaseCatalogContext(IntPtr h, IntPtr info, uint flags);
  [DllImport("wintrust.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern bool CryptCATAdminRemoveCatalog(IntPtr h, string name, uint flags);
}
'@
  $h = [IntPtr]::Zero
  if (-not [CatAdmin]::CryptCATAdminAcquireContext2([ref]$h, [IntPtr]::Zero, 'SHA256', [IntPtr]::Zero, 0)) {
    throw "CryptCATAdminAcquireContext2 : erreur $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
  }
  try {
    if ($Action -eq 'installer') {
      $info = [CatAdmin]::CryptCATAdminAddCatalog($h, $Chemin, $Nom, 0)
      if ($info -eq [IntPtr]::Zero) {
        throw "CryptCATAdminAddCatalog : erreur $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
      }
      [void][CatAdmin]::CryptCATAdminReleaseCatalogContext($h, $info, 0)
    } else {
      if (-not [CatAdmin]::CryptCATAdminRemoveCatalog($h, $Nom, 0)) {
        throw "CryptCATAdminRemoveCatalog : erreur $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
      }
    }
  } finally { [void][CatAdmin]::CryptCATAdminReleaseContext($h, 0) }
  @{ ok = $true } | ConvertTo-Json -Compress | Set-Content -LiteralPath $Sortie -Encoding UTF8
} catch {
  @{ ok = $false; message = $_.Exception.Message } | ConvertTo-Json -Compress | Set-Content -LiteralPath $Sortie -Encoding UTF8
}
"""

_PS_LANCER_ELEVE = r"""
try {
  $a = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',('"{0}"' -f $env:SIG_SCRIPT),
         $env:SIG_ACTION, ('"{0}"' -f $env:SIG_CHEMIN), $env:SIG_NOM, ('"{0}"' -f $env:SIG_SORTIE))
  $p = Start-Process powershell -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList $a
  @{ ok = $true; code = $p.ExitCode } | ConvertTo-Json -Compress
} catch {
  # Demande UAC refusée par l'utilisateur.
  @{ ok = $false; annule = $true; message = $_.Exception.Message } | ConvertTo-Json -Compress
}
"""


def nom_catalogue(donnees: bytes) -> str:
    """Nom sous lequel le catalogue d'un fichier est installé (unique par contenu)."""
    return f"{PREFIXE_CATALOGUE}{hashlib.sha256(donnees).hexdigest()[:32]}.cat"


def creer_catalogue(
    donnees: bytes, nom_fichier: str, cle: rsa.RSAPrivateKey, cert: x509.Certificate
) -> bytes:
    """Catalogue .cat signé contenant l'empreinte SHA-256 du fichier."""
    if not donnees:
        raise ErreurSignature(cc.MSG_FICHIER_VIDE)
    nom = "".join(c for c in os.path.basename(nom_fichier or "document")
                  if c not in '\\/:*?"<>|').strip() or "document"
    with tempfile.TemporaryDirectory() as d:
        source = os.path.join(d, "source")
        os.makedirs(source)
        with open(os.path.join(source, nom), "wb") as f:
            f.write(donnees)
        cat = os.path.join(d, "catalogue.cat")
        r = _powershell(_PS_CATALOGUE, {"SIG_DOSSIER": d, "SIG_CAT": cat})
        if not r.get("ok") or not os.path.exists(cat):
            msg = r.get("message") or r.get("statut") or "erreur inconnue"
            raise ErreurSignature(f"Windows n'a pas pu créer le catalogue : {msg}")
        with open(cat, "rb") as f:
            catalogue = f.read()
    return signer_authenticode(catalogue, "catalogue.cat", cle, cert)


OID_CATALOGUE = "1.3.6.1.4.1.311.10.1"  # szOID_CTL (liste d'approbation Microsoft = catalogue)


def est_catalogue_outil(catalogue: bytes) -> bool:
    """Vrai si les octets sont un catalogue Windows signé (CMS SignedData d'une CTL)."""
    from asn1crypto import cms

    try:
        info = cms.ContentInfo.load(catalogue, strict=True)
        if info["content_type"].native != "signed_data":
            return False
        signed = info["content"]
        return (signed["encap_content_info"]["content_type"].dotted == OID_CATALOGUE
                and len(signed["signer_infos"]) > 0)
    except Exception:  # noqa: BLE001
        return False


def _catalogue_admin(action: str, nom: str, catalogue: bytes | None = None) -> None:
    if sys.platform != "win32":
        raise ErreurSignature("Les catalogues de signatures nécessitent Windows.")
    with tempfile.TemporaryDirectory() as d:
        script = os.path.join(d, "catalogue_admin.ps1")
        sortie = os.path.join(d, "resultat.json")
        chemin = os.path.join(d, nom)
        with open(script, "w", encoding="utf-8-sig") as f:
            f.write(_PS_ADMIN_CATALOGUE)
        if catalogue is not None:
            with open(chemin, "wb") as f:
                f.write(catalogue)
        r = _powershell(_PS_LANCER_ELEVE, {
            "SIG_SCRIPT": script, "SIG_ACTION": action, "SIG_CHEMIN": chemin,
            "SIG_NOM": nom, "SIG_SORTIE": sortie,
        }, delai=600)  # laisse le temps de répondre à la demande UAC
        if r.get("annule"):
            raise ErreurSignature("Opération annulée : les droits administrateur ont été refusés.")
        try:
            with open(sortie, encoding="utf-8-sig") as f:
                res = json.loads(f.read())
        except (OSError, json.JSONDecodeError):
            raise ErreurSignature("Le processus administrateur n'a pas répondu.") from None
    if not res.get("ok"):
        raise ErreurSignature(f"Windows a refusé l'opération : {res.get('message') or 'erreur inconnue'}")


def installer_catalogue(catalogue: bytes) -> str:
    """Installe le catalogue dans la base de Windows (demande UAC). Retourne son nom."""
    if not catalogue:
        raise ErreurSignature("Catalogue vide.")
    nom = nom_catalogue(catalogue)
    _catalogue_admin("installer", nom, catalogue)
    return nom


def retirer_catalogue(nom: str) -> None:
    """Désinstalle un catalogue installé par cet outil (demande UAC)."""
    nom = os.path.basename(nom or "")
    if not (nom.startswith(PREFIXE_CATALOGUE) and nom.endswith(".cat")):
        raise ErreurSignature("Seuls les catalogues installés par cet outil peuvent être retirés.")
    _catalogue_admin("retirer", nom)


def signer(
    donnees: bytes,
    nom_fichier: str,
    cle: rsa.RSAPrivateKey,
    cert: x509.Certificate,
    motif: str = "",
    catalogue: bool = True,
) -> dict:
    """Signe selon le format. Retourne {type, nom, contenu (octets), format}.

    Pour les fichiers sans signature intégrée lisible par Windows (PDF, Word,
    texte…), ajoute `catalogue` (octets d'un .cat signé couvrant le fichier
    à télécharger) et `nom_catalogue` : une fois installé, ce catalogue fait
    apparaître la signature dans Propriétés › Signatures numériques.
    """
    if not donnees:
        raise ErreurSignature(cc.MSG_FICHIER_VIDE)
    nom = os.path.basename(nom_fichier or "document")
    t = type_fichier(nom, donnees)
    if t == "pdf":
        base, ext = os.path.splitext(nom)
        nom_signe = f"{base}-signe{ext or '.pdf'}"
        r = {"type": "pdf", "format": "PAdES (signature intégrée au PDF)",
             "nom": nom_signe, "contenu": signer_pdf(donnees, cle, cert, motif)}
        fichier_couvert = (nom_signe, r["contenu"])
    elif t == "authenticode" and SOUS_WINDOWS:
        base, ext = os.path.splitext(nom)
        return {"type": "authenticode", "format": "Authenticode (signature intégrée, reconnue par Windows)",
                "nom": f"{base}-signe{ext}", "contenu": signer_authenticode(donnees, nom, cle, cert)}
    elif t == "authenticode" and authenticode.est_pe(donnees):
        # Serveur hors Windows (Vercel) : même signature Authenticode, produite en Python.
        base, ext = os.path.splitext(nom)
        autres = [autorite.certificat()] if autorite.est_emis_par_autorite(cert) else []
        try:
            contenu = authenticode.signer_pe(donnees, cle, cert, autres)
        except authenticode.ErreurPE as e:
            raise ErreurSignature(f"Exécutable non signable : {e}.") from None
        return {"type": "authenticode", "format": "Authenticode (signature intégrée, reconnue par Windows)",
                "nom": f"{base}-signe{ext}", "contenu": contenu}
    elif t == "office":
        base, ext = os.path.splitext(nom)
        autres = [autorite.certificat()] if autorite.est_emis_par_autorite(cert) else []
        try:
            contenu = office.signer_office(donnees, cle, cert, autres, motif)
        except office.ErreurOffice as e:
            raise ErreurSignature(str(e)) from None
        r = {"type": "office", "format": "Office (signature XML-DSig intégrée au document)",
             "nom": f"{base}-signe{ext}", "contenu": contenu}
        fichier_couvert = (r["nom"], contenu)
    else:
        fmt = "CMS / PKCS#7 enveloppante (.p7m : document et signature dans un seul fichier)"
        if t == "authenticode":  # script ou installeur sur un serveur hors Windows
            fmt += " — la signature intégrée des scripts et installeurs nécessite la version Windows locale"
        r = {"type": "p7m", "format": fmt,
             "nom": f"{nom}.p7m", "contenu": signer_cms(donnees, cle, cert, detache=False)}
        fichier_couvert = (nom, donnees)  # le catalogue Windows couvre le document d'origine
    if catalogue and SOUS_WINDOWS:
        cat = creer_catalogue(fichier_couvert[1], fichier_couvert[0], cle, cert)
        r["catalogue"] = cat
        r["nom_catalogue"] = nom_catalogue(cat)
    return r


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


def _analyser_office(donnees: bytes) -> tuple[list[dict], str | None]:
    """Signatures Word / Excel / PowerPoint (XML-DSig dans le paquet)."""
    sigs, erreur = office.signatures(donnees)
    resultats = []
    for s in sigs:
        entree = {"format": "Office (XML-DSig intégrée)"}
        if "erreur" in s:
            entree.update(statut="invalide", message=f"Signature illisible : {s['erreur']}.")
            resultats.append(entree)
            continue
        cert = s["certificat"]
        approuve = _confiance(entree, certificat_en_der(cert),
                              [certificat_en_der(c) for c in s["extras"]], s["date"])
        entree.update({
            "certificat": info_certificat(cert),
            "date": _date(s["date"]),
            "algorithme": s["algorithme"],
        })
        if s["motif"]:
            entree["motif"] = s["motif"]
        entree["statut"], entree["message"] = _verdict(s["integre"], s["valide"], bool(approuve),
                                                       entree.get("revocation"))
        if s["problemes"]:
            entree["message"] += " Parties modifiées : " + ", ".join(s["problemes"][:5]) + "."
        elif s["non_couvertes"]:
            entree["avertissement"] = ("Parties non couvertes par la signature (Office n'y inclut pas, "
                                       "par exemple, les propriétés du document) : "
                                       + ", ".join(s["non_couvertes"][:6]) + ".")
        resultats.append(entree)
    return resultats, erreur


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


def _contenu_enveloppe(octets: bytes) -> bytes | None:
    """Document contenu dans une enveloppe CMS (.p7m), ou None si la signature est détachée."""
    from asn1crypto import cms

    try:
        info = cms.ContentInfo.load(octets)
        if info["content_type"].native != "signed_data":
            return None
        contenu = info["content"]["encap_content_info"]["content"]
        return None if contenu.native is None else contenu.native
    except Exception:  # noqa: BLE001 — pas une enveloppe CMS lisible
        return None


def _analyser_pe(donnees: bytes) -> tuple[list[dict], str | None]:
    """Authenticode d'un exécutable, contrôlé en Python (serveur hors Windows)."""
    try:
        s = authenticode.lire(donnees)
    except authenticode.ErreurPE as e:
        return [{"format": "Authenticode (intégrée)", "statut": "invalide",
                 "message": f"Signature illisible : {e}."}], None
    if s is None:
        return [], None
    entree = {"format": "Authenticode (intégrée)", "algorithme": s["algorithme"]}
    approuve = _confiance(entree, certificat_en_der(s["certificat"]),
                          [certificat_en_der(c) for c in s["extras"]], None)
    entree["certificat"] = info_certificat(s["certificat"])
    entree["statut"], entree["message"] = _verdict(s["integre"], s["valide"], bool(approuve),
                                                   entree.get("revocation"))
    return [entree], None


def _analyser_cms(donnees: bytes, p7s: bytes, fmt: str = "CMS / PKCS#7 détachée (.p7s)") -> dict:
    from asn1crypto import cms
    from pyhanko.sign.validation import async_validate_detached_cms

    entree = {"format": fmt}
    try:
        info = cms.ContentInfo.load(p7s)
        signed = info["content"]
        _ = signed["signer_infos"][0]
        if signed["encap_content_info"]["content"].native is not None:
            # .p7m : on retire le document inclus (passé dans `donnees`) pour le valideur
            # « détaché » ; la signature porte sur l'empreinte, pas sur l'enveloppe.
            signed = signed.copy()
            signed["encap_content_info"] = {"content_type": signed["encap_content_info"]["content_type"].native}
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

    # Enveloppe .p7m : le document et sa signature dans un seul fichier.
    contenu = _contenu_enveloppe(donnees) if signature is None and _est_p7s(donnees) else None
    if contenu is not None:
        nom_doc = _nom_document_signe(nom) or "document"
        rapport.update(type="p7m", document={
            "nom": nom_doc, "taille": len(contenu), "sha256": hashlib.sha256(contenu).hexdigest(),
            "contenu": base64.b64encode(contenu).decode(),
        })
        rapport["signatures"].append(_analyser_cms(
            contenu, donnees, "CMS / PKCS#7 enveloppante (.p7m, document inclus)"))
        return rapport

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
    elif t == "office":
        sigs, erreur = _analyser_office(donnees)
        rapport["signatures"] += sigs
        if erreur:
            rapport["remarques"].append(erreur)
    elif t == "authenticode" and not SOUS_WINDOWS and authenticode.est_pe(donnees):
        sigs, erreur = _analyser_pe(donnees)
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
