"""
Authenticode des exécutables Windows (.exe, .dll…), sans Windows.

Windows lit la signature d'un exécutable dans sa « table des certificats »
(répertoire Sécurité de l'en-tête PE) : une structure WIN_CERTIFICATE qui
contient un PKCS#7 SignedData. Le contenu signé (SpcIndirectDataContent)
porte l'empreinte de l'image PE, calculée sur tout le fichier sauf :
le champ CheckSum, l'entrée du répertoire Sécurité et la table des
certificats elle-même.

Ce module produit et contrôle cette signature en Python, pour que la
plateforme hébergée (Linux) signe les exécutables comme Windows le ferait :
la signature apparaît dans Propriétés › Signatures numériques.
"""

from __future__ import annotations

import array
import hashlib
import struct

from asn1crypto import algos, cms, core
import pyhanko.sign.general  # noqa: F401 — enregistre ses OID dans asn1crypto avant toute lecture CMS
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

EXTENSIONS_PE = {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".efi"}

OID_SPC_INDIRECT = "1.3.6.1.4.1.311.2.1.4"
OID_SPC_PE_IMAGE = "1.3.6.1.4.1.311.2.1.15"
OID_SPC_STATEMENT = "1.3.6.1.4.1.311.2.1.11"
OID_SPC_INDIVIDUEL = "1.3.6.1.4.1.311.2.1.21"
OID_SPC_OPUS = "1.3.6.1.4.1.311.2.1.12"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_RSA = "1.2.840.113549.1.1.1"
HACHAGES = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


class ErreurPE(Exception):
    """Fichier qui n'est pas un exécutable PE exploitable."""


# ---------------------------------------------------------------------------
# Format PE
# ---------------------------------------------------------------------------
class _PE:
    """Positions utiles de l'en-tête PE."""

    def __init__(self, b: bytes):
        if len(b) < 0x40 or b[:2] != b"MZ":
            raise ErreurPE("ce n'est pas un exécutable Windows (en-tête MZ absent)")
        pe = struct.unpack_from("<I", b, 0x3C)[0]
        if pe + 24 + 2 > len(b) or b[pe:pe + 4] != b"PE\0\0":
            raise ErreurPE("en-tête PE absent ou tronqué")
        opt = pe + 24
        magic = struct.unpack_from("<H", b, opt)[0]
        if magic not in (0x10B, 0x20B):
            raise ErreurPE("en-tête optionnel PE inconnu")
        repertoires = opt + (96 if magic == 0x10B else 112)
        nombre = struct.unpack_from("<I", b, repertoires - 4)[0]
        if nombre < 5 or repertoires + 5 * 8 > len(b):
            raise ErreurPE("répertoire Sécurité absent de l'en-tête PE")
        self.checksum = opt + 64
        self.securite = repertoires + 4 * 8
        self.va, self.taille = struct.unpack_from("<II", b, self.securite)
        if self.va and (self.va < self.securite or self.va + self.taille > len(b)):
            raise ErreurPE("table des certificats hors du fichier")


def est_pe(donnees: bytes) -> bool:
    try:
        _PE(donnees)
        return True
    except (ErreurPE, struct.error):
        return False


def _empreinte_pe(b: bytes, pe: _PE, fin: int, algo: str = "sha256") -> bytes:
    h = hashlib.new(algo)
    h.update(b[:pe.checksum])
    h.update(b[pe.checksum + 4:pe.securite])
    h.update(b[pe.securite + 8:fin])
    return h.digest()


def _somme_controle(b: bytes, position: int) -> int:
    """CheckSum de l'en-tête optionnel (somme 16 bits avec retenue, plus la longueur)."""
    mots = array.array("H", b + (b"\0" if len(b) % 2 else b""))
    if mots.itemsize != 2 or struct.pack("=H", 1) != b"\x01\x00":
        raise ErreurPE("plateforme non prise en charge")
    total = sum(mots) - mots[position // 2] - mots[position // 2 + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + len(b)) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# DER minimal (structures Microsoft absentes d'asn1crypto)
# ---------------------------------------------------------------------------
def _tlv(tag: int, *parties: bytes) -> bytes:
    contenu = b"".join(parties)
    n = len(contenu)
    if n < 0x80:
        longueur = bytes([n])
    else:
        octets = n.to_bytes((n.bit_length() + 7) // 8, "big")
        longueur = bytes([0x80 | len(octets)]) + octets
    return bytes([tag]) + longueur + contenu


def _lire_tlv(b: bytes) -> tuple[int, bytes, int]:
    """(étiquette, contenu, longueur totale) du premier élément DER de `b`."""
    if len(b) < 2:
        raise ValueError("DER tronqué")
    n, debut = b[1], 2
    if n & 0x80:
        k = n & 0x7F
        if not 0 < k <= 4 or len(b) < 2 + k:
            raise ValueError("longueur DER invalide")
        n, debut = int.from_bytes(b[2:2 + k], "big"), 2 + k
    if debut + n > len(b):
        raise ValueError("DER tronqué")
    return b[0], b[debut:debut + n], debut + n


def _oid(o: str) -> bytes:
    return core.ObjectIdentifier(o).dump()


def _seq(*p: bytes) -> bytes:
    return _tlv(0x30, *p)


def _set(*p: bytes) -> bytes:
    return _tlv(0x31, *sorted(p))  # DER : éléments d'un SET OF triés


def _algo(o: str) -> bytes:
    return _seq(_oid(o), b"\x05\x00")


def _contenu_indirect(empreinte: bytes) -> bytes:
    """SpcIndirectDataContent : « image PE dont l'empreinte SHA-256 est … »."""
    pe_image = _seq(b"\x03\x01\x00", _tlv(0xA0, _tlv(0xA2, _tlv(0x80))))  # flags, fichier « obsolète » vide
    return _seq(_seq(_oid(OID_SPC_PE_IMAGE), pe_image), _seq(_algo(OID_SHA256), _tlv(0x04, empreinte)))


def _pkcs7(indirect: bytes, cle: rsa.RSAPrivateKey, cert: x509.Certificate,
           autres: list[x509.Certificate]) -> bytes:
    # L'empreinte signée porte sur le CONTENU de la SEQUENCE, sans son en-tête (règle Authenticode).
    interne = core.Sequence.load(indirect).contents
    attributs = [
        _seq(_oid(OID_CONTENT_TYPE), _set(_oid(OID_SPC_INDIRECT))),
        _seq(_oid(OID_MESSAGE_DIGEST), _set(_tlv(0x04, hashlib.sha256(interne).digest()))),
        _seq(_oid(OID_SPC_STATEMENT), _set(_seq(_oid(OID_SPC_INDIVIDUEL)))),
        _seq(_oid(OID_SPC_OPUS), _set(_seq())),
    ]
    signes = _set(*attributs)
    signature = cle.sign(signes, padding.PKCS1v15(), hashes.SHA256())
    signataire = _seq(
        core.Integer(1).dump(),
        _seq(cert.issuer.public_bytes(), core.Integer(cert.serial_number).dump()),
        _algo(OID_SHA256),
        b"\xA0" + signes[1:],  # [0] IMPLICIT : mêmes octets, autre étiquette
        _algo(OID_RSA),
        _tlv(0x04, signature),
    )
    certificats = b"".join(c.public_bytes(serialization.Encoding.DER) for c in [cert, *autres])
    signed_data = _seq(
        core.Integer(1).dump(),
        _set(_algo(OID_SHA256)),
        _seq(_oid(OID_SPC_INDIRECT), _tlv(0xA0, indirect)),
        _tlv(0xA0, certificats),
        _set(signataire),
    )
    return _seq(_oid(OID_SIGNED_DATA), _tlv(0xA0, signed_data))


# ---------------------------------------------------------------------------
# Signature et vérification
# ---------------------------------------------------------------------------
def signer_pe(donnees: bytes, cle: rsa.RSAPrivateKey, cert: x509.Certificate,
              autres: list[x509.Certificate] = ()) -> bytes:
    """Exécutable signé (Authenticode SHA-256). Une signature existante est remplacée."""
    pe = _PE(donnees)
    b = bytearray(donnees)
    if pe.va:
        if pe.va + pe.taille < len(b) - 7:  # shortcut: table des certificats hors fin de fichier refusée, rare en pratique
            raise ErreurPE("données après la signature existante : fichier non pris en charge")
        del b[pe.va:]
    b += b"\0" * (-len(b) % 8)  # la table des certificats commence sur 8 octets
    struct.pack_into("<II", b, pe.securite, 0, 0)
    pkcs7 = _pkcs7(_contenu_indirect(_empreinte_pe(bytes(b), pe, len(b))), cle, cert, list(autres))
    pkcs7 += b"\0" * (-len(pkcs7) % 8)
    table = struct.pack("<IHH", 8 + len(pkcs7), 0x0200, 0x0002) + pkcs7
    struct.pack_into("<II", b, pe.securite, len(b), len(table))
    b += table
    struct.pack_into("<I", b, pe.checksum, _somme_controle(bytes(b), pe.checksum))
    return bytes(b)


def _signature_valide(cert: x509.Certificate, signature: bytes, donnees: bytes, algo: str) -> bool:
    cle, hachage = cert.public_key(), HACHAGES.get(algo)
    if hachage is None:
        return False
    try:
        if isinstance(cle, rsa.RSAPublicKey):
            cle.verify(signature, donnees, padding.PKCS1v15(), hachage())
        elif isinstance(cle, ec.EllipticCurvePublicKey):
            cle.verify(signature, donnees, ec.ECDSA(hachage()))
        else:
            return False
    except (InvalidSignature, ValueError):
        return False
    return True


def _signataire(signed, si) -> tuple[x509.Certificate | None, list[x509.Certificate]]:
    certs = [x509.load_der_x509_certificate(c.chosen.dump()) for c in signed["certificates"] or []
             if c.name == "certificate"]
    sid = si["sid"]
    for c in certs:
        if sid.name == "issuer_and_serial_number":
            if c.serial_number == sid.chosen["serial_number"].native and \
                    c.issuer.public_bytes() == sid.chosen["issuer"].dump():
                return c, [x for x in certs if x is not c]
        else:
            try:
                ski = c.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
            except x509.ExtensionNotFound:
                continue
            if ski == sid.chosen.native:
                return c, [x for x in certs if x is not c]
    return None, certs


def lire(donnees: bytes) -> dict | None:
    """Signature Authenticode d'un exécutable : None si non signé, sinon
    {integre, valide, certificat, extras, algorithme}. Lève ErreurPE si illisible."""
    pe = _PE(donnees)
    if not pe.va:
        return None
    longueur, _, type_ = struct.unpack_from("<IHH", donnees, pe.va)
    if type_ != 0x0002 or longueur < 8:
        raise ErreurPE("table des certificats d'un type inconnu")
    brut = donnees[pe.va + 8:pe.va + longueur]
    try:
        info = cms.ContentInfo.load(brut[:_lire_tlv(brut)[2]])  # la table est complétée par des zéros
        signed = info["content"]
        eci = signed["encap_content_info"]
        if eci["content_type"].dotted != OID_SPC_INDIRECT:
            raise ErreurPE("contenu signé inattendu")
        brut_indirect = eci["content"].dump()
        if brut_indirect[:1] == b"\xA0":  # asn1crypto rend l'étiquette [0] EXPLICIT autour du contenu
            brut_indirect = _lire_tlv(brut_indirect)[1]
        indirect = core.Sequence.load(brut_indirect)
        digest_info = algos.DigestInfo.load(indirect[1].dump())
        algo_pe = digest_info["digest_algorithm"]["algorithm"].native
        si = signed["signer_infos"][0]
        algo = si["digest_algorithm"]["algorithm"].native
        attendu = next(a["values"][0].native for a in si["signed_attrs"] if a["type"].native == "message_digest")
        attributs = b"\x31" + si["signed_attrs"].dump()[1:]
    except (ValueError, TypeError, KeyError, StopIteration) as e:
        raise ErreurPE(f"signature illisible : {str(e)[:100]}") from None
    if algo_pe not in HACHAGES or algo not in HACHAGES:
        raise ErreurPE(f"algorithme non pris en charge : {algo_pe}")
    integre = _empreinte_pe(donnees, pe, pe.va, algo_pe) == digest_info["digest"].native
    lien = hashlib.new(algo, indirect.contents).digest() == attendu
    cert, extras = _signataire(signed, si)
    if cert is None:
        raise ErreurPE("certificat du signataire absent de la signature")
    valide = lien and _signature_valide(cert, si["signature"].native, attributs, algo)
    return {"integre": integre, "valide": valide, "certificat": cert, "extras": extras,
            "algorithme": f"{algo_pe.upper()} + {si['signature_algorithm']['algorithm'].native}"}
