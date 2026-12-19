"""
Signatures intégrées des documents Office (.docx, .xlsx, .pptx…).

Word, Excel et PowerPoint (Fichier › Protéger › Ajouter une signature
numérique) rangent chaque signature dans le paquet ZIP, sous
`_xmlsignatures/sigN.xml`, au format XML-DSig (ECMA-376 partie 2, §13) :

    SignedInfo  ──signé (RSA/ECDSA)──>  SignatureValue
       └─ Reference #idPackageObject ──> Object/Manifest
                                           └─ Reference /word/document.xml (empreinte)
                                           └─ Reference /_rels/.rels (après RelationshipTransform)…

Vérifier, c'est donc : 1) la signature de SignedInfo avec la clé du
certificat ; 2) l'empreinte de chaque Reference de SignedInfo ; 3) celle de
chaque partie du document listée dans le Manifest signé. Les parties absentes
du Manifest (hors signatures et [Content_Types].xml) sont signalées.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import zipfile
from copy import deepcopy
from io import BytesIO
from urllib.parse import unquote

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from lxml import etree

EXTENSIONS = {".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm",
              ".pptx", ".pptm", ".ppsx", ".ppsm", ".potx", ".potm", ".vsdx", ".vsdm"}

DS = "http://www.w3.org/2000/09/xmldsig#"
MDSSI = "http://schemas.openxmlformats.org/package/2006/digital-signature"
RELS = "http://schemas.openxmlformats.org/package/2006/relationships"
NS = {"ds": DS, "mdssi": MDSSI}

T_RELATIONS = "http://schemas.openxmlformats.org/package/2006/RelationshipTransform"
C14N = {
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315": (False, False),
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments": (False, True),
    "http://www.w3.org/2001/10/xml-exc-c14n#": (True, False),
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments": (True, True),
    # shortcut: C14N 1.1 traité comme 1.0 (lxml ne fait pas la 1.1) ; ne diffère que pour xml:id/xml:base.
    "http://www.w3.org/2006/12/xml-c14n11": (False, False),
}
EMPREINTES = {
    "http://www.w3.org/2000/09/xmldsig#sha1": "sha1",
    "http://www.w3.org/2001/04/xmlenc#sha256": "sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384": "sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512": "sha512",
}
SIGNATURES = {
    "http://www.w3.org/2000/09/xmldsig#rsa-sha1": ("rsa", hashes.SHA1),
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": ("rsa", hashes.SHA256),
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384": ("rsa", hashes.SHA384),
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": ("rsa", hashes.SHA512),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": ("ec", hashes.SHA256),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": ("ec", hashes.SHA384),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": ("ec", hashes.SHA512),
}
TAILLE_MAX = 200 * 1024 * 1024  # contenu décompressé : protège contre les « bombes ZIP »

# Entités et accès réseau désactivés : le XML vient d'un fichier reçu.
_PARSEUR = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)


class ErreurOffice(Exception):
    """Signature présente mais impossible à contrôler."""


def est_office(nom: str) -> bool:
    nom = (nom or "").lower()
    return any(nom.endswith(e) for e in EXTENSIONS)


def _c14n(element, algo: str | None) -> bytes:
    exclusive, commentaires = C14N.get(algo or "", (None, None))
    if exclusive is None:
        raise ErreurOffice(f"canonicalisation non prise en charge : {algo}")
    # Copie isolée : sur un sous-élément, le C14N de lxml ajoute des xmlns="" parasites.
    # shortcut: les attributs xml:* hérités des ancêtres sont perdus, sans effet sur les signatures Office.
    copie = deepcopy(element) if element.getparent() is not None else element
    return etree.tostring(copie, method="c14n", exclusive=exclusive, with_comments=commentaires)


def _empreinte(ref) -> tuple[str, bytes]:
    methode = ref.find("ds:DigestMethod", NS)
    algo = EMPREINTES.get(methode.get("Algorithm") if methode is not None else "")
    if algo is None:
        raise ErreurOffice("algorithme d'empreinte non pris en charge")
    return algo, base64.b64decode("".join((ref.findtext("ds:DigestValue", namespaces=NS) or "").split()))


def _par_id(doc, ident: str):
    trouves = doc.xpath("//*[@Id=$i]", i=ident)
    if len(trouves) != 1:  # un Id en double permettrait de faire vérifier un autre élément
        raise ErreurOffice(f"référence « #{ident} » introuvable ou ambiguë")
    return trouves[0]


def _transformer_relations(octets: bytes, transform) -> etree._Element:
    """RelationshipTransform (ECMA-376-2 §13.2.4.24) : garde les relations
    signées, triées par Id, TargetMode explicite."""
    ids = {e.get("SourceId") for e in transform.findall("mdssi:RelationshipReference", NS)}
    types = {e.get("SourceType") for e in transform.findall("mdssi:RelationshipsGroupReference", NS)}
    doc = etree.fromstring(octets, _PARSEUR)
    nouveau = etree.Element(f"{{{RELS}}}Relationships", nsmap={None: RELS})
    gardees = [r for r in doc.findall(f"{{{RELS}}}Relationship")
               if r.get("Id") in ids or r.get("Type") in types]
    for r in sorted(gardees, key=lambda r: r.get("Id") or ""):
        e = etree.SubElement(nouveau, f"{{{RELS}}}Relationship")
        for attr in ("Id", "Type", "Target"):
            if r.get(attr) is not None:
                e.set(attr, r.get(attr))
        e.set("TargetMode", r.get("TargetMode") or "Internal")
    return nouveau


def _octets_internes(uri: str, transforms: list, doc) -> bytes:
    """Reference « #id » : l'élément désigné, canonicalisé."""
    algos = [t.get("Algorithm") for t in transforms]
    if any(a not in C14N for a in algos):
        raise ErreurOffice("transformation non prise en charge")
    return _c14n(_par_id(doc, uri[1:]), algos[-1] if algos else next(iter(C14N)))


def _octets_partie(uri: str, transforms: list, paquet: zipfile.ZipFile, parties: dict[str, str]) -> bytes:
    """Reference « /word/document.xml?ContentType=… » : la partie du paquet, transformée."""
    nom = unquote(uri.split("?", 1)[0]).lstrip("/").lower()
    if nom not in parties:
        raise ErreurOffice(f"partie signée absente : /{nom}")
    octets, noeud = paquet.read(parties[nom]), None
    for t in transforms:
        algo = t.get("Algorithm")
        if algo == T_RELATIONS:
            noeud = _transformer_relations(octets, t)
            continue
        if algo not in C14N:
            raise ErreurOffice(f"transformation non prise en charge : {algo}")
        octets = _c14n(noeud if noeud is not None else etree.fromstring(octets, _PARSEUR), algo)
        noeud = None
    return _c14n(noeud, next(iter(C14N))) if noeud is not None else octets


def _octets_reference(ref, doc, paquet: zipfile.ZipFile, parties: dict[str, str]) -> bytes:
    """Octets couverts par une Reference, transformations appliquées."""
    uri = ref.get("URI") or ""
    transforms = list(ref.findall("ds:Transforms/ds:Transform", NS))
    if uri.startswith("#"):
        return _octets_internes(uri, transforms, doc)
    return _octets_partie(uri, transforms, paquet, parties)


def _reference_intacte(ref, doc, paquet, parties) -> bool:
    algo, attendu = _empreinte(ref)
    return hashlib.new(algo, _octets_reference(ref, doc, paquet, parties)).digest() == attendu


def _signature_valide(cert: x509.Certificate, valeur: bytes, donnees: bytes, methode: str) -> bool:
    famille, hachage = SIGNATURES.get(methode, (None, None))
    cle = cert.public_key()
    try:
        if famille == "rsa" and isinstance(cle, rsa.RSAPublicKey):
            cle.verify(valeur, donnees, padding.PKCS1v15(), hachage())
            return True
        if famille == "ec" and isinstance(cle, ec.EllipticCurvePublicKey):
            n = len(valeur) // 2  # XML-DSig : r || s bruts
            der = encode_dss_signature(int.from_bytes(valeur[:n], "big"), int.from_bytes(valeur[n:], "big"))
            cle.verify(der, donnees, ec.ECDSA(hachage()))
            return True
    except (InvalidSignature, ValueError):
        return False
    return False


def _date_signature(doc) -> dt.datetime | None:
    texte = doc.findtext(".//mdssi:SignatureTime/mdssi:Value", namespaces=NS) \
        or doc.findtext(".//{*}SigningTime")  # XAdES, quelle que soit sa version
    if not texte:
        return None
    try:
        d = dt.datetime.fromisoformat(texte.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def _nom_partie(uri: str | None) -> str:
    return unquote((uri or "").split("?", 1)[0]).lstrip("/").lower()


def _signataire(sig) -> tuple[x509.Certificate | None, list[x509.Certificate], str]:
    """(certificat dont la clé valide SignatureValue, tous les certificats, méthode)."""
    signed_info = sig.find("ds:SignedInfo", NS)
    if signed_info is None:
        raise ErreurOffice("SignedInfo absent")
    certs = [x509.load_der_x509_certificate(base64.b64decode("".join((t.text or "").split())))
             for t in sig.findall("ds:KeyInfo//ds:X509Certificate", NS)]
    if not certs:
        raise ErreurOffice("aucun certificat dans la signature")
    methode = signed_info.find("ds:SignatureMethod", NS).get("Algorithm")
    canonique = _c14n(signed_info, signed_info.find("ds:CanonicalizationMethod", NS).get("Algorithm"))
    valeur = base64.b64decode("".join((sig.findtext("ds:SignatureValue", namespaces=NS) or "").split()))
    return next((c for c in certs if _signature_valide(c, valeur, canonique, methode)), None), certs, methode


def _controler(sig, doc, paquet, parties) -> tuple[list[str], set[str]]:
    """Références modifiées, et parties du paquet couvertes par le Manifest signé."""
    problemes, couvertes, objets_signes = [], set(), []
    for ref in sig.find("ds:SignedInfo", NS).findall("ds:Reference", NS):
        if not _reference_intacte(ref, doc, paquet, parties):
            problemes.append(ref.get("URI"))
        if (ref.get("URI") or "").startswith("#"):
            objets_signes.append(_par_id(doc, ref.get("URI")[1:]))
    # Seul un Manifest situé dans un objet couvert par SignedInfo fait foi.
    references = [r for o in objets_signes for m in o.iter(f"{{{DS}}}Manifest") for r in m.findall("ds:Reference", NS)]
    if not references:
        raise ErreurOffice("aucune partie du document n'est couverte par la signature")
    for ref in references:
        couvertes.add(_nom_partie(ref.get("URI")))
        if not _reference_intacte(ref, doc, paquet, parties):
            problemes.append(ref.get("URI").split("?", 1)[0])
    return problemes, couvertes


def _hors_signature(p: str) -> bool:
    """Parties qu'aucune signature Office ne couvre : signatures elles-mêmes, types de contenu."""
    return p == "[content_types].xml" or p.startswith("_xmlsignatures/") or p.endswith("origin.sigs")


def _verifier_une(paquet: zipfile.ZipFile, parties: dict[str, str], nom: str) -> dict:
    """{valide, integre, problemes, non_couvertes, certificat, extras, date, algorithme, motif}"""
    doc = etree.fromstring(paquet.read(nom), _PARSEUR)
    sig = doc if doc.tag == f"{{{DS}}}Signature" else doc.find(".//ds:Signature", NS)
    if sig is None:
        raise ErreurOffice("aucun élément Signature")
    signataire, certs, methode = _signataire(sig)
    problemes, couvertes = _controler(sig, doc, paquet, parties)
    cert = signataire or certs[0]
    return {
        "valide": signataire is not None,
        "integre": not problemes,
        "problemes": problemes,
        "non_couvertes": sorted(parties[p] for p in parties if p not in couvertes and not _hors_signature(p)),
        "certificat": cert,
        "extras": [c for c in certs if c is not cert],
        "date": _date_signature(doc),
        "algorithme": methode.rsplit("#", 1)[-1].upper(),
        "motif": doc.findtext(".//{*}SignatureComments") or None,
    }


def signatures(donnees: bytes) -> tuple[list[dict], str | None]:
    """Signatures d'un document Office. Retourne (liste, remarque éventuelle)."""
    try:
        paquet = zipfile.ZipFile(BytesIO(donnees))
    except zipfile.BadZipFile:
        return [], "Document Office illisible (ce n'est pas une archive valide)."
    infos = [i for i in paquet.infolist() if not i.is_dir()]
    if sum(i.file_size for i in infos) > TAILLE_MAX:
        return [], "Document trop volumineux une fois décompressé."
    parties = {i.filename.lower(): i.filename for i in infos}
    noms = sorted(n for p, n in parties.items()
                  if p.startswith("_xmlsignatures/") and p.endswith(".xml") and "/_rels/" not in p)
    resultats = []
    for nom in noms:
        try:
            resultats.append(_verifier_une(paquet, parties, nom))
        except (ErreurOffice, etree.XMLSyntaxError, ValueError, KeyError, AttributeError) as e:
            resultats.append({"erreur": str(e)[:160] or type(e).__name__, "partie": nom})
    return resultats, None
