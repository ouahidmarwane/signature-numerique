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
from cryptography.hazmat.primitives import hashes, serialization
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


# ---------------------------------------------------------------------------
# Signature : intègre une signature XML-DSig au paquet, comme Word le fait
# ---------------------------------------------------------------------------
XADES = "http://uri.etsi.org/01903/v1.3.2#"  # NOSONAR — identifiant d'espace de noms, jamais téléchargé
DIGSIG = "http://schemas.microsoft.com/office/2006/digsig"  # NOSONAR — idem
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"  # NOSONAR — idem
R_ORIGINE = "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin"  # NOSONAR
R_SIGNATURE = "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/signature"  # NOSONAR
CT_ORIGINE = "application/vnd.openxmlformats-package.digital-signature-origin"
CT_SIGNATURE = "application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"  # NOSONAR — identifiant d'algorithme
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"  # NOSONAR — idem
C14N_10 = next(iter(C14N))


def _el(parent, tag, texte=None, **attrs):
    e = etree.SubElement(parent, tag, {k: v for k, v in attrs.items() if v is not None})
    if texte is not None:
        e.text = texte
    return e


def _types(octets: bytes) -> tuple[dict[str, str], dict[str, str]]:
    """[Content_Types].xml -> (Override par nom de partie, Default par extension)."""
    doc = etree.fromstring(octets, _PARSEUR)
    over = {e.get("PartName", "").lstrip("/").lower(): e.get("ContentType") for e in doc.findall(f"{{{TYPES}}}Override")}
    defaut = {e.get("Extension", "").lower(): e.get("ContentType") for e in doc.findall(f"{{{TYPES}}}Default")}
    return over, defaut


def _type_partie(nom: str, over: dict, defaut: dict) -> str:
    return over.get(nom.lower()) or defaut.get(nom.rsplit(".", 1)[-1].lower()) or "application/octet-stream"


def _relations(octets: bytes | None):
    if octets is None:
        return etree.Element(f"{{{RELS}}}Relationships", nsmap={None: RELS})
    return etree.fromstring(octets, _PARSEUR)


def _ajouter_relation(doc, type_, cible: str) -> None:
    ids = {r.get("Id") for r in doc}
    n = 1
    while f"rId{n}" in ids:
        n += 1
    _el(doc, f"{{{RELS}}}Relationship", Id=f"rId{n}", Type=type_, Target=cible)


def _octets_xml(doc) -> bytes:
    return etree.tostring(doc, xml_declaration=True, encoding="UTF-8", standalone=True)


def _reference(parent, uri: str, type_=None, transforms=()):
    ref = _el(parent, f"{{{DS}}}Reference", URI=uri, Type=type_)
    if transforms:
        bloc = _el(ref, f"{{{DS}}}Transforms")
        for t in transforms:
            bloc.append(t)
    _el(ref, f"{{{DS}}}DigestMethod", Algorithm=SHA256)
    _el(ref, f"{{{DS}}}DigestValue")
    return ref


def _sceller(ref, octets: bytes) -> None:
    ref.find("ds:DigestValue", NS).text = base64.b64encode(hashlib.sha256(octets).digest()).decode()


def _manifest(objet, paquet: dict[str, bytes], noms: dict[str, str], over, defaut) -> None:
    """Manifest : une Reference par partie du document, empreinte comprise."""
    manifest = _el(objet, f"{{{DS}}}Manifest")
    lecteur = _Paquet(paquet)
    for p in sorted(noms):
        if _hors_signature(p):
            continue
        nom, transforms = noms[p], []
        if p.endswith(".rels"):
            t = etree.Element(f"{{{DS}}}Transform", Algorithm=T_RELATIONS)
            for r in _relations(paquet[nom]).findall(f"{{{RELS}}}Relationship"):
                if r.get("Type") != R_ORIGINE:  # l'origine des signatures change à chaque signature
                    etree.SubElement(t, f"{{{MDSSI}}}RelationshipReference", nsmap={"mdssi": MDSSI},
                                     SourceId=r.get("Id"))
            transforms = [t, etree.Element(f"{{{DS}}}Transform", Algorithm=C14N_10)]
        ref = _reference(manifest, f"/{nom}?ContentType={_type_partie(p, over, defaut)}", transforms=transforms)
        _sceller(ref, _octets_partie(ref.get("URI"), transforms, lecteur, noms))


class _Paquet:
    """Interface `read` de ZipFile sur les parties en mémoire (réutilise _octets_partie)."""

    def __init__(self, parties: dict[str, bytes]):
        self._parties = parties

    def read(self, nom: str) -> bytes:
        return self._parties[nom]


def _xml_signature(paquet, noms, cert, autres, motif: str, maintenant: dt.datetime):
    """Élément Signature complet, sauf SignatureValue (remplie par l'appelant)."""
    over, defaut = _types(paquet[noms["[content_types].xml"]])
    sig = etree.Element(f"{{{DS}}}Signature", nsmap={None: DS}, Id="idPackageSignature")
    signed_info = _el(sig, f"{{{DS}}}SignedInfo")
    _el(signed_info, f"{{{DS}}}CanonicalizationMethod", Algorithm=C14N_10)
    _el(signed_info, f"{{{DS}}}SignatureMethod", Algorithm=RSA_SHA256)
    valeur = _el(sig, f"{{{DS}}}SignatureValue")
    x509data = _el(_el(sig, f"{{{DS}}}KeyInfo"), f"{{{DS}}}X509Data")
    for c in [cert, *autres]:
        _el(x509data, f"{{{DS}}}X509Certificate", base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode())

    horodatage = maintenant.strftime("%Y-%m-%dT%H:%M:%SZ")
    paquet_obj = _el(sig, f"{{{DS}}}Object", Id="idPackageObject")
    _manifest(paquet_obj, paquet, noms, over, defaut)
    prop = _el(_el(paquet_obj, f"{{{DS}}}SignatureProperties"), f"{{{DS}}}SignatureProperty",
               Id="idSignatureTime", Target="#idPackageSignature")
    temps = etree.SubElement(prop, f"{{{MDSSI}}}SignatureTime", nsmap={"mdssi": MDSSI})
    _el(temps, f"{{{MDSSI}}}Format", "YYYY-MM-DDThh:mm:ssTZD")
    _el(temps, f"{{{MDSSI}}}Value", horodatage)

    office_obj = _el(sig, f"{{{DS}}}Object", Id="idOfficeObject")
    prop = _el(_el(office_obj, f"{{{DS}}}SignatureProperties"), f"{{{DS}}}SignatureProperty",
               Id="idOfficeV1Details", Target="#idPackageSignature")
    v1 = etree.SubElement(prop, f"{{{DIGSIG}}}SignatureInfoV1", nsmap={None: DIGSIG})
    for tag, texte in (("SetupID", ""), ("SignatureText", ""), ("SignatureImage", ""),
                       ("SignatureComments", motif or ""), ("WindowsVersion", "10.0"),
                       ("OfficeVersion", "16.0"), ("ApplicationVersion", "16.0"), ("Monitors", "1"),
                       ("HorizontalResolution", "1920"), ("VerticalResolution", "1080"),
                       ("ColorDepth", "32"), ("SignatureProviderId", "{00000000-0000-0000-0000-000000000000}"),
                       ("SignatureProviderUrl", ""), ("SignatureProviderDetails", "9"),
                       ("SignatureType", "1")):
        _el(v1, f"{{{DIGSIG}}}{tag}", texte)

    qualif = etree.SubElement(_el(sig, f"{{{DS}}}Object"), f"{{{XADES}}}QualifyingProperties",
                              nsmap={"xd": XADES}, Target="#idPackageSignature")
    proprietes = _el(_el(qualif, f"{{{XADES}}}SignedProperties", Id="idSignedProperties"),
                     f"{{{XADES}}}SignedSignatureProperties")
    _el(proprietes, f"{{{XADES}}}SigningTime", horodatage)
    xcert = _el(_el(proprietes, f"{{{XADES}}}SigningCertificate"), f"{{{XADES}}}Cert")
    empreinte = _el(xcert, f"{{{XADES}}}CertDigest")
    _el(empreinte, f"{{{DS}}}DigestMethod", Algorithm=SHA256)
    _el(empreinte, f"{{{DS}}}DigestValue",
        base64.b64encode(cert.fingerprint(hashes.SHA256())).decode())
    serie = _el(xcert, f"{{{XADES}}}IssuerSerial")
    _el(serie, f"{{{DS}}}X509IssuerName", cert.issuer.rfc4514_string())
    _el(serie, f"{{{DS}}}X509SerialNumber", str(cert.serial_number))
    _el(_el(proprietes, f"{{{XADES}}}SignaturePolicyIdentifier"), f"{{{XADES}}}SignaturePolicyImplied")

    obj = "http://www.w3.org/2000/09/xmldsig#Object"  # NOSONAR — identifiant de type
    for uri, type_, transforms in (("#idPackageObject", obj, ()), ("#idOfficeObject", obj, ()),
                                   ("#idSignedProperties", "http://uri.etsi.org/01903#SignedProperties",  # NOSONAR
                                    (etree.Element(f"{{{DS}}}Transform", Algorithm=C14N_10),))):
        ref = _reference(signed_info, uri, type_, transforms)
        _sceller(ref, _octets_internes(uri, list(transforms), sig))
    return sig, signed_info, valeur


def signer_office(donnees: bytes, cle: rsa.RSAPrivateKey, cert: x509.Certificate,
                  autres: list[x509.Certificate] = (), motif: str = "") -> bytes:
    """Ajoute une signature XML-DSig au paquet (onglet Signatures de Word/Excel/PowerPoint).
    Les signatures déjà présentes sont conservées."""
    try:
        source = zipfile.ZipFile(BytesIO(donnees))
    except zipfile.BadZipFile:
        raise ErreurOffice("Document Office illisible (ce n'est pas une archive valide).") from None
    infos = [i for i in source.infolist() if not i.is_dir()]
    if sum(i.file_size for i in infos) > TAILLE_MAX:
        raise ErreurOffice("Document trop volumineux une fois décompressé.")
    paquet = {i.filename: source.read(i) for i in infos}
    noms = {n.lower(): n for n in paquet}
    if "[content_types].xml" not in noms or "_rels/.rels" not in noms:
        raise ErreurOffice("Ce n'est pas un document Office (parties OPC manquantes).")

    # 1. Origine des signatures (créée à la première signature), reliée depuis _rels/.rels.
    racine = _relations(paquet[noms["_rels/.rels"]])
    origine = next((r.get("Target").lstrip("/") for r in racine if r.get("Type") == R_ORIGINE), None)
    if origine is None:
        origine = "_xmlsignatures/origin.sigs"
        _ajouter_relation(racine, R_ORIGINE, origine)
        paquet[noms["_rels/.rels"]] = _octets_xml(racine)
        paquet.setdefault(origine, b"")
    dossier, fichier = origine.rsplit("/", 1) if "/" in origine else ("", origine)
    rels_origine = f"{dossier}/_rels/{fichier}.rels".lstrip("/")
    n = 1
    while f"{dossier}/sig{n}.xml".lstrip("/").lower() in noms:
        n += 1
    nom_sig = f"{dossier}/sig{n}.xml".lstrip("/")
    existant = noms.get(rels_origine.lower())
    relations = _relations(paquet[existant] if existant else None)
    _ajouter_relation(relations, R_SIGNATURE, f"sig{n}.xml")
    paquet[existant or rels_origine] = _octets_xml(relations)

    # 2. Types de contenu de l'origine et de la nouvelle signature.
    cle_types = noms["[content_types].xml"]
    types = etree.fromstring(paquet[cle_types], _PARSEUR)
    over, defaut = _types(paquet[cle_types])
    if _type_partie(origine, over, defaut) != CT_ORIGINE:
        etree.SubElement(types, f"{{{TYPES}}}Override", PartName=f"/{origine}", ContentType=CT_ORIGINE)
    etree.SubElement(types, f"{{{TYPES}}}Override", PartName=f"/{nom_sig}", ContentType=CT_SIGNATURE)
    paquet[cle_types] = _octets_xml(types)

    # 3. La signature elle-même, sur l'état final des parties.
    noms = {k.lower(): k for k in paquet}
    sig, signed_info, valeur = _xml_signature(paquet, noms, cert, list(autres), motif,
                                              dt.datetime.now(dt.timezone.utc))
    valeur.text = base64.b64encode(cle.sign(_c14n(signed_info, C14N_10), padding.PKCS1v15(), hashes.SHA256())).decode()
    paquet[nom_sig] = _octets_xml(sig)

    sortie = BytesIO()
    with zipfile.ZipFile(sortie, "w", zipfile.ZIP_DEFLATED) as z:
        for nom, octets in paquet.items():  # ordre d'origine ([Content_Types].xml en tête)
            z.writestr(nom, octets)
    return sortie.getvalue()
