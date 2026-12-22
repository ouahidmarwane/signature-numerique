"""Tests unitaires.  Lancement :  python -m unittest discover -s tests -v"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from signature_tool import autorite  # noqa: E402
from signature_tool import crypto_core as cc  # noqa: E402
from signature_tool import rsa_manuel  # noqa: E402

# L'autorité de test vit dans un dossier temporaire, jamais dans le dépôt.
autorite.DOSSIER = tempfile.mkdtemp(prefix="autorite-test-")
for _var in ("AUTORITE_CLE", "AUTORITE_CERT", "AUTORITE_REVOQUES", "VERCEL", "URL_PUBLIQUE",
             "VERCEL_PROJECT_PRODUCTION_URL"):
    os.environ.pop(_var, None)


class TestSignature(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cle = cc.generer_cles(2048)
        cls.autre_cle = cc.generer_cles(2048)

    def setUp(self):
        self.dossier = tempfile.mkdtemp()
        self.doc = os.path.join(self.dossier, "document.txt")
        with open(self.doc, "wb") as f:
            f.write(b"Ceci est un document important.\n" * 1000)

    def tearDown(self):
        shutil.rmtree(self.dossier)

    def test_sha256_connu(self):
        chemin = os.path.join(self.dossier, "abc.txt")
        with open(chemin, "wb") as f:
            f.write(b"abc")
        self.assertEqual(
            cc.sha256_fichier(chemin).hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_signature_valide(self):
        cc.signer_fichier(self.doc, self.cle, signataire="Alice")
        res = cc.verifier_fichier(self.doc, self.cle.public_key())
        self.assertTrue(res.valide)
        self.assertEqual(res.infos["signataire"], "Alice")

    def test_fichier_modifie(self):
        cc.signer_fichier(self.doc, self.cle)
        with open(self.doc, "ab") as f:
            f.write(b"!")
        res = cc.verifier_fichier(self.doc, self.cle.public_key())
        self.assertFalse(res.valide)
        self.assertTrue(res.fichier_modifie)

    def test_mauvaise_cle_publique(self):
        cc.signer_fichier(self.doc, self.cle)
        res = cc.verifier_fichier(self.doc, self.autre_cle.public_key())
        self.assertFalse(res.valide)
        self.assertFalse(res.fichier_modifie)

    def test_signature_falsifiee(self):
        import base64
        import json
        sig = cc.signer_fichier(self.doc, self.cle)
        with open(sig, encoding="utf-8") as f:
            contenu = json.load(f)
        brut = bytearray(base64.b64decode(contenu["signature"]))
        brut[10] ^= 0xFF
        contenu["signature"] = base64.b64encode(bytes(brut)).decode()
        with open(sig, "w", encoding="utf-8") as f:
            json.dump(contenu, f)
        self.assertFalse(cc.verifier_fichier(self.doc, self.cle.public_key()).valide)

    def test_cles_chiffrees_pem(self):
        prive = os.path.join(self.dossier, "k", "prive.pem")
        public = os.path.join(self.dossier, "k", "public.pem")
        cc.sauvegarder_cles(self.cle, prive, public, "motdepasse")
        with self.assertRaises(ValueError):
            cc.charger_cle_privee(prive, "mauvais")
        cle = cc.charger_cle_privee(prive, "motdepasse")
        cc.signer_fichier(self.doc, cle)
        self.assertTrue(cc.verifier_fichier(self.doc, cc.charger_cle_publique(public)).valide)

    def test_taille_cle_trop_petite(self):
        with self.assertRaises(ValueError):
            cc.generer_cles(1024)


class TestCasLimites(unittest.TestCase):
    """Fichier vide, signature absente ou corrompue, incohérences."""

    @classmethod
    def setUpClass(cls):
        cls.cle = cc.generer_cles(2048)
        cls.autre_cle = cc.generer_cles(2048)

    def setUp(self):
        self.dossier = tempfile.mkdtemp()
        self.doc = os.path.join(self.dossier, "document.txt")
        with open(self.doc, "wb") as f:
            f.write(b"contenu du document\n")

    def tearDown(self):
        shutil.rmtree(self.dossier)

    def _ecrire(self, nom, contenu: bytes) -> str:
        chemin = os.path.join(self.dossier, nom)
        with open(chemin, "wb") as f:
            f.write(contenu)
        return chemin

    def _modifier_sig(self, **champs) -> str:
        import json
        sig = cc.signer_fichier(self.doc, self.cle)
        with open(sig, encoding="utf-8") as f:
            contenu = json.load(f)
        contenu.update(champs)
        with open(sig, "w", encoding="utf-8") as f:
            json.dump(contenu, f)
        return sig

    def test_signer_fichier_vide(self):
        vide = self._ecrire("vide.txt", b"")
        with self.assertRaisesRegex(ValueError, "vide"):
            cc.signer_fichier(vide, self.cle)
        self.assertFalse(os.path.exists(vide + ".sig"))

    def test_signer_donnees_vides(self):
        with self.assertRaisesRegex(ValueError, "vide"):
            cc.signer_donnees(b"", "vide.txt", self.cle)

    def test_signer_un_dossier(self):
        with self.assertRaisesRegex(ValueError, "dossier"):
            cc.signer_fichier(self.dossier, self.cle)

    def test_signer_fichier_introuvable(self):
        with self.assertRaises(FileNotFoundError):
            cc.signer_fichier(os.path.join(self.dossier, "absent.txt"), self.cle)

    def test_verifier_sans_sig(self):
        with self.assertRaisesRegex(ValueError, "Aucune signature trouvée"):
            cc.verifier_fichier(self.doc, self.cle.public_key())

    def test_sig_vide(self):
        self._ecrire("document.txt.sig", b"")
        with self.assertRaisesRegex(ValueError, "signature est vide"):
            cc.verifier_fichier(self.doc, self.cle.public_key())

    def test_sig_tronque(self):
        sig = cc.signer_fichier(self.doc, self.cle)
        with open(sig, "rb") as f:
            debut = f.read(40)
        self._ecrire("document.txt.sig", debut)
        with self.assertRaisesRegex(ValueError, "JSON invalide"):
            cc.verifier_fichier(self.doc, self.cle.public_key())

    def test_sig_binaire(self):
        self._ecrire("document.txt.sig", bytes(range(256)))
        with self.assertRaisesRegex(ValueError, "illisible"):
            cc.verifier_fichier(self.doc, self.cle.public_key())

    def test_sha256_corrompu(self):
        self._modifier_sig(sha256="abc")
        with self.assertRaisesRegex(ValueError, "corrompu"):
            cc.verifier_fichier(self.doc, self.cle.public_key())

    def test_taille_differente(self):
        self._modifier_sig(taille_fichier=999)
        res = cc.verifier_fichier(self.doc, self.cle.public_key())
        self.assertTrue(res.valide)  # la taille n'est pas signée : simple avertissement
        self.assertTrue(any("Taille différente" in a for a in res.avertissements))

    def test_fichier_tronque(self):
        cc.signer_fichier(self.doc, self.cle)
        with open(self.doc, "r+b") as f:
            f.truncate(5)
        res = cc.verifier_fichier(self.doc, self.cle.public_key())
        self.assertFalse(res.valide)
        self.assertTrue(res.fichier_modifie)
        self.assertTrue(any("tronqué" in a for a in res.avertissements))

    def test_signature_pour_un_autre_fichier(self):
        sig = cc.signer_fichier(self.doc, self.cle)
        autre = self._ecrire("autre.txt", b"contenu du document\n")  # même contenu, autre nom
        res = cc.verifier_fichier(autre, self.cle.public_key(), sig)
        self.assertTrue(res.valide)
        self.assertTrue(any("document.txt" in a for a in res.avertissements))

    def test_mauvaise_cle_message(self):
        cc.signer_fichier(self.doc, self.cle)
        res = cc.verifier_fichier(self.doc, self.autre_cle.public_key())
        self.assertFalse(res.valide)
        self.assertIs(res.cle_concorde, False)
        self.assertIn("pas celle du signataire", res.message)

    def test_verification_ok_sans_avertissement(self):
        cc.signer_fichier(self.doc, self.cle)
        res = cc.verifier_fichier(self.doc, self.cle.public_key())
        self.assertTrue(res.valide)
        self.assertIs(res.cle_concorde, True)
        self.assertEqual(res.avertissements, [])


class TestAPIWeb(unittest.TestCase):
    """Messages renvoyés par le serveur web pour les cas limites."""

    @classmethod
    def setUpClass(cls):
        import web_server
        cls.ws = web_server
        cle = cc.generer_cles(2048)
        prive, public = cc.cles_en_pem(cle)
        cls.prive, cls.public = prive.decode(), public.decode()

    def test_signer_fichier_vide(self):
        with self.assertRaises(self.ws.ErreurAPI) as ctx:
            self.ws.api_sign({"fichier": "", "nom": "vide.txt", "cle_privee": self.prive})
        self.assertIn("vide", ctx.exception.message)

    def test_fichier_absent(self):
        with self.assertRaises(self.ws.ErreurAPI) as ctx:
            self.ws.api_sign({"cle_privee": self.prive})
        self.assertIn("manquant", ctx.exception.message)

    def test_verifier_avec_avertissements(self):
        import base64
        b64 = base64.b64encode(b"bonjour").decode()
        sig = cc.signer_donnees(b"bonjour", "a.txt", cc.cle_privee_depuis_pem(self.prive.encode()))
        r = self.ws.api_verify({"fichier": b64, "nom": "b.txt", "signature": sig, "cle_publique": self.public})
        self.assertTrue(r["valide"])
        self.assertTrue(r["cle_concorde"])
        self.assertEqual(len(r["avertissements"]), 1)

    def test_verifier_fichier_vide(self):
        import base64
        sig = cc.signer_donnees(b"x", "a.txt", cc.cle_privee_depuis_pem(self.prive.encode()))
        r = self.ws.api_verify({"fichier": "", "nom": "a.txt", "signature": sig, "cle_publique": self.public})
        self.assertFalse(r["valide"])
        self.assertTrue(any("vide" in a for a in r["avertissements"]))


class TestRSAManuel(unittest.TestCase):
    def test_signature_manuelle(self):
        pub, priv = rsa_manuel.generer_cles(1024)
        s = rsa_manuel.signer(b"bonjour", priv)
        self.assertTrue(rsa_manuel.verifier(b"bonjour", s, pub))
        self.assertFalse(rsa_manuel.verifier(b"bonjouR", s, pub))

    def test_miller_rabin(self):
        self.assertTrue(rsa_manuel.est_probablement_premier(2**127 - 1))
        self.assertFalse(rsa_manuel.est_probablement_premier(561))  # nombre de Carmichael


if __name__ == "__main__":
    unittest.main()


class TestSignaturesIntegrees(unittest.TestCase):
    """Certificat X.509, PDF (PAdES), CMS (.p7s) et Authenticode."""

    @classmethod
    def setUpClass(cls):
        import warnings
        warnings.simplefilter("ignore")
        from signature_tool import signatures_integrees as si
        cls.si = si
        cls.cle = cc.generer_cles(2048)
        cls.cert = si.creer_certificat(cls.cle, "Alice Test", auto_signe=True)
        cls.pdf = cls._pdf_vierge()

    @staticmethod
    def _pdf_vierge() -> bytes:
        from io import BytesIO
        from pyhanko.pdf_utils import generic, writer
        w = writer.PdfFileWriter()
        w.insert_page(generic.DictionaryObject({
            generic.NameObject("/Type"): generic.NameObject("/Page"),
            generic.NameObject("/MediaBox"): generic.ArrayObject([generic.NumberObject(x) for x in (0, 0, 595, 842)]),
        }))
        b = BytesIO()
        w.write(b)
        return b.getvalue()

    def _approuve(self):
        """Simule l'ajout du certificat aux racines de confiance de Windows."""
        from unittest import mock
        from signature_tool import revocation
        return mock.patch.object(revocation, "racines", return_value=(self.cert,))

    def test_certificat_limite_a_la_signature(self):
        from cryptography import x509
        from cryptography.x509.oid import ExtendedKeyUsageOID
        bc = self.cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        self.assertFalse(bc.ca)
        eku = self.cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        self.assertIn(ExtendedKeyUsageOID.CODE_SIGNING, eku)
        self.assertNotIn(ExtendedKeyUsageOID.SERVER_AUTH, eku)

    def test_pfx_aller_retour(self):
        pfx = self.si.exporter_pfx(self.cle, self.cert, "mdp")
        cle, cert = self.si.charger_pfx(pfx, "mdp")
        self.assertEqual(cert, self.cert)
        with self.assertRaises(self.si.ErreurSignature):
            self.si.charger_pfx(pfx, "faux")

    def test_pdf_signe_non_approuve_puis_approuve(self):
        signe = self.si.signer(self.pdf, "doc.pdf", self.cle, self.cert, "Test")
        self.assertEqual(signe["type"], "pdf")
        r = self.si.analyser(signe["contenu"], signe["nom"])
        self.assertEqual([s["statut"] for s in r["signatures"]], ["non_approuve"])
        self.assertEqual(r["signatures"][0]["certificat"]["titulaire"], "Alice Test")
        with self._approuve():
            r = self.si.analyser(signe["contenu"], signe["nom"])
        self.assertEqual(r["signatures"][0]["statut"], "valide")

    def test_pdf_modifie(self):
        signe = bytearray(self.si.signer(self.pdf, "doc.pdf", self.cle, self.cert)["contenu"])
        i = signe.find(b"/MediaBox")
        signe[i + 12] = ord("9")
        r = self.si.analyser(bytes(signe), "doc-signe.pdf")
        self.assertEqual(r["signatures"][0]["statut"], "modifie")

    def test_pdf_non_signe(self):
        r = self.si.analyser(self.pdf, "doc.pdf")
        self.assertEqual(r["signatures"], [])
        self.assertTrue(r["remarques"])

    def _p7s(self, donnees, nom):
        """Signature détachée (ancien format, toujours vérifiable)."""
        return {"contenu": self.si.signer_cms(donnees, self.cle, self.cert), "nom": f"{nom}.p7s"}

    def test_p7m_contient_document_et_signature(self):
        import base64
        txt = b"Contrat : Alice paie 100 euros a Bob.\n"
        r = self.si.signer(txt, "contrat.txt", self.cle, self.cert, catalogue=False)
        self.assertEqual((r["type"], r["nom"]), ("p7m", "contrat.txt.p7m"))
        with self._approuve():
            ok = self.si.analyser(r["contenu"], r["nom"])
            ko = self.si.analyser(r["contenu"].replace(b"100", b"900"), r["nom"])
        self.assertEqual(ok["signatures"][0]["statut"], "valide")
        self.assertEqual(ok["document"]["nom"], "contrat.txt")
        self.assertEqual(base64.b64decode(ok["document"]["contenu"]), txt)
        self.assertEqual(ko["signatures"][0]["statut"], "modifie")

    def test_cms_detachee(self):
        txt = b"Contrat : Alice paie 100 euros a Bob.\n"
        p7s = self._p7s(txt, "contrat.txt")
        with self._approuve():
            ok = self.si.analyser(txt, "contrat.txt", p7s["contenu"], p7s["nom"])
            ko = self.si.analyser(txt.replace(b"100", b"900"), "contrat.txt", p7s["contenu"], p7s["nom"])
        self.assertEqual(ok["signatures"][0]["statut"], "valide")
        self.assertIsNotNone(ok["signatures"][0]["date"])
        self.assertEqual(ko["signatures"][0]["statut"], "modifie")

    def test_p7s_d_un_autre_fichier(self):
        p7s = self._p7s(b"contenu de test", "test.txt")
        r = self.si.analyser(b"un autre document", "portfolio.docx", p7s["contenu"], p7s["nom"])
        self.assertEqual(r["signatures"][0]["statut"], "autre_fichier")
        self.assertIn("test.txt", r["signatures"][0]["message"])

    def test_p7s_meme_nom_contenu_modifie(self):
        p7s = self._p7s(b"contenu de test", "test.txt")
        r = self.si.analyser(b"contenu modifie", "test.txt", p7s["contenu"], p7s["nom"])
        self.assertEqual(r["signatures"][0]["statut"], "modifie")

    def test_p7s_fichier_renomme(self):
        p7s = self._p7s(b"contenu de test", "test.txt")
        r = self.si.analyser(b"contenu de test", "copie.txt", p7s["contenu"], p7s["nom"])
        self.assertEqual(r["signatures"][0]["statut"], "non_approuve")
        self.assertIn("renommé", r["signatures"][0]["avertissement"])

    def test_p7s_seul(self):
        p7s = self._p7s(b"x", "a.txt")["contenu"]
        r = self.si.analyser(p7s, "a.txt.p7s")
        self.assertEqual(r["signatures"][0]["statut"], "a_completer")
        self.assertEqual(r["signatures"][0]["certificat"]["titulaire"], "Alice Test")

    def test_fichier_texte_sans_signature(self):
        r = self.si.analyser(b"bonjour", "test.txt")
        self.assertEqual(r["signatures"], [])
        self.assertIn("ne peut pas contenir", r["remarques"][0])

    def test_ancien_sig_demande_la_cle(self):
        import json
        infos = cc.signer_donnees(b"bonjour", "a.txt", self.cle, "Alice")
        r = self.si.analyser(b"bonjour", "a.txt", json.dumps(infos).encode(), "a.txt.sig")
        self.assertEqual(r["signatures"][0]["statut"], "cle_requise")

    @unittest.skipUnless(sys.platform == "win32", "Authenticode nécessite Windows")
    def test_authenticode_ps1(self):
        ps1 = b"Write-Output 'bonjour'\r\n"
        signe = self.si.signer(ps1, "script.ps1", self.cle, self.cert)
        self.assertEqual(signe["type"], "authenticode")
        self.assertIn(b"SIG # Begin signature block", signe["contenu"])
        r = self.si.analyser(signe["contenu"], signe["nom"])
        self.assertEqual(r["signatures"][0]["certificat"]["titulaire"], "Alice Test")
        self.assertIn(r["signatures"][0]["statut"], ("non_approuve", "valide"))
        modifie = signe["contenu"].replace(b"bonjour", b"bonsoir")
        self.assertEqual(self.si.analyser(modifie, signe["nom"])["signatures"][0]["statut"], "modifie")

    def _catalogue_couvre(self, catalogue: bytes, nom: str, donnees: bytes) -> str:
        """Statut de Test-FileCatalog (« Valid » si le catalogue contient l'empreinte du fichier)."""
        import subprocess
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, nom), "wb") as f:
                f.write(donnees)
            cat = os.path.join(d, "c.cat")
            with open(cat, "wb") as f:
                f.write(catalogue)
            r = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "(Test-FileCatalog -Path $env:F -CatalogFilePath $env:C).ToString()"],
                capture_output=True, text=True, timeout=120,
                env={**os.environ, "F": os.path.join(d, nom), "C": cat},
            )
            return r.stdout.strip()
        finally:
            shutil.rmtree(d, ignore_errors=True)

    @unittest.skipUnless(sys.platform == "win32", "Catalogues Windows")
    def test_catalogue_pdf_couvre_le_pdf_signe(self):
        r = self.si.signer(self.pdf, "contrat.pdf", self.cle, self.cert)
        self.assertTrue(self.si.est_catalogue_outil(r["catalogue"]))
        self.assertTrue(r["nom_catalogue"].startswith(self.si.PREFIXE_CATALOGUE))
        self.assertEqual(self._catalogue_couvre(r["catalogue"], r["nom"], r["contenu"]), "Valid")
        self.assertNotEqual(self._catalogue_couvre(r["catalogue"], "contrat.pdf", self.pdf), "Valid")

    @unittest.skipUnless(sys.platform == "win32", "Catalogues Windows")
    def test_catalogue_docx_signe_par_le_certificat(self):
        import subprocess
        with open(os.path.join(TestOffice.DOSSIER, "hello-world-signed.docx"), "rb") as f:
            docx = f.read()
        r = self.si.signer(docx, "rapport.docx", self.cle, self.cert)
        self.assertEqual((r["type"], r["nom"]), ("office", "rapport-signe.docx"))
        self.assertEqual(self._catalogue_couvre(r["catalogue"], r["nom"], r["contenu"]), "Valid")
        self.assertNotEqual(self._catalogue_couvre(r["catalogue"], "rapport.docx", docx), "Valid")
        d = tempfile.mkdtemp()
        try:
            cat = os.path.join(d, "c.cat")
            with open(cat, "wb") as f:
                f.write(r["catalogue"])
            sujet = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "(Get-AuthenticodeSignature -LiteralPath $env:C).SignerCertificate.Subject"],
                capture_output=True, text=True, timeout=120, env={**os.environ, "C": cat},
            ).stdout.strip()
        finally:
            shutil.rmtree(d, ignore_errors=True)
        self.assertEqual(sujet, "CN=Alice Test")

    def test_catalogue_refuse_autre_contenu(self):
        self.assertFalse(self.si.est_catalogue_outil(self.pdf))
        self.assertFalse(self.si.est_catalogue_outil(b""))
        p7s = self.si.signer_cms(b"bonjour", self.cle, self.cert)
        self.assertFalse(self.si.est_catalogue_outil(p7s))

    def test_retrait_limite_aux_catalogues_de_l_outil(self):
        for nom in ("oem1.cat", "Microsoft-Windows-Client.cat", "SignatureNumerique_x.exe"):
            with self.assertRaises(self.si.ErreurSignature):
                self.si.retirer_catalogue(nom)


class TestGardeOrigine(unittest.TestCase):
    """Le serveur refuse les requêtes envoyées par une autre page web."""

    def _gestionnaire(self, entetes):
        import web_server
        g = web_server.Gestionnaire.__new__(web_server.Gestionnaire)
        g.headers = entetes
        g.server = type("S", (), {"server_address": ("127.0.0.1", 8765)})()
        return g

    def test_origines(self):
        json_local = {"Content-Type": "application/json", "Host": "127.0.0.1:8765"}
        self.assertTrue(self._gestionnaire(json_local)._requete_locale())
        self.assertTrue(self._gestionnaire({**json_local, "Origin": "http://127.0.0.1:8765"})._requete_locale())
        self.assertFalse(self._gestionnaire({**json_local, "Origin": "https://evil.example"})._requete_locale())
        self.assertFalse(self._gestionnaire({**json_local, "Host": "evil.example:8765"})._requete_locale())
        self.assertFalse(self._gestionnaire({**json_local, "Content-Type": "text/plain"})._requete_locale())


class TestRevocation(unittest.TestCase):
    """Chaîne de certification, OCSP et CRL avec une fausse autorité de certification."""

    @classmethod
    def setUpClass(cls):
        import datetime as dt
        import warnings
        warnings.simplefilter("ignore")
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID
        from signature_tool import revocation, signatures_integrees as si
        cls.rv, cls.si, cls.x509, cls.hashes = revocation, si, x509, hashes
        cls.now = dt.datetime.now(dt.timezone.utc)
        jour = dt.timedelta(days=1)

        cls.cle_ca = cc.generer_cles(2048)
        nom_ca = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Autorité Test")])
        cls.ca = (x509.CertificateBuilder().subject_name(nom_ca).issuer_name(nom_ca)
                  .public_key(cls.cle_ca.public_key()).serial_number(1)
                  .not_valid_before(cls.now - jour).not_valid_after(cls.now + 365 * jour)
                  .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                  .sign(cls.cle_ca, hashes.SHA256()))
        cls.cle = cc.generer_cles(2048)
        cls.feuille = (x509.CertificateBuilder()
                       .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bob Signataire")]))
                       .issuer_name(nom_ca).public_key(cls.cle.public_key()).serial_number(4242)
                       .not_valid_before(cls.now - jour).not_valid_after(cls.now + 30 * jour)
                       .add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
                           AuthorityInformationAccessOID.OCSP,
                           x509.UniformResourceIdentifier("http://ocsp.exemple.test"))]), critical=False)
                       .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                           [x509.UniformResourceIdentifier("http://crl.exemple.test/ca.crl")], None, None, None)]),
                           critical=False)
                       .sign(cls.cle_ca, hashes.SHA256()))

    def setUp(self):
        from unittest import mock
        self.rv._cache.clear()
        self.patches = [mock.patch.object(self.rv, "racines", return_value=(self.ca,)),
                        mock.patch.object(self.rv, "intermediaires", return_value=())]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def _ocsp(self, statut, faux=False):
        import datetime as dt
        from cryptography.hazmat.primitives import serialization
        from cryptography.x509 import ocsp
        x509 = self.x509
        revoque = statut == ocsp.OCSPCertStatus.REVOKED
        b = (ocsp.OCSPResponseBuilder()
             .add_response(cert=self.feuille, issuer=self.ca, algorithm=self.hashes.SHA1(), cert_status=statut,
                           this_update=self.now, next_update=self.now + dt.timedelta(days=1),
                           revocation_time=self.now - dt.timedelta(hours=2) if revoque else None,
                           revocation_reason=x509.ReasonFlags.key_compromise if revoque else None)
             )
        cle, repondeur = self.cle_ca, self.ca
        if faux:  # un imposteur qui se fait passer pour l'autorité, avec sa propre clé
            cle = cc.generer_cles(2048)
            repondeur = (x509.CertificateBuilder().subject_name(self.ca.subject).issuer_name(self.ca.subject)
                         .public_key(cle.public_key()).serial_number(2)
                         .not_valid_before(self.ca.not_valid_before_utc).not_valid_after(self.ca.not_valid_after_utc)
                         .sign(cle, self.hashes.SHA256()))
        b = b.responder_id(ocsp.OCSPResponderEncoding.HASH, repondeur).certificates([repondeur])
        return b.sign(cle, self.hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def _crl(self, revoque):
        import datetime as dt
        from cryptography.hazmat.primitives import serialization
        x509 = self.x509
        b = (x509.CertificateRevocationListBuilder().issuer_name(self.ca.subject)
             .last_update(self.now).next_update(self.now + dt.timedelta(days=1)))
        if revoque:
            b = b.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(self.feuille.serial_number)
                .revocation_date(self.now - dt.timedelta(hours=1))
                .add_extension(x509.CRLReason(x509.ReasonFlags.superseded), critical=False).build())
        return b.sign(self.cle_ca, self.hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def _reseau(self, ocsp=None, crl=None):
        from unittest import mock

        def poste(url, donnees, type_contenu):
            if ocsp is None:
                raise OSError("injoignable")
            return ocsp

        def lit(url, taille_max=0):
            if crl is None:
                raise OSError("injoignable")
            return crl
        return mock.patch.multiple(self.rv, _http_post=poste, _http_get=lit)

    def test_ocsp_bon(self):
        from cryptography.x509 import ocsp
        with self._reseau(ocsp=self._ocsp(ocsp.OCSPCertStatus.GOOD)):
            r = self.rv.analyser_chaine(self.feuille)
        self.assertTrue(r["approuvee"])
        self.assertEqual(r["revocation"]["etat"], "bon")
        self.assertEqual(r["revocation"]["source"], "OCSP")
        self.assertEqual([e["role"] for e in r["chaine"]], ["signataire", "racine"])

    def test_ocsp_revoque(self):
        from cryptography.x509 import ocsp
        with self._reseau(ocsp=self._ocsp(ocsp.OCSPCertStatus.REVOKED)):
            r = self.rv.analyser_chaine(self.feuille)
        self.assertEqual(r["revocation"]["etat"], "revoque")
        self.assertEqual(r["revocation"]["raison"], "clé privée compromise")

    def test_ocsp_falsifie_ignore_puis_crl(self):
        from cryptography.x509 import ocsp
        faux = self._ocsp(ocsp.OCSPCertStatus.REVOKED, faux=True)
        with self._reseau(ocsp=faux, crl=self._crl(revoque=False)):
            r = self.rv.analyser_chaine(self.feuille)
        self.assertEqual(r["revocation"]["etat"], "bon")
        self.assertEqual(r["revocation"]["source"], "CRL")

    def test_crl_revoque_quand_ocsp_injoignable(self):
        with self._reseau(crl=self._crl(revoque=True)):
            r = self.rv.analyser_chaine(self.feuille)
        self.assertEqual(r["revocation"]["etat"], "revoque")
        self.assertEqual(r["revocation"]["source"], "CRL")
        self.assertEqual(r["revocation"]["raison"], "certificat remplacé")

    def test_inconnu_hors_ligne(self):
        with self._reseau():
            r = self.rv.analyser_chaine(self.feuille)
        self.assertEqual(r["revocation"]["etat"], "inconnu")
        self.assertIn("injoignable", r["revocation"]["detail"])

    def test_auto_signe_sans_objet(self):
        r = self.rv.analyser_chaine(self.ca)
        self.assertEqual(r["revocation"]["etat"], "sans_objet")

    def test_signature_cms_avec_certificat_revoque(self):
        from cryptography.x509 import ocsp
        p7s = self.si.signer_cms(b"contrat", self.cle, self.feuille)
        with self._reseau(ocsp=self._ocsp(ocsp.OCSPCertStatus.REVOKED)):
            r = self.si.analyser(b"contrat", "contrat.txt", p7s, "contrat.txt.p7s")
        self.assertEqual(r["signatures"][0]["statut"], "revoque")
        self.assertEqual(r["signatures"][0]["revocation"]["etat"], "revoque")

    def test_signature_cms_valide_par_autorite(self):
        from cryptography.x509 import ocsp
        p7s = self.si.signer_cms(b"contrat", self.cle, self.feuille)
        with self._reseau(ocsp=self._ocsp(ocsp.OCSPCertStatus.GOOD)):
            r = self.si.analyser(b"contrat", "contrat.txt", p7s, "contrat.txt.p7s")
        self.assertEqual(r["signatures"][0]["statut"], "valide")

    def test_urls_locales_refusees(self):
        for url in ("http://127.0.0.1/ocsp", "http://192.168.1.1/crl", "file:///C:/Windows/win.ini",
                    "ftp://exemple.com/x", "http://localhost/x"):
            self.assertFalse(self.rv._url_autorisee(url), url)


class TestAutorite(unittest.TestCase):
    """Autorité de certification de la plateforme : émission, confiance, révocation."""

    @classmethod
    def setUpClass(cls):
        import warnings
        warnings.simplefilter("ignore")
        from signature_tool import revocation, signatures_integrees as si
        cls.si, cls.rv = si, revocation
        cls.cle = cc.generer_cles(2048)
        cls.cert = si.creer_certificat(cls.cle, "Claire Certifiee")
        cls.pdf = TestSignaturesIntegrees._pdf_vierge()

    def setUp(self):
        self.rv._cache.clear()
        os.environ.pop("AUTORITE_REVOQUES", None)

    def tearDown(self):
        os.environ.pop("AUTORITE_REVOQUES", None)
        self.rv._cache.clear()

    def _revoquer(self):
        os.environ["AUTORITE_REVOQUES"] = f"{self.cert.serial_number:x}:2026-01-02:cle_compromise"

    def test_certificat_emis_par_l_autorite(self):
        from cryptography import x509
        ca = autorite.certificat()
        self.assertEqual(self.cert.issuer, ca.subject)
        self.cert.verify_directly_issued_by(ca)
        self.assertFalse(self.cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        bc = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
        self.assertTrue(bc.ca)
        self.assertEqual(bc.path_length, 0)
        self.assertTrue(self.si.est_approuve(self.cert))
        self.assertEqual(self.si.etat_confiance(self.cert)["etat"], "plateforme")

    def test_auto_signe_non_reconnu(self):
        auto = self.si.creer_certificat(self.cle, "Mallory", auto_signe=True)
        self.assertFalse(self.si.est_approuve(auto))
        self.assertEqual(self.si.etat_confiance(auto)["etat"], "auto_signe")

    def test_pdf_valide_sans_rien_installer(self):
        signe = self.si.signer(self.pdf, "doc.pdf", self.cle, self.cert)["contenu"]
        r = self.si.analyser(signe, "doc-signe.pdf")
        s = r["signatures"][0]
        self.assertEqual(s["statut"], "valide")
        self.assertEqual(s["revocation"]["etat"], "bon")
        self.assertEqual([e["role"] for e in s["chaine"]], ["signataire", "racine"])

    def test_cms_puis_revocation(self):
        p7s = self.si.signer(b"contrat", "contrat.txt", self.cle, self.cert)["contenu"]
        ok = self.si.analyser(b"contrat", "contrat.txt", p7s, "contrat.txt.p7s")
        self.assertEqual(ok["signatures"][0]["statut"], "valide")
        self._revoquer()
        self.rv._cache.clear()
        ko = self.si.analyser(b"contrat", "contrat.txt", p7s, "contrat.txt.p7s")
        self.assertEqual(ko["signatures"][0]["statut"], "revoque")
        self.assertIn("clé privée compromise", ko["signatures"][0]["message"])
        self.assertEqual(self.si.etat_confiance(self.cert)["etat"], "revoque")

    def test_crl_signee(self):
        from cryptography import x509
        self._revoquer()
        crl = x509.load_der_x509_crl(autorite.crl())
        self.assertTrue(crl.is_signature_valid(autorite.certificat().public_key()))
        self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(self.cert.serial_number))

    def test_url_publique_dans_le_certificat(self):
        from cryptography import x509
        os.environ["URL_PUBLIQUE"] = "https://signature.exemple.app/"
        try:
            c = self.si.creer_certificat(self.cle, "Avec URL")
        finally:
            os.environ.pop("URL_PUBLIQUE")
        dp = c.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        self.assertEqual(dp[0].full_name[0].value, "https://signature.exemple.app/api/autorite.crl")

    def test_revocation_par_le_titulaire(self):
        import base64
        import web_server as ws
        k = ws.api_keygen({"nom": "Rita Revoquee", "taille": 2048})
        corps = {"cle_privee": k["cle_privee"], "certificat": k["certificat"]}
        # Une autre clé ne peut pas révoquer ce certificat.
        intrus = cc.cles_en_pem(cc.generer_cles(2048))[0].decode()
        with self.assertRaises(ws.ErreurAPI):
            ws.api_revoquer({**corps, "cle_privee": intrus})
        # Un certificat auto-signé n'est pas révocable par l'autorité.
        cle = cc.cle_privee_depuis_pem(k["cle_privee"].encode())
        auto = self.si.certificat_en_pem(self.si.creer_certificat(cle, "Rita", auto_signe=True)).decode()
        with self.assertRaises(ws.ErreurAPI):
            ws.api_revoquer({**corps, "certificat": auto})

        r = ws.api_revoquer({**corps, "raison": "cle_compromise"})
        self.assertEqual(r["confiance"]["etat"], "revoque")
        self.assertEqual(r["revocation"]["etat"], "revoque")
        serie = k["cert"]["serie"]
        lignes = ws.api_revoques({})["revoques"]
        ligne = next(x for x in lignes if x["serie"] == serie)
        self.assertEqual(ligne["titulaire"], "Rita Revoquee")
        self.assertIn("compromise", ligne["raison"])
        # Révoquer deux fois ne crée pas de doublon.
        ws.api_revoquer(corps)
        self.assertEqual(sum(x["serie"] == serie for x in ws.api_revoques({})["revoques"]), 1)
        # La CRL publiée le contient, et le certificat ne peut plus signer.
        from cryptography import x509
        crl = x509.load_der_x509_crl(autorite.crl())
        self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(int(serie, 16)))
        with self.assertRaises(ws.ErreurAPI):
            ws.api_sign({**corps, "fichier": base64.b64encode(b"x").decode(), "nom": "x.txt"})

    def test_revocation_refusee_sur_hebergement(self):
        import web_server as ws
        k = ws.api_keygen({"nom": "Hugo", "taille": 2048})
        os.environ["AUTORITE_REVOQUES"] = "ff:2026-01-01:non_precise"
        with self.assertRaises(ws.ErreurAPI) as ctx:
            ws.api_revoquer({"cle_privee": k["cle_privee"], "certificat": k["certificat"]})
        self.assertEqual(ctx.exception.statut, 409)
        self.assertFalse(ws.api_revoques({})["modifiable"])

    def test_revocation_sur_hebergement_avec_redis(self):
        """Sur Vercel, la révocation est enregistrée dans Upstash Redis (API REST simulée)."""
        import json
        from unittest import mock
        import web_server as ws
        base = {}

        class Reponse:
            def __init__(self, corps): self.corps = json.dumps(corps).encode()
            def read(self): return self.corps
            def __enter__(self): return self
            def __exit__(self, *a): return False

        def faux_urlopen(req, timeout=None):
            self.assertEqual(req.get_header("Authorization"), "Bearer jeton")
            cmd = json.loads(req.data)
            if cmd[0] == "HSETNX":
                nouveau = cmd[2] not in base
                base.setdefault(cmd[2], cmd[3])
                return Reponse({"result": int(nouveau)})
            if cmd[0] == "HGETALL":
                return Reponse({"result": [x for kv in base.items() for x in kv]})
            return Reponse({"error": "commande inconnue"})

        k = ws.api_keygen({"nom": "Vera Vercel", "taille": 2048})
        env = {"VERCEL": "1", "KV_REST_API_URL": "https://exemple.upstash.io", "KV_REST_API_TOKEN": "jeton"}
        with mock.patch.dict(os.environ, env), mock.patch("urllib.request.urlopen", faux_urlopen):
            self.assertTrue(ws.api_revoques({})["modifiable"])
            r = ws.api_revoquer({"cle_privee": k["cle_privee"], "certificat": k["certificat"],
                                 "raison": "cle_compromise"})
            self.assertEqual(r["confiance"]["etat"], "revoque")
            lignes = ws.api_revoques({})["revoques"]
            self.assertEqual(next(x for x in lignes if x["serie"] == k["cert"]["serie"])["titulaire"], "Vera Vercel")
        # Redis injoignable : l'état devient « inconnu », jamais « non révoqué » à tort.
        def panne(req, timeout=None): raise OSError("hors ligne")
        with mock.patch.dict(os.environ, env), mock.patch("urllib.request.urlopen", panne):
            cert = self.si.certificat_depuis_octets(k["certificat"].encode())
            self.assertEqual(autorite.etat(cert)["etat"], "inconnu")

    def test_hebergement_sans_configuration(self):
        ancien = autorite._charge, autorite.DOSSIER
        autorite._charge, autorite.DOSSIER = None, tempfile.mkdtemp()
        os.environ["VERCEL"] = "1"
        try:
            self.assertIsNone(autorite.certificat())
            with self.assertRaises(self.si.ErreurSignature):
                self.si.creer_certificat(self.cle, "X")
        finally:
            os.environ.pop("VERCEL")
            autorite._charge, autorite.DOSSIER = ancien

    def test_configuration_par_variables(self):
        import base64
        from cryptography.hazmat.primitives import serialization
        cle_ca, cert_ca = autorite.creer_autorite("Autre autorite")
        ancien = autorite._charge
        autorite._charge = None
        os.environ["AUTORITE_CLE"] = base64.b64encode(cle_ca.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())).decode()
        os.environ["AUTORITE_CERT"] = cert_ca.public_bytes(serialization.Encoding.PEM).decode().replace("\n", "\\n")
        try:
            self.assertEqual(autorite.certificat(), cert_ca)
        finally:
            os.environ.pop("AUTORITE_CLE")
            os.environ.pop("AUTORITE_CERT")
            autorite._charge = ancien

    def test_api(self):
        import base64
        import web_server as ws
        k = ws.api_keygen({"nom": "Dora", "taille": 2048})
        self.assertEqual(k["confiance"]["etat"], "plateforme")
        self.assertTrue(k["approuve"])
        auto = self.si.creer_certificat(self.cle, "Eve", auto_signe=True)
        pfx = self.si.exporter_pfx(self.cle, auto, "mdp")
        imp = ws.api_inspect_key({"fichier": base64.b64encode(pfx).decode(), "nom": "eve.pfx", "mdp": "mdp"})
        self.assertEqual(imp["confiance"]["etat"], "auto_signe")
        c = ws.api_certifier({"cle_privee": imp["cle_privee"], "mdp": "mdp", "nom": "Eve"})
        self.assertEqual(c["confiance"]["etat"], "plateforme")
        _cle, cert, chaine = __import__("cryptography.hazmat.primitives.serialization.pkcs12",
                                        fromlist=["x"]).load_key_and_certificates(
            base64.b64decode(c["pfx"]), b"mdp")
        self.assertEqual(chaine, [autorite.certificat()])
        self.assertTrue(ws.api_autorite({})["disponible"])
        contenu, mime, _nom = ws.fichier_autorite("/api/autorite.cer")
        self.assertEqual(mime, "application/pkix-cert")
        self.assertIsNone(ws.fichier_autorite("/api/autre"))

    def test_garde_hebergee(self):
        import web_server as ws
        base = {"Content-Type": "application/json", "Host": "signature.vercel.app"}
        self.assertTrue(ws.origine_autorisee(base, None))
        self.assertTrue(ws.origine_autorisee({**base, "Origin": "https://signature.vercel.app"}, None))
        self.assertFalse(ws.origine_autorisee({**base, "Origin": "https://evil.example"}, None))
        self.assertFalse(ws.origine_autorisee({**base, "Content-Type": "text/plain"}, None))
        statut, r = ws.traiter("/api/trust", base, lambda n: b"{}", None)
        self.assertEqual(statut, 404)


class TestVercel(unittest.TestCase):
    """Fonction hébergée : route transmise par ?route=, fichiers de web/ seulement."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        racine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location("api_index", os.path.join(racine, "api", "index.py"))
        cls.idx = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.idx)

    def test_route(self):
        c = self.idx.chemin_demande
        self.assertEqual(c("/api/index?route=api/sign"), "/api/sign")
        self.assertEqual(c("/api/index?route="), "/")
        self.assertEqual(c("/api/autorite"), "/api/autorite")

    def test_fichiers_web(self):
        f = self.idx.fichier_web
        self.assertIn(b"<html", f("/")[0].lower())
        self.assertTrue(f("/app.js")[1].startswith("text/javascript"))
        self.assertIsNone(f("/../web_server.py"))
        self.assertIsNone(f("/../autorite/cle.pem"))
        self.assertIsNone(f("/inexistant.js"))


class TestAuthenticodePE(unittest.TestCase):
    """Authenticode des exécutables produit en Python (plateforme hébergée, hors Windows)."""

    @classmethod
    def setUpClass(cls):
        import warnings
        warnings.simplefilter("ignore")
        from signature_tool import authenticode, signatures_integrees as si
        cls.ac, cls.si = authenticode, si
        cls.cle = cc.generer_cles(2048)
        cls.cert = si.creer_certificat(cls.cle, "Paul Programme")
        try:  # petits exécutables non signés livrés avec pip (PE32 et PE32+)
            import pip._vendor.distlib as distlib
            dossier = os.path.dirname(distlib.__file__)
            cls.exes = {f: open(os.path.join(dossier, f), "rb").read() for f in ("t32.exe", "t64.exe")}
        except (ImportError, OSError):
            cls.exes = {}

    def setUp(self):
        if not self.exes:
            self.skipTest("exécutables d'exemple de pip introuvables")

    def test_signer_puis_verifier(self):
        for nom, exe in self.exes.items():
            self.assertIsNone(self.ac.lire(exe))
            signe = self.ac.signer_pe(exe, self.cle, self.cert, [autorite.certificat()])
            s = self.ac.lire(signe)
            self.assertTrue(s["integre"] and s["valide"], nom)
            self.assertEqual(s["certificat"], self.cert)
            self.assertTrue(self.ac.lire(self.ac.signer_pe(signe, self.cle, self.cert))["valide"])  # re-signature
            altere = bytearray(signe)
            altere[3000] ^= 1
            self.assertFalse(self.ac.lire(bytes(altere))["integre"])
            self.assertEqual(self.si._analyser_pe(signe)[0][0]["statut"], "valide")
            self.assertEqual(self.si._analyser_pe(bytes(altere))[0][0]["statut"], "modifie")

    def test_signer_hors_windows(self):
        from unittest import mock
        with mock.patch.object(self.si, "SOUS_WINDOWS", False):
            r = self.si.signer(self.exes["t64.exe"], "outil.exe", self.cle, self.cert, catalogue=False)
            self.assertEqual((r["type"], r["nom"]), ("authenticode", "outil-signe.exe"))
            a = self.si.analyser(r["contenu"], r["nom"])
            self.assertEqual(a["signatures"][0]["statut"], "valide")
            self.assertEqual(self.si.signer(b"Write-Output 1", "s.ps1", self.cle, self.cert,
                                            catalogue=False)["type"], "p7m")
        with self.assertRaises(self.ac.ErreurPE):
            self.ac.signer_pe(b"MZ pas un exe" + bytes(80), self.cle, self.cert)

    @unittest.skipUnless(sys.platform == "win32", "contrôle par Windows lui-même")
    def test_windows_reconnait_la_signature(self):
        import subprocess
        d = tempfile.mkdtemp()
        try:
            signe = self.ac.signer_pe(self.exes["t64.exe"], self.cle, self.cert, [autorite.certificat()])
            altere = bytearray(signe)
            altere[3000] ^= 1
            for nom, octets in (("signe.exe", signe), ("altere.exe", bytes(altere))):
                with open(os.path.join(d, nom), "wb") as f:
                    f.write(octets)
            script = ("foreach($f in 'signe.exe','altere.exe'){ $s = Get-AuthenticodeSignature -LiteralPath "
                      "(Join-Path $env:D $f); '{0}|{1}' -f $s.Status, $s.SignerCertificate.Subject }")
            sortie = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                                    capture_output=True, text=True, timeout=120,
                                    env={**os.environ, "D": d}).stdout.splitlines()
        finally:
            shutil.rmtree(d, ignore_errors=True)
        # Racine de l'autorité non installée sur ce PC : « UnknownError » (racine non approuvée), pas une erreur de format.
        self.assertTrue(sortie[0].startswith(("Valid|CN=Paul", "UnknownError|CN=Paul")), sortie)
        self.assertTrue(sortie[1].startswith("HashMismatch|"))

    @unittest.skipUnless(sys.platform == "win32", "python.exe signé par la PSF sous Windows")
    def test_lit_une_vraie_signature(self):
        with open(sys.executable, "rb") as f:
            s = self.ac.lire(f.read())
        if s is None:
            self.skipTest("python.exe non signé")
        self.assertTrue(s["integre"] and s["valide"])


class TestOffice(unittest.TestCase):
    """Signatures Word / Excel réelles (Apache POI), sans accès réseau."""

    DOSSIER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "donnees")

    @classmethod
    def setUpClass(cls):
        import warnings
        warnings.simplefilter("ignore")
        from signature_tool import revocation, signatures_integrees as si
        cls.si, cls.rv = si, revocation

    def setUp(self):
        from unittest import mock
        hors_ligne = mock.Mock(side_effect=OSError("hors ligne"))
        self.patches = [mock.patch.object(self.rv, "_http_get", hors_ligne),
                        mock.patch.object(self.rv, "_http_post", hors_ligne)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def _lire(self, nom):
        with open(os.path.join(self.DOSSIER, nom), "rb") as f:
            return f.read()

    def _remplacer(self, donnees, partie, avant, apres):
        import io
        import zipfile
        zin, sortie = zipfile.ZipFile(io.BytesIO(donnees)), io.BytesIO()
        with zipfile.ZipFile(sortie, "w") as zout:
            for i in zin.infolist():
                b = zin.read(i.filename)
                zout.writestr(i, b.replace(avant, apres) if i.filename == partie else b)
        return sortie.getvalue()

    def test_word_et_excel_signes(self):
        for nom in ("hello-world-signed.docx", "hello-world-signed.xlsx"):
            r = self.si.analyser(self._lire(nom), nom)
            self.assertEqual(r["type"], "office")
            s = r["signatures"][0]
            # Certificat réel mais autorité non installée ici : signature intacte, non approuvée.
            self.assertEqual(s["statut"], "non_approuve", nom)
            self.assertIsNotNone(s["date"])
            self.assertEqual(s["algorithme"], "RSA-SHA1")
            self.assertTrue(s["certificat"]["titulaire"])

    def test_texte_modifie(self):
        doc = self._remplacer(self._lire("hello-world-signed.docx"), "word/document.xml", b"Hello", b"Hallo")
        s = self.si.analyser(doc, "a.docx")["signatures"][0]
        self.assertEqual(s["statut"], "modifie")
        self.assertIn("/word/document.xml", s["message"])

    def test_manifest_falsifie(self):
        doc = self._remplacer(self._lire("hello-world-signed.docx"), "_xmlsignatures/sig1.xml",
                              b"J6tKz74oCKWuuh1kFIF6KpEJFu8=", b"AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        self.assertEqual(self.si.analyser(doc, "a.docx")["signatures"][0]["statut"], "modifie")

    def test_signature_falsifiee(self):
        doc = self._remplacer(self._lire("hello-world-signed.docx"), "_xmlsignatures/sig1.xml",
                              b"GJFLQd7I3lj", b"GJFLQd7I3lk")
        self.assertEqual(self.si.analyser(doc, "a.docx")["signatures"][0]["statut"], "invalide")

    def test_docx_sans_signature_et_archive_invalide(self):
        import io
        import zipfile
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("word/document.xml", "<w/>")
        r = self.si.analyser(b.getvalue(), "vide.docx")
        self.assertEqual(r["signatures"], [])
        self.assertIn("Aucune signature", r["remarques"][0])
        r = self.si.analyser(b"pas un zip", "faux.docx")
        self.assertTrue(r["remarques"])

    def test_signature_integree_par_l_outil(self):
        cle = cc.generer_cles(2048)
        cert = self.si.creer_certificat(cle, "Olivia Office")
        for nom in ("hello-world-signed.docx", "hello-world-signed.xlsx"):
            r = self.si.signer(self._lire(nom), nom, cle, cert, "Validation", catalogue=False)
            self.assertEqual(r["type"], "office")
            self.assertTrue(r["nom"].endswith("-signe" + os.path.splitext(nom)[1]))
            sigs = self.si.analyser(r["contenu"], r["nom"])["signatures"]
            # La signature d'origine (POI) reste intacte, la nôtre est approuvée par l'autorité.
            self.assertEqual([x["statut"] for x in sigs], ["non_approuve", "valide"], nom)
            self.assertEqual(sigs[1]["motif"], "Validation")
            self.assertEqual(sigs[1]["certificat"]["titulaire"], "Olivia Office")
            self.assertNotIn("avertissement", sigs[1])  # toutes les parties sont couvertes
        partie = "xl/worksheets/sheet1.xml"
        modifie = self._remplacer(r["contenu"], partie, b"</sheetData>", b"</sheetData><!-- x -->")
        self.assertEqual(self.si.analyser(modifie, "a.xlsx")["signatures"][1]["statut"], "modifie")
        with self.assertRaises(self.si.ErreurSignature):
            self.si.signer(b"pas un zip", "faux.docx", cle, cert, catalogue=False)

    def test_xml_hostile_refuse(self):
        import io
        import zipfile
        bombe = (b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///c:/windows/win.ini">]>'
                 b'<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">&x;</Signature>')
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("_xmlsignatures/sig1.xml", bombe)
        s = self.si.analyser(b.getvalue(), "piege.docx")["signatures"][0]
        self.assertEqual(s["statut"], "invalide")
        self.assertNotIn("fonts", s["message"].lower())
