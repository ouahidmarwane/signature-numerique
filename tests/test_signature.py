"""Tests unitaires.  Lancement :  python -m unittest discover -s tests -v"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from signature_tool import crypto_core as cc  # noqa: E402
from signature_tool import rsa_manuel  # noqa: E402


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
