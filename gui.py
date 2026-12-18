"""
Interface graphique (Tkinter) de l'outil de signature numérique.
Lancement :  python gui.py   (ou  python main.py gui)
"""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from signature_tool import crypto_core as cc


class Application(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Signature numérique de documents — SHA-256 + RSA")
        self.geometry("760x520")
        self.minsize(680, 460)

        onglets = ttk.Notebook(self)
        onglets.pack(fill="both", expand=True, padx=10, pady=10)
        onglets.add(self._onglet_cles(onglets), text="1. Clés")
        onglets.add(self._onglet_signer(onglets), text="2. Signer")
        onglets.add(self._onglet_verifier(onglets), text="3. Vérifier")

    # ------------------------------------------------------------ utilitaires
    @staticmethod
    def _ligne_fichier(parent, ligne, libelle, var, mode="open", types=None):
        ttk.Label(parent, text=libelle).grid(row=ligne, column=0, sticky="w", pady=4)
        ttk.Entry(parent, textvariable=var, width=60).grid(row=ligne, column=1, sticky="ew", padx=5)

        def parcourir():
            if mode == "dir":
                chemin = filedialog.askdirectory()
            else:
                chemin = filedialog.askopenfilename(filetypes=types or [("Tous", "*.*")])
            if chemin:
                var.set(chemin)

        ttk.Button(parent, text="Parcourir…", command=parcourir).grid(row=ligne, column=2)

    @staticmethod
    def _zone_resultat(parent, ligne) -> tk.Text:
        txt = tk.Text(parent, height=12, wrap="word", font=("Consolas", 10))
        txt.grid(row=ligne, column=0, columnspan=3, sticky="nsew", pady=(10, 0))
        parent.rowconfigure(ligne, weight=1)
        parent.columnconfigure(1, weight=1)
        txt.tag_configure("ok", foreground="#127a12", font=("Consolas", 11, "bold"))
        txt.tag_configure("ko", foreground="#b00020", font=("Consolas", 11, "bold"))
        return txt

    @staticmethod
    def _afficher(txt: tk.Text, lignes: list[str], tag: str | None = None) -> None:
        txt.delete("1.0", "end")
        for i, l in enumerate(lignes):
            txt.insert("end", l + "\n", tag if i == 0 and tag else ())

    # ------------------------------------------------------------ onglet clés
    def _onglet_cles(self, parent):
        f = ttk.Frame(parent, padding=10)
        self.dossier_cles = tk.StringVar(value=os.path.abspath("cles"))
        self.taille = tk.StringVar(value="2048")
        self.mdp_gen = tk.StringVar()

        self._ligne_fichier(f, 0, "Dossier :", self.dossier_cles, mode="dir")
        ttk.Label(f, text="Taille (bits) :").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Combobox(f, textvariable=self.taille, values=["2048", "3072", "4096"],
                     state="readonly", width=10).grid(row=1, column=1, sticky="w", padx=5)
        ttk.Label(f, text="Mot de passe :").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(f, textvariable=self.mdp_gen, show="•", width=30).grid(row=2, column=1, sticky="w", padx=5)
        ttk.Button(f, text="Générer les clés", command=self._generer).grid(row=3, column=1, sticky="w", pady=8, padx=5)
        self.res_cles = self._zone_resultat(f, 4)
        return f

    def _generer(self):
        try:
            self.config(cursor="watch")
            self.update()
            cle = cc.generer_cles(int(self.taille.get()))
            d = self.dossier_cles.get()
            prive = os.path.join(d, "cle_privee.pem")
            public = os.path.join(d, "cle_publique.pem")
            if os.path.exists(prive) and not messagebox.askyesno(
                    "Écraser ?", f"{prive} existe déjà. L'écraser ?"):
                return
            mdp = self.mdp_gen.get() or None
            cc.sauvegarder_cles(cle, prive, public, mdp)
            self._afficher(self.res_cles, [
                "Paire de clés générée.",
                f"Clé privée   : {prive} ({'chiffrée' if mdp else 'NON chiffrée'})",
                f"Clé publique : {public}",
                f"Taille       : {cle.key_size} bits, e = {cle.public_key().public_numbers().e}",
                f"Empreinte    : {cc.empreinte_cle_publique(cle.public_key())}",
                "",
                "Gardez la clé privée secrète ; distribuez la clé publique.",
            ], "ok")
            self.cle_privee.set(prive)
            self.cle_publique.set(public)
        except Exception as e:  # noqa: BLE001
            self._afficher(self.res_cles, [f"Erreur : {e}"], "ko")
        finally:
            self.config(cursor="")

    # ------------------------------------------------------------ onglet signer
    def _onglet_signer(self, parent):
        f = ttk.Frame(parent, padding=10)
        self.fichier_a_signer = tk.StringVar()
        self.cle_privee = tk.StringVar()
        self.mdp_sign = tk.StringVar()
        self.nom = tk.StringVar()

        self._ligne_fichier(f, 0, "Document :", self.fichier_a_signer)
        self._ligne_fichier(f, 1, "Clé privée :", self.cle_privee,
                            types=[("Clé PEM", "*.pem"), ("Tous", "*.*")])
        ttk.Label(f, text="Mot de passe :").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(f, textvariable=self.mdp_sign, show="•", width=30).grid(row=2, column=1, sticky="w", padx=5)
        ttk.Label(f, text="Signataire :").grid(row=3, column=0, sticky="w", pady=4)
        ttk.Entry(f, textvariable=self.nom, width=30).grid(row=3, column=1, sticky="w", padx=5)
        ttk.Button(f, text="Signer", command=self._signer).grid(row=4, column=1, sticky="w", pady=8, padx=5)
        self.res_sign = self._zone_resultat(f, 5)
        return f

    def _signer(self):
        try:
            mdp = self.mdp_sign.get() or None
            try:
                cle = cc.charger_cle_privee(self.cle_privee.get(), mdp)
            except TypeError:
                if mdp:
                    cle = cc.charger_cle_privee(self.cle_privee.get(), None)
                else:
                    raise ValueError("Cette clé privée est protégée : saisissez le mot de passe.")
            doc = self.fichier_a_signer.get()
            if not doc:
                raise ValueError("Choisissez d'abord le document à signer.")
            sig = cc.signer_fichier(doc, cle, signataire=self.nom.get())
            infos = cc.lire_signature(sig)
            self._afficher(self.res_sign, [
                "Document signé avec succès.",
                f"Document   : {doc}",
                f"SHA-256    : {infos['sha256']}",
                f"Signature  : {sig}",
                f"Date (UTC) : {infos['date']}",
                "",
                "Envoyez le document + le fichier .sig + votre clé publique.",
            ], "ok")
            self.fichier_a_verifier.set(doc)
            self.fichier_sig.set(sig)
        except PermissionError as e:
            self._afficher(self.res_sign, [f"Accès refusé : {e.filename} (fichier ouvert ailleurs ?)"], "ko")
        except FileNotFoundError as e:
            self._afficher(self.res_sign, [f"Fichier introuvable : {e.filename}"], "ko")
        except Exception as e:  # noqa: BLE001
            self._afficher(self.res_sign, [f"Erreur : {e}"], "ko")

    # ------------------------------------------------------------ onglet vérifier
    def _onglet_verifier(self, parent):
        f = ttk.Frame(parent, padding=10)
        self.fichier_a_verifier = tk.StringVar()
        self.fichier_sig = tk.StringVar()
        self.cle_publique = tk.StringVar()

        self._ligne_fichier(f, 0, "Document :", self.fichier_a_verifier)
        self._ligne_fichier(f, 1, "Signature :", self.fichier_sig,
                            types=[("Signature", "*.sig"), ("Tous", "*.*")])
        self._ligne_fichier(f, 2, "Clé publique :", self.cle_publique,
                            types=[("Clé PEM", "*.pem"), ("Tous", "*.*")])
        ttk.Button(f, text="Vérifier", command=self._verifier).grid(row=3, column=1, sticky="w", pady=8, padx=5)
        self.res_verif = self._zone_resultat(f, 4)
        return f

    def _verifier(self):
        try:
            if not self.fichier_a_verifier.get():
                raise ValueError("Choisissez d'abord le document à vérifier.")
            if not self.cle_publique.get():
                raise ValueError("Choisissez la clé publique du signataire.")
            cle = cc.charger_cle_publique(self.cle_publique.get())
            sig = self.fichier_sig.get() or None
            res = cc.verifier_fichier(self.fichier_a_verifier.get(), cle, sig)
            lignes = [
                res.message,
                *[f"ATTENTION : {a}" for a in res.avertissements],
                f"SHA-256 actuel : {res.sha256_actuel}",
                f"SHA-256 signé  : {res.sha256_signe}",
                f"Signataire     : {res.infos.get('signataire') or '-'}",
                f"Date (UTC)     : {res.infos.get('date', '?')}",
            ]
            self._afficher(self.res_verif, lignes, "ok" if res.valide else "ko")
        except PermissionError as e:
            self._afficher(self.res_verif, [f"Accès refusé : {e.filename} (fichier ouvert ailleurs ?)"], "ko")
        except FileNotFoundError as e:
            self._afficher(self.res_verif, [f"Fichier introuvable : {e.filename}"], "ko")
        except Exception as e:  # noqa: BLE001
            self._afficher(self.res_verif, [f"Erreur : {e}"], "ko")


def lancer() -> None:
    Application().mainloop()


if __name__ == "__main__":
    lancer()
