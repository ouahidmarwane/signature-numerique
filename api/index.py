"""
Point d'entrée de la version hébergée (Vercel, fonction Python).

vercel.json redirige toutes les routes /api/* ici ; la logique est celle du
serveur local (web_server.traiter), seule la garde d'origine change : on
accepte l'hôte public du site au lieu de 127.0.0.1.
"""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import web_server  # noqa: E402


class handler(BaseHTTPRequestHandler):  # noqa: N801 (nom imposé par Vercel)
    def _envoyer(self, statut: int, contenu: bytes, mime: str, entetes: dict | None = None) -> None:
        self.send_response(statut)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(contenu)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for cle, valeur in (entetes or {}).items():
            self.send_header(cle, valeur)
        self.end_headers()
        self.wfile.write(contenu)

    def _json(self, statut: int, objet: dict) -> None:
        self._envoyer(statut, json.dumps(objet, ensure_ascii=False).encode("utf-8"),
                      "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        f = web_server.fichier_autorite(self.path.split("?")[0])
        if f is None:
            self._json(404, {"erreur": "Introuvable."})
            return
        contenu, mime, nom = f
        self._envoyer(200, contenu, mime, {"Content-Disposition": f'attachment; filename="{nom}"'})

    def do_POST(self) -> None:  # noqa: N802
        statut, reponse = web_server.traiter(self.path, self.headers, self.rfile.read, None)
        self._json(statut, reponse)
