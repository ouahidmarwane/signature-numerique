"""
Point d'entrée de la version hébergée (Vercel, fonction Python).

vercel.json envoie TOUTES les requêtes ici, avec le chemin demandé dans le
paramètre « route » : Vercel ne transmet à la fonction que son propre chemin
(/api/index). La fonction sert donc l'API (logique de web_server.traiter) et
les fichiers de l'interface (dossier web/), quelle que soit la configuration
du projet Vercel.
"""

from __future__ import annotations

import json
import mimetypes
import os
import sys
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RACINE)

import web_server  # noqa: E402

TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}


def chemin_demande(brut: str) -> str:
    """Chemin d'origine (« /api/sign », « /app.js »…), depuis ?route= ou, à défaut, l'URL."""
    url = urlsplit(brut)
    route = parse_qs(url.query, keep_blank_values=True).get("route")
    if route is not None:
        return "/" + route[0].lstrip("/")
    return url.path or "/"


def fichier_web(chemin: str) -> tuple[bytes, str] | None:
    """Fichier statique de web/, sans jamais sortir de ce dossier."""
    relatif = "index.html" if chemin in ("", "/") else chemin.lstrip("/")
    racine_web = os.path.realpath(web_server.RACINE_WEB)
    cible = os.path.realpath(os.path.join(racine_web, relatif))
    if os.path.commonpath([racine_web, cible]) != racine_web or not os.path.isfile(cible):
        return None
    with open(cible, "rb") as f:
        contenu = f.read()
    ext = os.path.splitext(cible)[1].lower()
    return contenu, TYPES.get(ext) or mimetypes.guess_type(cible)[0] or "application/octet-stream"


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
        chemin = chemin_demande(self.path)
        if chemin.startswith("/api/"):
            f = web_server.fichier_autorite(chemin)
            if f is None:
                self._json(404, {"erreur": "Introuvable."})
                return
            contenu, mime, nom = f
            self._envoyer(200, contenu, mime, {"Content-Disposition": f'attachment; filename="{nom}"'})
            return
        f = fichier_web(chemin)
        if f is None:
            self._json(404, {"erreur": "Page introuvable."})
            return
        self._envoyer(200, *f)

    def do_POST(self) -> None:  # noqa: N802
        statut, reponse = web_server.traiter(chemin_demande(self.path), self.headers, self.rfile.read, None)
        self._json(statut, reponse)
