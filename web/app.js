"use strict";

/* ==========================================================================
   Signature numérique — logique de l'interface
   Le calcul SHA-256 d'aperçu se fait dans le navigateur (Web Crypto) ;
   la génération de clés, la signature et la vérification passent par le
   serveur Python local (signature_tool/crypto_core.py).
   ========================================================================== */

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const HEX = "0123456789abcdef";
const TAILLE_MAX = 48 * 1024 * 1024;
const reduit = matchMedia("(prefers-reduced-motion: reduce)").matches;

const etat = {
  cle: null,      // { privee, publique, empreinte, taille, exposant, chiffree, mdp, origine }
  signer: { fichier: null, b64: null, hash: null, signature: null, jeton: 0 },
  verifier: { fichier: null, b64: null, hash: null, signature: null, cle: null, jeton: 0 },
};

/* ------------------------------------------------------------------ outils */
function formatTaille(o) {
  if (o < 1024) return `${o} o`;
  if (o < 1048576) return `${(o / 1024).toFixed(1).replace(".", ",")} Ko`;
  return `${(o / 1048576).toFixed(1).replace(".", ",")} Mo`;
}
function formatDate(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("fr-FR", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}
function court(hex) { return hex ? `${hex.slice(0, 8)} ${hex.slice(8, 16)} … ${hex.slice(-8)}` : ""; }
function premiereLignePem(pem) {
  const lignes = pem.trim().split(/\r?\n/);
  return `${lignes[0]}  ${(lignes[1] || "").slice(0, 40)}…`;
}

async function api(route, corps) {
  const r = await fetch(`/api/${route}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(corps),
  });
  let data;
  try { data = await r.json(); } catch { throw new Error(`Réponse invalide du serveur (${r.status})`); }
  if (!r.ok) throw new Error(data.erreur || `Erreur ${r.status}`);
  return data;
}

function lireBase64(f) {
  return new Promise((ok, ko) => {
    const fr = new FileReader();
    fr.onload = () => ok(fr.result.slice(fr.result.indexOf(",") + 1));
    fr.onerror = () => ko(fr.error);
    fr.readAsDataURL(f);
  });
}
async function sha256Hex(f) {
  const d = await crypto.subtle.digest("SHA-256", await f.arrayBuffer());
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function telecharger(nom, contenu, type = "application/octet-stream") {
  const url = URL.createObjectURL(new Blob([contenu], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: nom });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function statut(el, type, texte) {
  el.className = `status ${type || ""}`;
  $(".txt", el).textContent = texte || "";
  el.hidden = !texte;
}
function occupe(btn, actif, texte) {
  const lbl = $(".lbl", btn);
  if (actif) {
    btn.dataset.label = lbl.textContent;
    lbl.textContent = texte;
    btn.classList.add("is-busy");
    btn.disabled = true;
  } else {
    lbl.textContent = btn.dataset.label || lbl.textContent;
    btn.classList.remove("is-busy");
    btn.disabled = false;
  }
}

/* ------------------------------------------------- grille d'empreinte (64 car.) */
function construireGrille(el) {
  el.textContent = "";
  for (let g = 0; g < 8; g++) {
    const grp = document.createElement("span");
    grp.className = "g";
    for (let i = 0; i < 8; i++) {
      const c = document.createElement("i");
      c.textContent = "·";
      grp.append(c);
    }
    el.append(grp);
  }
  el.classList.add("is-empty");
  el.setAttribute("aria-label", "Empreinte vide");
}
const cellules = (el) => $$("i", el);
function arreter(el) { if (el._raf) cancelAnimationFrame(el._raf); el._raf = null; }
function nettoyer(el) { cellules(el).forEach((c) => { c.className = ""; c.style.transitionDelay = ""; }); }

function viderGrille(el) {
  arreter(el);
  nettoyer(el);
  cellules(el).forEach((c) => { c.textContent = "·"; });
  el.classList.add("is-empty");
  el.setAttribute("aria-label", "Empreinte vide");
}

/* Les caractères se résolvent de gauche à droite, comme un calcul qui aboutit. */
function ecrireHash(el, hex, duree = 680) {
  arreter(el);
  nettoyer(el);
  el.classList.remove("is-empty");
  el.setAttribute("aria-label", `Empreinte ${hex}`);
  const cs = cellules(el);
  if (reduit) { cs.forEach((c, i) => { c.textContent = hex[i]; }); return Promise.resolve(); }
  return new Promise((fin) => {
    const t0 = performance.now();
    let dernier = 0;
    const tick = (now) => {
      const p = Math.min(1, (now - t0) / duree);
      if (p === 1) {
        cs.forEach((c, i) => { c.textContent = hex[i]; });
        el._raf = null;
        fin();
        return;
      }
      if (now - dernier > 40) {
        dernier = now;
        const fixe = Math.floor(p * 64);
        cs.forEach((c, i) => { c.textContent = i < fixe ? hex[i] : HEX[(Math.random() * 16) | 0]; });
      }
      el._raf = requestAnimationFrame(tick);
    };
    el._raf = requestAnimationFrame(tick);
  });
}

/* Brouillage continu pendant la génération d'une clé (état « en cours »). */
function brouiller(el) {
  arreter(el);
  nettoyer(el);
  el.classList.remove("is-empty");
  if (reduit) return;
  let dernier = 0;
  const tick = (now) => {
    if (now - dernier > 70) {
      dernier = now;
      cellules(el).forEach((c) => { if (Math.random() < 0.4) c.textContent = HEX[(Math.random() * 16) | 0]; });
    }
    el._raf = requestAnimationFrame(tick);
  };
  el._raf = requestAnimationFrame(tick);
}

/* Comparaison caractère par caractère des deux empreintes. */
function comparer(elA, elB, a, b, valide) {
  const ca = cellules(elA), cb = cellules(elB);
  for (let i = 0; i < 64; i++) {
    const cls = a[i] !== b[i] ? "diff" : (valide ? "ok" : "");
    const delai = `${Math.min(i * 8, 500)}ms`;
    for (const c of [ca[i], cb[i]]) { c.style.transitionDelay = delai; c.className = cls; }
  }
}

/* ------------------------------------------------------------ objets posés */
function poser(el) {
  el.hidden = false;
  el.classList.remove("is-in");
  void el.offsetWidth;
  el.classList.add("is-in");
}
function retirer(el) { el.hidden = true; el.classList.remove("is-in"); }
function rafraichirFeuille(sheetEl) {
  if (reduit) return;
  const wrap = sheetEl.closest(".sheet-wrap");
  wrap.classList.remove("is-fresh");
  void wrap.offsetWidth;
  wrap.classList.add("is-fresh");
}

/* ------------------------------------------------- lampe qui suit le pointeur */
function brancherLampe(stage) {
  let raf = 0;
  const poser = (x, y) => {
    stage.style.setProperty("--lx", `${(x * 100).toFixed(1)}%`);
    stage.style.setProperty("--ly", `${(y * 100).toFixed(1)}%`);
    stage.style.setProperty("--tilt-x", `${(4 + (0.5 - y) * 6).toFixed(2)}deg`);
    stage.style.setProperty("--tilt-y", `${(-3 + (x - 0.5) * 8).toFixed(2)}deg`);
  };
  stage.addEventListener("pointermove", (e) => {
    if (reduit || e.pointerType === "touch") return;
    const r = stage.getBoundingClientRect();
    const x = (e.clientX - r.left) / r.width;
    const y = (e.clientY - r.top) / r.height;
    cancelAnimationFrame(raf);
    raf = requestAnimationFrame(() => poser(x, y));
  });
  stage.addEventListener("pointerleave", () => {
    cancelAnimationFrame(raf);
    ["--lx", "--ly", "--tilt-x", "--tilt-y"].forEach((p) => stage.style.removeProperty(p));
  });
}

/* ------------------------------------------------------------------ navigation */
const VUES = ["cles", "signer", "verifier"];
function aller(vue) {
  if (!VUES.includes(vue)) vue = "cles";
  $$(".nav-item").forEach((b) => {
    if (b.dataset.view === vue) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  $$(".view").forEach((v) => {
    const actif = v.id === `view-${vue}`;
    v.hidden = !actif;
    if (actif && !reduit) { v.classList.remove("is-enter"); void v.offsetWidth; v.classList.add("is-enter"); }
  });
  history.replaceState(null, "", `#${vue}`);
}

function marquerEtape(vue, fait) {
  const done = $(`.nav-item[data-view="${vue}"] .done`);
  if (done) done.hidden = !fait;
}

/* ------------------------------------------------------------------ clé active */
function rendreKeyslot(el, { titre, fp, action, actionLabel, vide }) {
  el.classList.toggle("is-set", !vide);
  el.innerHTML = `
    <svg class="ico"><use href="#i-key"/></svg>
    <div class="ks-body">
      <div class="ks-title ${vide ? "muted" : ""}"></div>
      ${fp ? '<div class="ks-fp"></div>' : ""}
    </div>
    <button type="button" class="${vide ? "btn btn-secondary btn-sm" : "btn-link"}"></button>`;
  $(".ks-title", el).textContent = titre;
  if (fp) $(".ks-fp", el).textContent = fp;
  const b = $("button", el);
  b.textContent = actionLabel;
  b.addEventListener("click", action);
}

function cleVerification() {
  if (etat.verifier.cle) return etat.verifier.cle;
  if (etat.cle) return { publique: etat.cle.publique, empreinte: etat.cle.empreinte, taille: etat.cle.taille, source: "Clé active" };
  return null;
}

function majCle() {
  const c = etat.cle;
  $("#side-empty").hidden = !!c;
  $("#side-filled").hidden = !c;
  if (c) {
    const h = c.empreinte;
    $("#side-fp").textContent = `${h.slice(0, 4)} ${h.slice(4, 8)} ${h.slice(8, 12)} … ${h.slice(-4)}`;
    $("#side-meta").textContent = `RSA ${c.taille} · ${c.privee ? (c.chiffree ? "privée, chiffrée" : "privée") : "publique seule"}`;
  }
  marquerEtape("cles", !!c);

  // Signer : il faut une clé privée
  if (c && c.privee) {
    rendreKeyslot($("#s-key"), {
      titre: `RSA ${c.taille} · clé active`, fp: court(c.empreinte),
      actionLabel: "Changer", action: () => aller("cles"),
    });
  } else {
    rendreKeyslot($("#s-key"), {
      vide: true, titre: c ? "La clé active est publique" : "Aucune clé privée",
      actionLabel: "Créer ou importer", action: () => aller("cles"),
    });
  }
  majKeyslotVerif();
  majBoutons();
}

function majKeyslotVerif() {
  const k = cleVerification();
  const choisir = () => $("#v-key-file").click();
  if (k) {
    rendreKeyslot($("#v-key"), {
      titre: `RSA ${k.taille} · ${k.source}`, fp: court(k.empreinte),
      actionLabel: "Autre clé", action: choisir,
    });
  } else {
    rendreKeyslot($("#v-key"), { vide: true, titre: "Aucune clé publique", actionLabel: "Charger un .pem", action: choisir });
  }
}

function majBoutons() {
  const s = etat.signer, v = etat.verifier;
  if (!$("#s-go").classList.contains("is-busy")) $("#s-go").disabled = !(s.b64 && etat.cle && etat.cle.privee);
  if (!$("#v-go").classList.contains("is-busy")) $("#v-go").disabled = !(v.b64 && v.signature && cleVerification());
}

/* ------------------------------------------------------------------ vue Clés */
function remplirFeuilleCle() {
  const c = etat.cle;
  $("#k-title").textContent = "Clé publique RSA";
  $("#k-sub").textContent = c.origine === "Importée" ? "Importée depuis un fichier .pem" : `Générée le ${formatDate(new Date().toISOString())}`;
  $("#k-taille").textContent = `${c.taille} bits`;
  $("#k-exp").textContent = String(c.exposant);
  $("#k-prot").textContent = c.privee ? (c.chiffree ? "Chiffrée" : "Non chiffrée") : "Absente";
  $("#k-foot").textContent = premiereLignePem(c.publique);
  return ecrireHash($("#k-grid"), c.empreinte);
}

function brancherCles() {
  const seg = $("#k-seg");
  seg.addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    $$("button", seg).forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
  });

  $("#k-gen").addEventListener("click", async () => {
    const btn = $("#k-gen");
    const taille = Number($('#k-seg [aria-pressed="true"]').dataset.v);
    const mdp = $("#k-mdp").value;
    statut($("#k-status"));
    occupe(btn, true, `Génération ${taille} bits…`);
    $("#k-title").textContent = "Génération en cours";
    $("#k-sub").textContent = "Recherche de deux grands nombres premiers p et q";
    brouiller($("#k-grid"));
    try {
      const r = await api("keygen", { taille, mdp });
      etat.cle = {
        privee: r.cle_privee, publique: r.cle_publique, empreinte: r.empreinte,
        taille: r.taille, exposant: r.exposant, chiffree: r.chiffree, mdp, origine: "Générée",
      };
      $("#k-priv-meta").textContent = r.chiffree ? "Chiffrée" : "Non chiffrée";
      $("#k-files").hidden = false;
      majCle();
      rafraichirFeuille($("#k-grid"));
      await remplirFeuilleCle();
      statut($("#k-status"), "ok", "Paire générée, téléchargez-la pour la conserver");
    } catch (e) {
      if (etat.cle) remplirFeuilleCle();
      else { viderGrille($("#k-grid")); $("#k-title").textContent = "Aucune clé"; $("#k-sub").textContent = "Générez une paire ou importez un fichier .pem"; }
      statut($("#k-status"), "err", e.message);
    } finally {
      occupe(btn, false);
    }
  });

  $("#dl-priv").addEventListener("click", () => etat.cle?.privee && telecharger("cle_privee.pem", etat.cle.privee, "application/x-pem-file"));
  $("#dl-pub").addEventListener("click", () => etat.cle && telecharger("cle_publique.pem", etat.cle.publique, "application/x-pem-file"));

  $("#k-import-btn").addEventListener("click", () => $("#k-import").click());
  $("#k-import").addEventListener("change", async (e) => {
    const f = e.target.files[0];
    e.target.value = "";
    if (!f) return;
    statut($("#k-status"));
    try {
      const mdp = $("#k-mdp").value;
      const r = await api("inspect-key", { pem: await f.text(), mdp });
      etat.cle = {
        privee: r.type === "privee" ? r.cle_privee : null, publique: r.cle_publique,
        empreinte: r.empreinte, taille: r.taille, exposant: r.exposant,
        chiffree: r.chiffree, mdp, origine: "Importée",
      };
      $("#k-files").hidden = true;
      majCle();
      rafraichirFeuille($("#k-grid"));
      await remplirFeuilleCle();
      statut($("#k-status"), "ok", r.type === "privee" ? `Clé privée importée depuis ${f.name}` : `Clé publique importée, elle ne permet que de vérifier`);
    } catch (err) {
      statut($("#k-status"), "err", err.message);
    }
  });
}

/* ------------------------------------------------------------------ dépôt */
function brancherDepot(zone, input, surFichier) {
  ["dragenter", "dragover"].forEach((t) => zone.addEventListener(t, () => zone.classList.add("is-over")));
  ["dragleave", "drop"].forEach((t) => zone.addEventListener(t, () => zone.classList.remove("is-over")));
  input.addEventListener("change", () => { const f = input.files[0]; if (f) surFichier(f); input.value = ""; });
}
function afficherDepot(zone, titreEl, metaEl, titre, meta) {
  zone.classList.add("has-file");
  titreEl.textContent = titre;
  metaEl.textContent = meta;
}

/* ------------------------------------------------------------------ vue Signer */
async function chargerDocSigner(f) {
  const s = etat.signer;
  if (f.size > TAILLE_MAX) { statut($("#s-status"), "err", "Fichier trop volumineux, 48 Mo maximum"); return; }
  const jeton = ++s.jeton;
  Object.assign(s, { fichier: f, b64: null, hash: null, signature: null });
  statut($("#s-status"));
  $("#s-files").hidden = true;
  marquerEtape("signer", false);
  afficherDepot($("#s-drop"), $("#s-drop-title"), $("#s-drop-meta"), f.name, formatTaille(f.size));
  $("#s-title").textContent = f.name;
  $("#s-sub").textContent = "Empreinte calculée, prêt à être signé";
  $("#s-taille").textContent = formatTaille(f.size);
  $("#s-signataire").textContent = "—";
  $("#s-date").textContent = "—";
  $("#s-foot").textContent = "Non signé";
  retirer($("#s-seal"));
  rafraichirFeuille($("#s-grid"));
  majBoutons();
  try {
    const [hash, b64] = await Promise.all([sha256Hex(f), lireBase64(f)]);
    if (jeton !== s.jeton) return;
    s.hash = hash;
    s.b64 = b64;
    majBoutons();
    await ecrireHash($("#s-grid"), hash);
  } catch (e) {
    if (jeton === s.jeton) statut($("#s-status"), "err", `Lecture impossible : ${e.message}`);
  }
}

function brancherSigner() {
  brancherDepot($("#s-drop"), $("#s-file"), chargerDocSigner);

  $("#s-go").addEventListener("click", async () => {
    const s = etat.signer, btn = $("#s-go");
    if (!s.b64 || !etat.cle?.privee) return;
    const jeton = s.jeton;
    statut($("#s-status"));
    occupe(btn, true, "Signature…");
    try {
      const nom = $("#s-nom").value.trim();
      const { signature } = await api("sign", {
        fichier: s.b64, nom: s.fichier.name, cle_privee: etat.cle.privee, mdp: etat.cle.mdp || "", signataire: nom,
      });
      if (jeton !== s.jeton) return;
      s.signature = signature;
      $("#s-signataire").textContent = signature.signataire || "Anonyme";
      $("#s-date").textContent = formatDate(signature.date);
      $("#s-sub").textContent = `Signé avec une clé RSA ${signature.taille_cle} bits`;
      $("#s-foot").textContent = `RSA-PSS · ${signature.signature.slice(0, 48)}…`;
      $("#s-sig-name").textContent = `${s.fichier.name}.sig`;
      $("#s-files").hidden = false;
      poser($("#s-seal"));
      marquerEtape("signer", true);
      statut($("#s-status"), "ok", "Document signé, envoyez-le avec son fichier .sig et votre clé publique");
    } catch (e) {
      statut($("#s-status"), "err", e.message);
    } finally {
      occupe(btn, false);
      majBoutons();
    }
  });

  $("#s-dl").addEventListener("click", () => {
    const s = etat.signer;
    if (s.signature) telecharger(`${s.fichier.name}.sig`, JSON.stringify(s.signature, null, 2), "application/json");
  });

  $("#s-to-verify").addEventListener("click", () => {
    const s = etat.signer;
    if (!s.signature) return;
    etat.verifier.cle = null;
    chargerDocVerifier(s.fichier, { hash: s.hash, b64: s.b64 });
    appliquerSignature(s.signature, `${s.fichier.name}.sig`);
    majKeyslotVerif();
    aller("verifier");
  });
}

/* ------------------------------------------------------------------ vue Vérifier */
function reinitialiserResultat() {
  retirer($("#v-seal"));
  retirer($("#v-stamp"));
  nettoyer($("#v-grid-a"));
  nettoyer($("#v-grid-b"));
  statut($("#v-status"));
  $("#v-cle").textContent = "—";
  $("#v-cle").className = "";
  $("#v-foot").textContent = "En attente";
  marquerEtape("verifier", false);
}

async function chargerDocVerifier(f, deja) {
  const v = etat.verifier;
  if (f.size > TAILLE_MAX) { statut($("#v-status"), "err", "Fichier trop volumineux, 48 Mo maximum"); return; }
  const jeton = ++v.jeton;
  Object.assign(v, { fichier: f, b64: null, hash: null });
  reinitialiserResultat();
  afficherDepot($("#v-drop"), $("#v-drop-title"), $("#v-drop-meta"), f.name, formatTaille(f.size));
  $("#v-title").textContent = f.name;
  $("#v-sub").textContent = v.signature ? "Prêt à vérifier" : "Ajoutez maintenant le fichier .sig";
  rafraichirFeuille($("#v-grid-a"));
  majBoutons();
  try {
    const [hash, b64] = deja ? [deja.hash, deja.b64] : await Promise.all([sha256Hex(f), lireBase64(f)]);
    if (jeton !== v.jeton) return;
    v.hash = hash;
    v.b64 = b64;
    majBoutons();
    await ecrireHash($("#v-grid-a"), hash);
  } catch (e) {
    if (jeton === v.jeton) statut($("#v-status"), "err", `Lecture impossible : ${e.message}`);
  }
}

function appliquerSignature(sig, nomFichier) {
  const v = etat.verifier;
  v.signature = sig;
  reinitialiserResultat();
  afficherDepot($("#v-sig-drop"), $("#v-sig-title"), $("#v-sig-meta"), nomFichier, `${sig.algorithme} · ${sig.taille_cle || "?"} bits`);
  $("#v-signataire").textContent = sig.signataire || "Anonyme";
  $("#v-date").textContent = sig.date ? formatDate(sig.date) : "—";
  if (!v.fichier) {
    $("#v-title").textContent = sig.fichier || "Document";
    $("#v-sub").textContent = "Ajoutez maintenant le document reçu";
  } else {
    $("#v-sub").textContent = "Prêt à vérifier";
  }
  ecrireHash($("#v-grid-b"), String(sig.sha256).toLowerCase().padEnd(64, "·").slice(0, 64));
  majBoutons();
}

function brancherVerifier() {
  brancherDepot($("#v-drop"), $("#v-file"), (f) => chargerDocVerifier(f));
  brancherDepot($("#v-sig-drop"), $("#v-sig"), async (f) => {
    try {
      const sig = JSON.parse(await f.text());
      if (!sig || typeof sig !== "object" || !sig.sha256 || !sig.signature) throw new Error("champs manquants");
      appliquerSignature(sig, f.name);
    } catch (e) {
      statut($("#v-status"), "err", `Fichier de signature illisible (${e.message})`);
    }
  });

  $("#v-key-file").addEventListener("change", async (e) => {
    const f = e.target.files[0];
    e.target.value = "";
    if (!f) return;
    try {
      const r = await api("inspect-key", { pem: await f.text() });
      etat.verifier.cle = { publique: r.cle_publique, empreinte: r.empreinte, taille: r.taille, source: f.name };
      reinitialiserResultat();
      majKeyslotVerif();
      majBoutons();
    } catch (err) {
      statut($("#v-status"), "err", err.message.includes("protégée")
        ? "Cette clé privée est chiffrée, chargez plutôt la clé publique"
        : err.message);
    }
  });

  $("#v-go").addEventListener("click", async () => {
    const v = etat.verifier, k = cleVerification(), btn = $("#v-go");
    if (!v.b64 || !v.signature || !k) return;
    reinitialiserResultat();
    occupe(btn, true, "Vérification…");
    try {
      const r = await api("verify", { fichier: v.b64, signature: v.signature, cle_publique: k.publique });
      comparer($("#v-grid-a"), $("#v-grid-b"), r.sha256_actuel, r.sha256_signe, r.valide);
      const dd = $("#v-cle");
      dd.textContent = r.cle_concorde ? "Concorde" : "Différente";
      dd.className = r.cle_concorde ? "pos" : "neg";
      if (r.valide) {
        $("#v-foot").textContent = `Intègre et authentique · vérifié le ${formatDate(new Date().toISOString())}`;
        poser($("#v-seal"));
        marquerEtape("verifier", true);
        statut($("#v-status"), "ok", "Signature valide, le fichier est intègre et authentique");
      } else {
        const modifie = r.fichier_modifie;
        $("#v-stamp-txt").textContent = modifie ? "Modifié" : "Invalide";
        const nbDiff = [...r.sha256_actuel].filter((c, i) => c !== r.sha256_signe[i]).length;
        $("#v-foot").textContent = modifie
          ? `${nbDiff} caractères sur 64 diffèrent dans l'empreinte`
          : "Empreintes identiques, mais la signature ne correspond pas à cette clé";
        poser($("#v-stamp"));
        statut($("#v-status"), "err", modifie
          ? "Le fichier a été modifié depuis sa signature"
          : "Signature invalide ou clé publique incorrecte");
      }
    } catch (e) {
      statut($("#v-status"), "err", e.message);
    } finally {
      occupe(btn, false);
      majBoutons();
    }
  });
}

/* ------------------------------------------------------------------ démarrage */
function demarrer() {
  ["#k-grid", "#s-grid", "#v-grid-a", "#v-grid-b"].forEach((s) => construireGrille($(s)));
  $$(".stage").forEach(brancherLampe);
  $$(".nav-item").forEach((b) => b.addEventListener("click", () => aller(b.dataset.view)));

  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.target.closest("input, textarea, select")) return;
    const i = ["1", "2", "3"].indexOf(e.key);
    if (i >= 0) aller(VUES[i]);
  });

  // Empêche le navigateur d'ouvrir un fichier lâché à côté d'une zone de dépôt.
  ["dragover", "drop"].forEach((t) => window.addEventListener(t, (e) => {
    if (!e.target.closest?.(".drop")) e.preventDefault();
  }));

  brancherCles();
  brancherSigner();
  brancherVerifier();
  majCle();
  aller(location.hash.slice(1) || "cles");
}

demarrer();
