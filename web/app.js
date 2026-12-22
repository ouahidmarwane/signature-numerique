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
  cle: null,      // { privee, publique, empreinte, taille, chiffree, mdp, origine, certificat, cert, pfx, approuve, confiance }
  signer: { fichier: null, b64: null, hash: null, resultat: null, jeton: 0 },
  verifier: { fichier: null, b64: null, hash: null, sig: null, cle: null, jeton: 0 },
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
  if (texte) { el.style.animation = "none"; void el.offsetWidth; el.style.animation = ""; }
}

/* Rejoue une animation CSS ponctuelle (classe retirée à la fin). */
function effet(el, cls) {
  if (!el || reduit) return;
  el.classList.remove(cls);
  void el.offsetWidth;
  el.classList.add(cls);
  const fin = (e) => { if (e.target === el) { el.classList.remove(cls); el.removeEventListener("animationend", fin); } };
  el.addEventListener("animationend", fin);
}
const feuille = (id) => $(id).closest(".sheet");
function balayage(id, actif) { feuille(id).classList.toggle("is-scanning", actif && !reduit); }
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
      c.style.setProperty("--i", g * 8 + i);
      grp.append(c);
    }
    el.append(grp);
  }
  el.classList.add("is-empty");
  el.setAttribute("aria-label", "Empreinte vide");
}
const cellules = (el) => $$("i", el);
function arreter(el) { if (el._raf) cancelAnimationFrame(el._raf); el._raf = null; el.classList.remove("is-done"); }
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
        el.classList.add("is-done");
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

/* ------------------------------------------------- onde dans le champ chiffré */
function onde(el, ton = "laiton") {
  const r = el.getBoundingClientRect();
  dispatchEvent(new CustomEvent("chiffre:onde", { detail: { x: r.left + r.width / 2, y: r.top + r.height / 2, ton } }));
}

/* ------------------------------------------------------------ objets posés */
function poser(el) {
  el.toggleAttribute("hidden", false); // marche aussi pour un <svg>
  el.classList.remove("is-in");
  void el.offsetWidth;
  el.classList.add("is-in");
  const sheet = el.closest(".sheet");
  if (el.classList.contains("seal")) setTimeout(() => { effet(sheet, "is-thump"); onde(el, el.id === "v-seal" ? "pos" : "laiton"); }, 320);
  if (el.classList.contains("stamp")) setTimeout(() => {
    effet(sheet, "is-shake");
    onde(el, el.classList.contains("is-ambre") ? "laiton" : "neg");
  }, 260);
}
function retirer(el) { el.toggleAttribute("hidden", true); el.classList.remove("is-in"); }
function rafraichirFeuille(sheetEl) {
  if (reduit) return;
  const wrap = sheetEl.closest(".sheet-wrap");
  wrap.classList.remove("is-fresh");
  void wrap.offsetWidth;
  wrap.classList.add("is-fresh");
}

/* ------------------------------------------------- poussière dans la lumière */
function brancherPoussiere(stage) {
  if (reduit) return;
  const cv = document.createElement("canvas");
  cv.className = "poussiere";
  cv.setAttribute("aria-hidden", "true");
  stage.prepend(cv);
  const ctx = cv.getContext("2d");
  const N = 46;
  let w = 0, h = 0, dpr = 1;
  const grains = Array.from({ length: N }, () => ({
    x: Math.random(), y: Math.random(), r: 0.5 + Math.random() * 1.4,
    vx: (Math.random() - 0.5) * 0.00012, vy: -0.00004 - Math.random() * 0.0001,
    ph: Math.random() * Math.PI * 2,
  }));
  const taille = () => {
    dpr = Math.min(2, devicePixelRatio || 1);
    w = stage.clientWidth; h = stage.clientHeight;
    cv.width = w * dpr; cv.height = h * dpr;
  };
  new ResizeObserver(taille).observe(stage);
  let avant = performance.now();
  const tick = (now) => {
    const dt = Math.min(64, now - avant);
    avant = now;
    if (stage.offsetParent !== null && !document.hidden && w) {
      const L = stage._lampe || { x: 0.28, y: 0.16 };
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);
      for (const g of grains) {
        g.ph += dt * 0.0012;
        g.x += (g.vx + Math.sin(g.ph) * 0.00003) * dt;
        g.y += g.vy * dt;
        if (g.y < -0.02) { g.y = 1.02; g.x = Math.random(); }
        if (g.x < -0.02) g.x = 1.02; else if (g.x > 1.02) g.x = -0.02;
        // visible surtout dans le cône de la lampe
        const d = Math.hypot((g.x - L.x) * w, (g.y - L.y) * h) / Math.max(w, h);
        const a = Math.max(0, 1 - d / 0.42) * (0.55 + 0.45 * Math.sin(g.ph * 1.7));
        if (a < 0.02) continue;
        ctx.beginPath();
        ctx.arc(g.x * w, g.y * h, g.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(255, 228, 180, ${(a * 0.7).toFixed(3)})`;
        ctx.fill();
      }
    }
    requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}

/* ------------------------------------------------- lampe qui suit le pointeur */
function brancherLampe(stage) {
  let raf = 0;
  const poser = (x, y) => {
    stage._lampe = { x, y };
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
    stage._lampe = null;
    ["--lx", "--ly", "--tilt-x", "--tilt-y"].forEach((p) => stage.style.removeProperty(p));
  });
}

/* ------------------------------------------------------------------ navigation */
const VUES = ["cles", "signer", "verifier", "inspecter", "trousseau"];
function aller(vue, instantane = false) {
  if (!VUES.includes(vue)) vue = "cles";
  $$(".nav-item").forEach((b) => {
    if (b.dataset.view === vue) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  $$(".view").forEach((v) => {
    const actif = v.id === `view-${vue}`;
    v.hidden = !actif;
    if (actif && !reduit && !instantane) { v.classList.remove("is-enter"); void v.offsetWidth; v.classList.add("is-enter"); }
  });
  history.replaceState(null, "", `#${vue}`);
}

function marquerEtape(vue, fait) {
  const done = $(`.nav-item[data-view="${vue}"] .done`);
  if (done) done.hidden = !fait;
}

/* ------------------------------------------------------------------ clé active */
function b64EnOctets(b64) {
  const bin = atob(b64);
  const o = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i);
  return o;
}
function nomFichierSur(nom) { return (nom || "certificat").replace(/[\\/:*?"<>|]+/g, "_").trim() || "certificat"; }

const EXT_AUTHENTICODE = ["exe", "dll", "sys", "ocx", "scr", "cpl", "efi", "msi", "msp", "mst", "cab", "cat",
  "appx", "msix", "ps1", "psm1", "psd1", "ps1xml", "vbs", "wsf", "js"];
const EXT_OFFICE = ["docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm",
  "pptx", "pptm", "ppsx", "ppsm", "potx", "potm", "vsdx", "vsdm"];
function modeSignature(nom) {
  const ext = (nom.split(".").pop() || "").toLowerCase();
  if (ext === "pdf") return { type: "pdf", court: "PAdES", libelle: "signature intégrée au PDF" };
  if (EXT_AUTHENTICODE.includes(ext)) return { type: "authenticode", court: "Authenticode", libelle: "signature intégrée Windows" };
  if (EXT_OFFICE.includes(ext)) return { type: "office", court: "Office", libelle: "signature intégrée au document Office" };
  return { type: "p7m", court: "CMS .p7m", libelle: "document et signature réunis dans un .p7m" };
}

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

/* Clé active conservée pour cet onglet : survit à l'actualisation, effacée à sa fermeture.
   sessionStorage (pas localStorage) pour ne pas laisser la clé privée sur le disque du PC. */
const CLE_SESSION = "signature-numerique.cle";
function memoriserCle(c) {
  try {
    if (c) sessionStorage.setItem(CLE_SESSION, JSON.stringify(c));
    else sessionStorage.removeItem(CLE_SESSION);
  } catch { /* stockage indisponible (navigation privée stricte) : la clé reste en mémoire seulement */ }
}
function cleMemorisee() {
  try { return JSON.parse(sessionStorage.getItem(CLE_SESSION) || "null"); } catch { return null; }
}

function majCle() {
  const c = etat.cle;
  memoriserCle(c);
  if (c && c.empreinte !== majCle.derniere) { effet($(".side-card"), "is-lit"); onde($(".side-card")); }
  majCle.derniere = c?.empreinte;
  $("#side-empty").hidden = !!c;
  $("#side-filled").hidden = !c;
  $("#side-mini").innerHTML = c ? svgCle(c, true) : "";
  if (c) {
    $("#side-fp").textContent = c.cert ? c.cert.titulaire : court(c.empreinte);
    $("#side-fp").classList.toggle("is-name", !!c.cert);
    $("#side-meta").textContent = `RSA ${c.taille} · ${c.privee ? (c.cert ? ETAT_CERT[c.confiance?.etat] || "non reconnu" : "privée") : "publique seule"}`;
  }
  marquerEtape("cles", !!c);

  if (c && c.privee) {
    rendreKeyslot($("#s-key"), {
      titre: c.cert ? `${c.cert.titulaire} · RSA ${c.taille}` : `RSA ${c.taille} · clé active`,
      fp: c.cert ? (c.approuve ? `Certificat émis par ${c.cert.emetteur}` : "Certificat non reconnu : signatures « non approuvées »") : court(c.empreinte),
      actionLabel: "Changer", action: () => aller("cles"),
    });
  } else {
    rendreKeyslot($("#s-key"), {
      vide: true, titre: c ? "La clé active est publique" : "Aucun certificat",
      actionLabel: "Créer ou importer", action: () => aller("cles"),
    });
  }
  majConfiance();
  majKeyslotVerif();
  majBoutons();
  rendreTrousseau();
}

const ETAT_CERT = { plateforme: "certifié", reconnu: "certifié", auto_signe: "auto-signé", revoque: "révoqué", inconnu: "non reconnu" };
const TITRE_CERT = {
  plateforme: "Certifié par l'autorité de la plateforme",
  reconnu: "Certifié par une autorité reconnue",
  auto_signe: "Auto-signé : non reconnu",
  revoque: "Certificat révoqué",
  inconnu: "Autorité non reconnue",
};

function majConfiance() {
  const c = etat.cle;
  const champ = $("#k-trust-field");
  const etaitCache = champ.hidden;
  champ.hidden = !(c && c.certificat);
  if (champ.hidden) return;
  if (etaitCache) effet(champ, "is-reveal");
  const e = c.confiance?.etat || (c.approuve ? "reconnu" : "inconnu");
  $("#k-trust").classList.toggle("is-set", !!c.approuve);
  $("#k-trust-title").textContent = TITRE_CERT[e];
  $("#k-trust-sub").textContent = c.confiance?.detail || "";
  // Une clé privée non certifiée peut l'être : la plateforme vérifie qu'on la possède.
  $("#k-trust-btn").hidden = !(c.privee && (e === "auto_signe" || e === "inconnu"));
  // Seul le titulaire (clé privée chargée) d'un certificat de l'autorité peut le révoquer.
  const revocable = !!(c.privee && e === "plateforme");
  $("#k-revoke-btn").hidden = !revocable;
  if (!revocable) $("#k-revoke").hidden = true;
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
  if (!$("#v-go").classList.contains("is-busy")) $("#v-go").disabled = v.b64 === null;
}

/* ------------------------------------------------------------------ vue Clés */
function remplirFeuilleCle() {
  const c = etat.cle;
  $("#k-title").textContent = c.cert ? c.cert.titulaire : "Clé publique RSA";
  const parAutorite = c.confiance?.etat === "plateforme";
  $("#k-sub").textContent = c.origine === "Importée"
    ? (c.certificatCree ? "Clé importée, certificat émis par l'autorité" : "Importé depuis un fichier")
    : `Certificat ${parAutorite ? "émis par l'autorité de la plateforme" : "créé"} le ${formatDate(c.cree || new Date().toISOString())}`;
  $("#k-taille").textContent = `${c.taille} bits`;
  $("#k-exp").textContent = c.cert
    ? new Date(c.cert.fin).toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: "numeric" })
    : "—";
  $("#k-prot").textContent = c.privee ? (c.chiffree ? "Chiffrée" : "Non chiffrée") : "Absente";
  $("#k-hash-label").textContent = c.cert ? "Empreinte SHA-256 du certificat" : "Empreinte SHA-256 de la clé publique";
  $("#k-foot").textContent = c.cert
    ? `Émis par ${c.cert.emetteur} · empreinte Windows ${c.cert.empreinte_sha1.slice(0, 20)}…`
    : premiereLignePem(c.publique);
  return ecrireHash($("#k-grid"), c.cert ? c.cert.empreinte_sha256 : c.empreinte);
}

function cleDepuisReponse(r, mdp, origine) {
  return {
    privee: r.type === "publique" ? null : r.cle_privee, publique: r.cle_publique,
    empreinte: r.empreinte, taille: r.taille, exposant: r.exposant, chiffree: r.chiffree, mdp, origine,
    certificat: r.certificat || null, cert: r.cert || null, pfx: r.pfx || null,
    approuve: !!r.approuve, confiance: r.confiance || null, certificatCree: !!r.certificat_cree,
    cree: new Date().toISOString(),
  };
}

function afficherFichiersCle() {
  const c = etat.cle;
  const base = nomFichierSur(c?.cert?.titulaire);
  $("#k-files").hidden = !(c && c.pfx);
  if (!c || !c.pfx) return;
  $("#k-pfx-name").textContent = `${base}.pfx`;
  $("#k-cer-name").textContent = `${base}.cer`;
  $("#k-priv-meta").textContent = c.chiffree ? "Clé privée + certificat, protégé par mot de passe" : "Clé privée + certificat, sans mot de passe";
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
    const nom = $("#k-nom").value.trim();
    if (!nom) {
      statut($("#k-status"), "err", "Indiquez le nom du titulaire, il apparaîtra comme signataire");
      $("#k-nom").focus();
      return;
    }
    const taille = Number($('#k-seg [aria-pressed="true"]').dataset.v);
    const mdp = $("#k-mdp").value;
    statut($("#k-status"));
    occupe(btn, true, `Génération ${taille} bits…`);
    $("#k-title").textContent = "Génération en cours";
    $("#k-sub").textContent = "Recherche de deux grands nombres premiers p et q";
    brouiller($("#k-grid"));
    balayage("#k-grid", true);
    try {
      const r = await api("keygen", { taille, mdp, nom });
      etat.cle = cleDepuisReponse(r, mdp, "Générée");
      enregistrerCle(etat.cle);
      afficherFichiersCle();
      majCle();
      rafraichirFeuille($("#k-grid"));
      await remplirFeuilleCle();
      statut($("#k-status"), "ok", "Certificat créé : téléchargez le .pfx pour le conserver");
    } catch (e) {
      if (etat.cle) remplirFeuilleCle();
      else { viderGrille($("#k-grid")); $("#k-title").textContent = "Aucune clé"; $("#k-sub").textContent = "Générez une clé ou importez un certificat"; }
      statut($("#k-status"), "err", e.message);
    } finally {
      balayage("#k-grid", false);
      occupe(btn, false);
    }
  });

  $("#dl-priv").addEventListener("click", () => {
    const c = etat.cle;
    if (c?.pfx) telecharger(`${nomFichierSur(c.cert?.titulaire)}.pfx`, b64EnOctets(c.pfx), "application/x-pkcs12");
  });
  $("#dl-pub").addEventListener("click", () => {
    const c = etat.cle;
    if (c?.certificat) telecharger(`${nomFichierSur(c.cert?.titulaire)}.cer`, c.certificat, "application/x-x509-ca-cert");
  });

  $("#k-trust-btn").addEventListener("click", async () => {
    const c = etat.cle, b = $("#k-trust-btn");
    if (!c?.privee) return;
    b.disabled = true;
    statut($("#k-status"), "warn", "Demande de certificat à l'autorité…");
    try {
      const r = await api("certifier", { cle_privee: c.privee, mdp: c.mdp || "", nom: c.cert?.titulaire || "" });
      Object.assign(c, { certificat: r.certificat, cert: r.cert, pfx: r.pfx, approuve: r.approuve, confiance: r.confiance });
      enregistrerCle(c);
      majCle();
      afficherFichiersCle();
      await remplirFeuilleCle();
      statut($("#k-status"), "ok", "Certificat émis par l'autorité : téléchargez le nouveau .pfx");
    } catch (e) {
      statut($("#k-status"), "err", e.message);
    } finally {
      b.disabled = false;
    }
  });

  $("#k-revoke-btn").addEventListener("click", () => {
    $("#k-revoke").hidden = false;
    $("#k-revoke-raison").focus();
  });
  $("#k-revoke-annuler").addEventListener("click", () => { $("#k-revoke").hidden = true; });
  $("#k-revoke").addEventListener("submit", async (e) => {
    e.preventDefault();
    const c = etat.cle, b = $("#k-revoke-ok");
    if (!c?.privee || !c.certificat) return;
    occupe(b, true, "Révocation…");
    try {
      const r = await api("revoquer", {
        cle_privee: c.privee, mdp: c.mdp || "", certificat: c.certificat, raison: $("#k-revoke-raison").value,
      });
      Object.assign(c, { approuve: r.approuve, confiance: r.confiance });
      enregistrerCle(c);
      majCle();
      $("#k-revoke").hidden = true;
      statut($("#k-status"), "warn", `Certificat révoqué (${r.revocation?.detail || "révoqué"}). Créez une nouvelle clé pour signer à nouveau`);
      void chargerRevoques();
    } catch (err) {
      statut($("#k-status"), "err", err.message);
    } finally {
      occupe(b, false);
    }
  });

  $("#k-import-btn").addEventListener("click", () => $("#k-import").click());
  $("#k-import").addEventListener("change", async (e) => {
    const f = e.target.files[0];
    e.target.value = "";
    if (!f) return;
    statut($("#k-status"));
    try {
      const mdp = $("#k-mdp").value;
      const r = await api("inspect-key", { fichier: await lireBase64(f), nom: f.name, mdp, titulaire: $("#k-nom").value.trim() });
      etat.cle = cleDepuisReponse(r, mdp, "Importée");
      enregistrerCle(etat.cle);
      afficherFichiersCle();
      majCle();
      rafraichirFeuille($("#k-grid"));
      await remplirFeuilleCle();
      statut($("#k-status"), "ok", r.type === "publique"
        ? "Clé publique importée, elle ne permet que de vérifier"
        : r.certificat_cree
          ? `Clé importée ; certificat auto-signé créé au nom de ${r.cert.titulaire}`
          : `Certificat de ${r.cert.titulaire} importé depuis ${f.name}`);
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
  effet(zone, "is-accepted");
  titreEl.textContent = titre;
  metaEl.textContent = meta;
}

/* ------------------------------------------------------------------ vue Signer */
async function chargerDocSigner(f) {
  const s = etat.signer;
  if (f.size > TAILLE_MAX) { statut($("#s-status"), "err", "Fichier trop volumineux, 48 Mo maximum"); return; }
  if (f.size === 0) { statut($("#s-status"), "err", `« ${f.name} » est vide : il n'y a rien à signer`); return; }
  const jeton = ++s.jeton;
  const mode = modeSignature(f.name);
  Object.assign(s, { fichier: f, b64: null, hash: null, resultat: null });
  statut($("#s-status"));
  $("#s-files").hidden = true;
  marquerEtape("signer", false);
  afficherDepot($("#s-drop"), $("#s-drop-title"), $("#s-drop-meta"), f.name, `${formatTaille(f.size)} · ${mode.libelle}`);
  $("#s-no").textContent = mode.court;
  $("#s-title").textContent = f.name;
  $("#s-sub").textContent = `Prêt à signer : ${mode.libelle}`;
  $("#s-taille").textContent = formatTaille(f.size);
  $("#s-signataire").textContent = "—";
  $("#s-date").textContent = "—";
  $("#s-foot").textContent = "Non signé";
  retirer($("#s-seal"));
  retirer($("#s-paraphe"));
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
    const s = etat.signer, btn = $("#s-go"), c = etat.cle;
    if (!s.b64 || !c?.privee) return;
    const jeton = s.jeton;
    statut($("#s-status"));
    occupe(btn, true, "Signature…");
    balayage("#s-grid", true);
    try {
      const r = await api("sign", {
        fichier: s.b64, nom: s.fichier.name, cle_privee: c.privee, mdp: c.mdp || "",
        certificat: c.certificat || "", motif: $("#s-nom").value.trim(),
      });
      if (jeton !== s.jeton) return;
      s.resultat = r;
      $("#s-signataire").textContent = r.signataire;
      $("#s-date").textContent = formatDate(new Date().toISOString());
      $("#s-sub").textContent = `Clé RSA ${r.taille_cle} bits · certificat ${r.approuve ? "certifié par l'autorité" : "non reconnu"}`;
      $("#s-foot").textContent = r.format;
      $("#s-sig-name").textContent = r.nom;
      $("#s-sig-meta").textContent = r.type === "p7m"
        ? "Document et signature dans un seul fichier, à envoyer tel quel"
        : "Fichier signé, à envoyer tel quel";
      $("#s-files").hidden = false;
      $("#s-cat-row").hidden = !r.catalogue;
      $("#s-cat-install").disabled = false;
      $("#s-cat-install .lbl").textContent = "Afficher dans Windows";
      $("#s-cat-meta").textContent = r.type === "p7m"
        ? `Propriétés › Signatures numériques de ${s.fichier.name}, après installation du catalogue sur ce PC (droits administrateur)`
        : `Propriétés › Signatures numériques de ${r.nom}, après installation du catalogue sur ce PC (droits administrateur)`;
      balayage("#s-grid", false);
      poser($("#s-paraphe"));
      setTimeout(() => { if (jeton === s.jeton) poser($("#s-seal")); }, reduit ? 0 : 1100);
      marquerEtape("signer", true);
      statut($("#s-status"), r.approuve ? "ok" : "warn", r.type === "p7m"
        ? `Signé : ${r.nom} contient ${s.fichier.name} et sa signature`
        : `Signé : ${r.nom} contient sa signature${{ authenticode: ", visible dans Propriétés › Signatures numériques",
          office: ", visible dans Word/Excel/PowerPoint (Fichier › Informations › Afficher les signatures)" }[r.type] || ""}`
          + (r.approuve ? "" : ". Le certificat n'est pas reconnu : faites-le certifier (étape Clés)"));
    } catch (e) {
      statut($("#s-status"), "err", e.message);
    } finally {
      balayage("#s-grid", false);
      occupe(btn, false);
      majBoutons();
    }
  });

  $("#s-dl").addEventListener("click", () => {
    const r = etat.signer.resultat;
    if (r) telecharger(r.nom, b64EnOctets(r.contenu));
  });

  $("#s-cat-dl").addEventListener("click", () => {
    const r = etat.signer.resultat;
    if (r?.catalogue) telecharger(r.nom_catalogue, b64EnOctets(r.catalogue), "application/vnd.ms-pki.seccat");
  });

  $("#s-cat-install").addEventListener("click", async () => {
    const r = etat.signer.resultat, btn = $("#s-cat-install");
    if (!r?.catalogue) return;
    occupe(btn, true, "Installation…");
    statut($("#s-status"), "warn", "Windows demande l'autorisation administrateur : acceptez la fenêtre de contrôle de compte");
    try {
      await api("catalogue", { action: "installer", catalogue: r.catalogue });
      const cible = r.type === "p7m" ? etat.signer.fichier.name : r.nom;
      statut($("#s-status"), "ok", `Signature installée : clic droit sur ${cible} › Propriétés › Signatures numériques`
        + (r.type === "p7m" ? "" : " (après l'avoir téléchargé)"));
      r.catalogue_installe = true;
    } catch (e) {
      statut($("#s-status"), "err", e.message);
    } finally {
      occupe(btn, false);
      if (r.catalogue_installe) { btn.disabled = true; $(".lbl", btn).textContent = "Installé"; }
    }
  });

  $("#s-to-verify").addEventListener("click", () => {
    const s = etat.signer, r = s.resultat;
    if (!r) return;
    etat.verifier.cle = null;
    chargerDocVerifier(new File([b64EnOctets(r.contenu)], r.nom), null, null);
    majKeyslotVerif();
    aller("verifier");
  });
}

/* ------------------------------------------------------------------ vue Vérifier */
const LIBELLES = {
  valide: "Approuvé", non_approuve: "Non approuvé", modifie: "Fichier modifié", autre_fichier: "Autre document",
  revoque: "Révoqué",
  invalide: "Invalide", cle_requise: "Clé requise", a_completer: "Document manquant",
};

function reinitialiserResultat() {
  retirer($("#v-seal"));
  retirer($("#v-stamp"));
  nettoyer($("#v-grid-a"));
  nettoyer($("#v-grid-b"));
  statut($("#v-status"));
  $("#v-signataire").textContent = "—";
  $("#v-date").textContent = "—";
  $("#v-cle").textContent = "—";
  $("#v-cle").className = "";
  $("#v-foot").textContent = "En attente";
  $("#v-list").hidden = true;
  $("#v-list").textContent = "";
  marquerEtape("verifier", false);
}

function viderSignatureVerif() {
  const v = etat.verifier;
  v.sig = null;
  const zone = $("#v-sig-drop");
  zone.classList.remove("has-file");
  $("#v-sig-title").textContent = "Déposer le .p7s ou le .sig";
  $("#v-sig-meta").textContent = "Inutile pour un PDF ou un .exe signé";
  $("#v-key-field").hidden = true;
  $("#v-label-b").hidden = true;
  $("#v-grid-b").hidden = true;
}

async function chargerDocVerifier(f, deja, sig) {
  const v = etat.verifier;
  if (f.size > TAILLE_MAX) { statut($("#v-status"), "err", "Fichier trop volumineux, 48 Mo maximum"); return; }
  let jeton = ++v.jeton;
  Object.assign(v, { fichier: f, b64: null, hash: null });
  if (sig !== undefined) viderSignatureVerif();
  reinitialiserResultat();
  afficherDepot($("#v-drop"), $("#v-drop-title"), $("#v-drop-meta"), f.name, formatTaille(f.size));
  $("#v-title").textContent = f.name;
  $("#v-sub").textContent = "Lecture du fichier…";
  $("#v-no").textContent = /\.p7m$/i.test(f.name) ? "CMS .p7m"
    : modeSignature(f.name).type === "p7m" ? "Fichier" : modeSignature(f.name).court;
  rafraichirFeuille($("#v-grid-a"));
  majBoutons();
  try {
    const [hash, b64] = deja ? [deja.hash, deja.b64] : await Promise.all([sha256Hex(f), lireBase64(f)]);
    if (jeton !== v.jeton) return;
    v.hash = hash;
    v.b64 = b64;
    majBoutons();
    if (sig) { appliquerSignature(sig.nom, sig.b64, null, false); jeton = v.jeton; }
    await ecrireHash($("#v-grid-a"), hash);
    if (jeton === v.jeton) analyser();
  } catch (e) {
    if (jeton === v.jeton) statut($("#v-status"), "err", `Lecture impossible : ${e.message}`);
  }
}

function appliquerSignature(nom, b64, texte, relancer = true) {
  const v = etat.verifier;
  const legacy = texte !== null && texte !== undefined;
  v.sig = { nom, b64, texte, legacy };
  v.jeton++;
  afficherDepot($("#v-sig-drop"), $("#v-sig-title"), $("#v-sig-meta"), nom,
    legacy ? "RSA-PSS · sans certificat" : "CMS / PKCS#7 · avec certificat");
  if (legacy && $("#v-key-field").hidden) effet($("#v-key-field"), "is-reveal");
  $("#v-key-field").hidden = !legacy;
  $("#v-label-b").hidden = !legacy;
  $("#v-grid-b").hidden = !legacy;
  if (legacy) {
    try {
      ecrireHash($("#v-grid-b"), String(JSON.parse(texte).sha256).toLowerCase().padEnd(64, "·").slice(0, 64));
    } catch { /* le serveur signalera le problème */ }
  }
  if (!v.fichier) {
    $("#v-title").textContent = nom;
    $("#v-sub").textContent = "Ajoutez maintenant le document d'origine";
  }
  majBoutons();
  if (relancer && v.b64 !== null) analyser();
}

/* Statut le plus grave d'un rapport. */
function verdictGlobal(sigs) {
  const ordre = ["modifie", "autre_fichier", "revoque", "invalide", "cle_requise", "a_completer", "non_approuve", "valide"];
  for (const st of ordre) if (sigs.some((x) => x.statut === st)) return st;
  return "aucune";
}

const REVOCATION = {
  bon: ["Valide", "pos"], revoque: ["Révoqué", "neg"], inconnu: ["Inconnu", "warn"], sans_objet: ["Sans objet", ""],
};
function texteRevocation(rv) {
  if (!rv) return null;
  if (rv.etat === "bon") return `Non révoqué · vérifié par ${rv.source}`;
  if (rv.etat === "revoque") return rv.detail;
  return rv.detail;
}

/* Document inclus dans une enveloppe .p7m : bouton pour le récupérer. */
function boutonDocument(r) {
  const d = r.document;
  const b = elem("button", "btn btn-secondary btn-sm");
  b.type = "button";
  b.append(elem("span", "", `Extraire ${d.nom} (${formatTaille(d.taille)})`));
  b.addEventListener("click", () => telecharger(d.nom, b64EnOctets(d.contenu)));
  return b;
}

function rendreListe(sigs, remarques) {
  const liste = $("#v-list");
  liste.textContent = "";
  for (const sg of sigs.slice(0, 4)) {
    const row = document.createElement("div");
    row.className = `sig-row st-${sg.statut}`;
    row.innerHTML = '<i class="pt"></i><div class="sr-body"><div class="sr-head"><b></b><span class="sr-etat"></span></div><div class="sr-meta"></div><div class="sr-msg"></div><div class="sr-chaine" hidden></div><div class="sr-rev" hidden><span class="rv-etat"></span><span class="rv-txt"></span></div></div>';
    $("b", row).textContent = sg.certificat?.titulaire || "Signataire inconnu";
    $(".sr-etat", row).textContent = LIBELLES[sg.statut] || sg.statut;
    const meta = [sg.format, sg.certificat?.emetteur && sg.certificat.emetteur !== sg.certificat.titulaire ? `émis par ${sg.certificat.emetteur}` : sg.certificat?.auto_signe ? "auto-signé" : "", sg.date ? formatDate(sg.date) : ""];
    $(".sr-meta", row).textContent = meta.filter(Boolean).join(" · ");
    $(".sr-msg", row).textContent = sg.avertissement ? `${sg.message} ${sg.avertissement}` : sg.message;
    if (sg.chaine?.length) {
      const ch = $(".sr-chaine", row);
      ch.hidden = false;
      ch.textContent = sg.chaine.map((e) => e.titulaire + (e.expire ? " (expiré)" : "")).join("  →  ")
        + (sg.chaine.at(-1).racine_approuvee ? "  ✓ racine approuvée" : sg.chaine.length > 1 ? "  · racine non approuvée" : "")
        + (sg.horodatage && sg.chaine.some((e) => e.expire)
          ? "  · signature horodatée : un certificat expiré après la signature ne l'invalide pas" : "");
    }
    if (sg.revocation) {
      const rv = $(".sr-rev", row), [lib, ton] = REVOCATION[sg.revocation.etat] || ["?", ""];
      rv.hidden = false;
      rv.className = `sr-rev rv-${sg.revocation.etat}`;
      $(".rv-etat", rv).textContent = `Révocation : ${lib}`;
      $(".rv-txt", rv).textContent = texteRevocation(sg.revocation);
    }
    liste.append(row);
  }
  for (const rq of remarques) {
    const p = document.createElement("div");
    p.className = "sig-note";
    p.textContent = rq;
    liste.append(p);
  }
  liste.hidden = !liste.childElementCount;
}

async function analyser() {
  const v = etat.verifier, btn = $("#v-go");
  if (!v.fichier || v.b64 === null) return;
  const jeton = v.jeton;
  reinitialiserResultat();
  occupe(btn, true, "Vérification…");
  balayage("#v-grid-a", true);
  try {
    const r = await api("analyze", {
      fichier: v.b64, nom: v.fichier.name,
      signature_fichier: v.sig ? v.sig.b64 : undefined, nom_signature: v.sig?.nom,
    });
    // Ancien format .sig : la preuve d'identité vient de la clé publique.
    const k = cleVerification();
    const ancien = r.signatures.find((x) => x.statut === "cle_requise");
    if (ancien && v.sig?.legacy && k) {
      const rv = await api("verify", { fichier: v.b64, nom: v.fichier.name, signature: v.sig.texte, cle_publique: k.publique });
      ancien.statut = rv.valide ? "valide" : rv.fichier_modifie ? "modifie" : "invalide";
      ancien.message = rv.valide ? "Signature valide pour cette clé publique." : rv.message.replace(/^ÉCHEC : /, "");
    }
    if (jeton !== v.jeton) return;
    rendreRapport(r);
  } catch (e) {
    if (jeton === v.jeton) statut($("#v-status"), "err", e.message);
  } finally {
    balayage("#v-grid-a", false);
    occupe(btn, false);
    majBoutons();
  }
}

function rendreRapport(r) {
  const sigs = r.signatures;
  const principal = sigs[0];
  const verdict = verdictGlobal(sigs);
  const stage = $("#v-grid-a").closest(".stage");

  $("#v-sub").textContent = sigs.length
    ? `${sigs.length} signature${sigs.length > 1 ? "s" : ""} · ${principal.format}`
    : (r.remarques[0] || "Aucune signature");
  if (principal) {
    $("#v-signataire").textContent = principal.certificat?.titulaire || "—";
    $("#v-date").textContent = principal.date ? formatDate(principal.date) : "—";
    const dd = $("#v-cle");
    const [lib, ton] = REVOCATION[principal.revocation?.etat] || ["—", ""];
    dd.textContent = lib;
    dd.className = ton;
  }
  rendreListe(sigs, sigs.length ? r.remarques : r.remarques.slice(1));
  if (r.document) { $("#v-list").append(boutonDocument(r)); $("#v-list").hidden = false; }

  // Ancien .sig : comparaison caractère par caractère des empreintes
  if (principal?.sha256_signe && !$("#v-grid-b").hidden) {
    comparer($("#v-grid-a"), $("#v-grid-b"), r.sha256, principal.sha256_signe, principal.statut === "valide");
  } else if (verdict === "valide") {
    cellules($("#v-grid-a")).forEach((c, i) => { c.style.transitionDelay = `${Math.min(i * 8, 500)}ms`; c.className = "ok"; });
  }

  const tampon = (texte, ton) => {
    $("#v-stamp-txt").textContent = texte;
    $("#v-stamp-txt").setAttribute("font-size", texte.length > 12 ? 28 : 34);
    $("#v-stamp").className = `stamp ${ton ? `is-${ton}` : ""}`;
    poser($("#v-stamp"));
  };
  $("#v-foot").textContent = `SHA-256 du fichier · ${r.sha256.slice(0, 24)}…`;

  if (verdict === "valide") {
    poser($("#v-seal"));
    effet(stage, "is-flash-ok");
    marquerEtape("verifier", true);
    const inconnue = sigs.find((x) => x.revocation?.etat === "inconnu");
    if (inconnue) statut($("#v-status"), "warn", `Signature valide et approuvée, mais révocation inconnue : ${inconnue.revocation.detail}`);
    else statut($("#v-status"), "ok", sigs.length > 1 ? "Toutes les signatures sont valides, approuvées et non révoquées" : principal.message
      + (principal.revocation?.etat === "bon" ? ` Certificat non révoqué (${principal.revocation.source}).` : ""));
  } else if (["modifie", "autre_fichier", "revoque", "invalide"].includes(verdict)) {
    const fautive = sigs.find((x) => x.statut === verdict);
    tampon({ modifie: "Modifié", autre_fichier: "Autre document", revoque: "Révoqué", invalide: "Invalide" }[verdict]);
    effet(stage, "is-flash-err");
    statut($("#v-status"), "err", fautive.message);
  } else if (verdict === "non_approuve") {
    tampon("Non approuvé", "ambre");
    statut($("#v-status"), "warn", principal.message);
  } else if (verdict === "cle_requise" || verdict === "a_completer") {
    const s = sigs.find((x) => x.statut === verdict);
    statut($("#v-status"), "warn", s.message);
  } else {
    tampon("Non signé", "gris");
    statut($("#v-status"), "warn", r.remarques[0] || "Aucune signature trouvée");
  }
}

function brancherVerifier() {
  brancherDepot($("#v-drop"), $("#v-file"), (f) => chargerDocVerifier(f));
  brancherDepot($("#v-sig-drop"), $("#v-sig"), async (f) => {
    try {
      if (f.size === 0) throw new Error("fichier vide");
      const b64 = await lireBase64(f);
      const debut = new Uint8Array(await f.slice(0, 1).arrayBuffer())[0];
      if (debut === 0x30) { appliquerSignature(f.name, b64, null); return; }  // CMS (DER)
      const texte = await f.text();
      let sig;
      try { sig = JSON.parse(texte); } catch { throw new Error("ni .p7s ni .sig valide"); }
      if (!sig || typeof sig !== "object" || !sig.sha256 || !sig.signature) throw new Error("champs manquants");
      if (!/^[0-9a-f]{64}$/i.test(String(sig.sha256))) throw new Error("empreinte SHA-256 corrompue");
      appliquerSignature(f.name, b64, texte);
    } catch (e) {
      statut($("#v-status"), "err", `Fichier de signature illisible (${e.message})`);
    }
  });

  $("#v-key-file").addEventListener("change", async (e) => {
    const f = e.target.files[0];
    e.target.value = "";
    if (!f) return;
    try {
      const r = await api("inspect-key", { fichier: await lireBase64(f), nom: f.name });
      etat.verifier.cle = { publique: r.cle_publique, empreinte: r.empreinte, taille: r.taille, source: f.name };
      majKeyslotVerif();
      analyser();
    } catch (err) {
      statut($("#v-status"), "err", err.message.includes("protégé")
        ? "Ce fichier est protégé : chargez plutôt la clé publique ou le certificat .cer"
        : err.message);
    }
  });

  $("#v-go").addEventListener("click", analyser);
}

/* ------------------------------------------------------------------ vue Inspecter */
const EXT_SIGNATURE = /\.(p7s|sig)$/i;
const ROLES = { signataire: "Signataire", "intermédiaire": "Autorité intermédiaire", racine: "Autorité racine", "auto-signé": "Auto-signé" };

// Le contenu vient de fichiers reçus : textContent uniquement, jamais innerHTML.
function elem(tag, cls, texte) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (texte !== undefined && texte !== null) e.textContent = texte;
  return e;
}
function ligne(dl, terme, valeur, mono = false) {
  if (!valeur) return;
  const d = elem("div");
  d.append(elem("dt", "", terme), elem("dd", mono ? "mono" : "", valeur));
  dl.append(d);
}
const jour = (iso) => new Date(iso).toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: "numeric" });

function dateSignature(sg) {
  if (sg.date) return formatDate(sg.date);
  if (sg.horodatage) return formatDate(sg.horodatage);
  return "Date non indiquée";
}
function emetteur(c) {
  if (!c.emetteur) return "";
  return c.auto_signe ? `${c.emetteur} (auto-signé)` : c.emetteur;
}

function ficheTete(sg, n) {
  const tete = elem("header", "ic-head"), titre = elem("div", "ic-titre");
  titre.append(elem("span", "ic-n", `Signature ${n}`), elem("h3", "", sg.certificat?.titulaire || "Signataire inconnu"));
  tete.append(titre, elem("span", "ic-badge", LIBELLES[sg.statut] || sg.statut));
  return tete;
}
function ficheDetails(sg) {
  const c = sg.certificat || {}, dl = elem("dl", "ic-grid");
  ligne(dl, "Format", sg.format);
  ligne(dl, "Signé le", dateSignature(sg));
  ligne(dl, "Algorithme", sg.algorithme);
  ligne(dl, "Motif", sg.motif);
  ligne(dl, "Émis par", emetteur(c));
  ligne(dl, "Validité du certificat", c.debut && `${jour(c.debut)} → ${jour(c.fin)}`);
  ligne(dl, "N° de série", c.serie, true);
  ligne(dl, "Empreinte (Windows)", c.empreinte_sha1, true);
  ligne(dl, "Couverture", sg.couverture);
  return dl;
}
function maillon(e) {
  const rev = e.revocation?.etat;
  const infos = [ROLES[e.role] || e.role, `jusqu'au ${jour(e.fin)}${e.expire ? " (expiré)" : ""}`];
  if (e.racine_approuvee) infos.push("racine reconnue");
  if (rev && rev !== "sans_objet") infos.push(`révocation : ${(REVOCATION[rev] || ["?"])[0]}`);
  const li = elem("li", e.racine_approuvee ? "is-ok" : "");
  li.append(elem("b", "", e.titulaire), elem("span", "", infos.join(" · ")));
  return li;
}
function ficheRevocation(rv) {
  const bloc = elem("div", `ic-rev rv-${rv.etat}`);
  bloc.append(elem("b", "", `Révocation : ${(REVOCATION[rv.etat] || ["?"])[0]}`), elem("span", "", texteRevocation(rv)));
  return bloc;
}

function ficheSignature(sg, n) {
  const carte = elem("article", `insp-card st-${sg.statut}`);
  carte.append(ficheTete(sg, n), elem("p", "ic-msg", sg.message));
  if (sg.avertissement) carte.append(elem("p", "ic-warn", sg.avertissement));
  carte.append(ficheDetails(sg));
  if (sg.chaine?.length) {
    const ol = elem("ol", "ic-chaine");
    sg.chaine.forEach((e) => ol.append(maillon(e)));
    carte.append(elem("h4", "ic-sous", "Chaîne de certification"), ol);
  }
  if (sg.revocation) carte.append(ficheRevocation(sg.revocation));
  return carte;
}

const TON_VERDICT = { valide: "ok", aucune: "", non_approuve: "warn", a_completer: "warn", cle_requise: "warn" };
function resumeInspection(sigs) {
  const v = verdictGlobal(sigs), n = sigs.length;
  if (v === "aucune") return ["", "Aucune signature trouvée"];
  return [TON_VERDICT[v] ?? "err", `${n} signature${n > 1 ? "s" : ""} · statut global : ${LIBELLES[v]}`];
}

async function corpsInspection(doc, sigF) {
  const corps = { fichier: await lireBase64(doc), nom: doc.name };
  if (sigF) Object.assign(corps, { signature_fichier: await lireBase64(sigF), nom_signature: sigF.name });
  return corps;
}

function afficherInspection(r) {
  const res = $("#insp-results");
  $("#insp-doc").hidden = false;
  $("#insp-taille").textContent = formatTaille(r.taille);
  $("#insp-nb").textContent = String(r.signatures.length);
  $("#insp-sha").textContent = r.sha256;
  res.textContent = "";
  r.signatures.forEach((sg, k) => res.append(ficheSignature(sg, k + 1)));
  for (const rq of r.remarques) res.append(elem("p", "insp-note", rq));
  if (r.document) res.append(boutonDocument(r));
  statut($("#insp-status"), ...resumeInspection(r.signatures));
}

async function inspecter(fichiers) {
  const sigF = fichiers.length > 1 ? fichiers.find((f) => EXT_SIGNATURE.test(f.name)) : undefined;
  const doc = fichiers.find((f) => f !== sigF);
  if (!doc) return;
  if (fichiers.some((f) => f.size > TAILLE_MAX)) { statut($("#insp-status"), "err", "Fichier trop volumineux (48 Mo maximum)"); return; }
  const meta = sigF ? `${formatTaille(doc.size)} · avec ${sigF.name}` : formatTaille(doc.size);
  afficherDepot($("#insp-drop"), $("#insp-drop-title"), $("#insp-drop-meta"), doc.name, meta);
  statut($("#insp-status"), "", "Lecture des signatures et contrôle des certificats…");
  const res = $("#insp-results");
  res.classList.add("is-busy");
  try {
    afficherInspection(await api("analyze", await corpsInspection(doc, sigF)));
    marquerEtape("inspecter", true);
  } catch (e) {
    statut($("#insp-status"), "err", e.message);
  } finally {
    res.classList.remove("is-busy");
  }
}

function brancherInspecter() {
  const zone = $("#insp-drop"), input = $("#insp-file");
  ["dragenter", "dragover"].forEach((t) => zone.addEventListener(t, () => zone.classList.add("is-over")));
  ["dragleave", "drop"].forEach((t) => zone.addEventListener(t, () => zone.classList.remove("is-over")));
  input.addEventListener("change", () => {
    const f = [...input.files];
    input.value = "";
    if (f.length) void inspecter(f); // les erreurs sont affichées par inspecter()
  });
}

/* ------------------------------------------------------------------ vue Trousseau */
/* Trousseau dans localStorage : il survit à la fermeture du navigateur. Le mot de passe
   d'une clé protégée n'y est jamais écrit (la clé reste chiffrée sur le disque). */
const TROUSSEAU = "signature-numerique.trousseau";
function lireTrousseau() {
  try {
    const t = JSON.parse(localStorage.getItem(TROUSSEAU) || "[]");
    return Array.isArray(t) ? t.filter((x) => x && x.empreinte && x.publique) : [];
  } catch { return []; }
}
function ecrireTrousseau(t) {
  try { localStorage.setItem(TROUSSEAU, JSON.stringify(t)); return true; } catch { return false; }
}

/* Ajoute ou met à jour une clé (même clé publique = même entrée, ex. après certification). */
function enregistrerCle(c) {
  if (!c) return;
  const { mdp, ...sansMdp } = c;
  const t = lireTrousseau();
  const i = t.findIndex((x) => x.empreinte === c.empreinte);
  const entree = { ...sansMdp, enregistree: i >= 0 ? t[i].enregistree : new Date().toISOString() };
  if (i >= 0) t[i] = entree; else t.unshift(entree);
  if (!ecrireTrousseau(t)) statut($("#k-status"), "warn", "Clé utilisable, mais le navigateur refuse de l'enregistrer dans le trousseau");
  rendreTrousseau();
}

function badgeCle(x, active) {
  if (active) return ["Active", "ok"];
  if (!x.privee) return ["Publique seule", ""];
  const e = x.confiance?.etat;
  return [ETAT_CERT[e] || (x.cert ? "non reconnu" : "sans certificat"), e === "plateforme" || e === "reconnu" ? "ok" : e === "revoque" ? "err" : "warn"];
}

/* Clé ancienne dessinée à partir de l'empreinte : panneton, gardes et colliers
   (1 pour 2048 bits, 2 pour 3072, 3 pour 4096) sont propres à chaque clé. Laiton = clé
   privée, acier = clé publique seule. */
function esc(t) {
  return String(t ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function empreinteCle(c) { return (c.cert?.empreinte_sha256 || c.empreinte || "").toLowerCase(); }
svgCle.n = 0;
function svgCle(c, mini = false) {
  const hex = (empreinteCle(c).replace(/[^0-9a-f]/g, "") || "0").padEnd(16, "0");
  const d = (i) => parseInt(hex[i], 16);
  const metal = c.privee ? "laiton" : "acier";
  const id = `cle${++svgCle.n}`;
  const colliers = { 2048: 1, 3072: 2, 4096: 3 }[c.taille] || 2;

  // panneton : 5 dents entre x=470 et 516, sous la tige
  const x0 = 470, larg = 46 / 5;
  let dents = `M${x0} 104`;
  for (let i = 0; i < 5; i++) {
    const bas = 168 - Math.round((d(i) / 15) * 30);
    dents += ` L${(x0 + i * larg).toFixed(1)} ${bas} L${(x0 + (i + 1) * larg).toFixed(1)} ${bas}`;
  }
  dents += " L516 104 Z";
  const gardes = [5, 6].map((k, j) => {
    const w = 10 + d(k), y = 118 + j * 20 + (d(k) % 4) * 2;
    return `<rect x="${516 - w}" y="${y}" width="${w + 2}" height="5" fill="#000"/>`;
  }).join("");
  const col = Array.from({ length: colliers }, (_, i) =>
    `<rect x="${166 + i * 21}" y="82" width="13" height="36" rx="5" fill="url(#${metal}-h)"/>`).join("");
  const gravure = mini ? "" :
    `<text class="cle-gravure" x="262" y="103.6">${hex.slice(0, 4).toUpperCase()} ${hex.slice(4, 8).toUpperCase()}</text>`;
  const nom = c.cert?.titulaire || "clé publique";

  return `<svg class="cle-svg" viewBox="0 0 600 200" role="img" aria-label="Clé RSA ${c.taille} de ${esc(nom)}">
    <defs>
      <mask id="${id}-m" maskUnits="userSpaceOnUse" x="0" y="0" width="600" height="200">
        <rect width="600" height="200" fill="#fff"/>${gardes}
      </mask>
      <clipPath id="${id}-c"><rect x="140" y="91" width="380" height="18" rx="9"/></clipPath>
      <radialGradient id="${id}-g"><stop offset="0" stop-color="#ffe3a3" stop-opacity=".95"/><stop offset=".45" stop-color="#e0a93b" stop-opacity=".35"/><stop offset="1" stop-color="#e0a93b" stop-opacity="0"/></radialGradient>
    </defs>
    ${mini ? "" : '<ellipse class="cle-ombre" cx="290" cy="184" rx="236" ry="7"/>'}
    <g class="cle-corps">
      <g class="cle-metal" filter="url(#patine)">
        <rect x="140" y="91" width="380" height="18" rx="9" fill="url(#${metal}-h)"/>
        <path d="${dents}" fill="url(#${metal}-h)" mask="url(#${id}-m)"/>
        ${col}
        <g fill="none" stroke="url(#${metal}-h)" stroke-width="${mini ? 12 : 10}">
          <path d="M0,30 C-40,0 -40,-35 -20,-40 C-8,-43 0,-35 0,-25 C0,-35 8,-43 20,-40 C40,-35 40,0 0,30 Z"
                transform="translate(95 100) rotate(-90) scale(1.6)" stroke-width="${mini ? 7.5 : 6.2}" stroke-linejoin="round"/>
          <circle cx="30" cy="100" r="16"/>
          <circle cx="90" cy="100" r="17"/>
        </g>
      </g>
      ${gravure}
      ${mini ? "" : `<g clip-path="url(#${id}-c)"><rect class="cle-reflet" x="60" y="88" width="70" height="24" fill="url(#reflet-g)"/></g>`}
    </g>
    ${mini ? "" : serrureCle(hex, id)}
  </svg>`;
}

/* Serrure à goupilles : chaque goupille monte selon une dent de la clé (même chiffre
   de l'empreinte), le pêne recule quand la clé tourne, puis le trou de serrure s'allume. */
function serrureCle(hex, id) {
  const goupilles = [0, 1, 2, 3, 4].map((i) => {
    const x = 515 + i * 8, h = 5 + Math.round((parseInt(hex[i], 16) / 15) * 7);
    return `<rect class="cle-fente" x="${x - 2}" y="44" width="4" height="26" rx="2"/>
      <rect class="cle-goupille" style="--i:${i};--h:-${h}px" x="${x - 1.25}" y="58" width="2.5" height="11" rx="1.2"/>`;
  }).join("");
  return `<g class="cle-serrure" aria-hidden="true">
      <rect class="cle-pene" x="540" y="90" width="44" height="20" rx="3" fill="url(#acier-h)"/>
      <rect x="496" y="34" width="70" height="140" rx="35" fill="url(#laiton-h)" filter="url(#patine)"/>
      <rect x="502" y="40" width="58" height="128" rx="29" fill="none" stroke="#3a2708" stroke-opacity=".45"/>
      ${goupilles}
      <line class="cle-cisaille" x1="509" y1="51.5" x2="553" y2="51.5"/>
      <circle class="cle-halo" cx="531" cy="112" r="34" fill="url(#${id}-g)"/>
      <circle cx="531" cy="98" r="9.5" fill="#120c03"/><path d="M526 102 L523 132 L539 132 L536 102 Z" fill="#120c03"/>
      <g class="cle-lueur"><circle cx="531" cy="98" r="5.5"/><path d="M528.4 101 L526.6 128 L535.4 128 L533.6 101 Z"/></g>
      <circle class="cle-anneau" cx="531" cy="112" r="14"/>
      <circle cx="531" cy="154" r="2.8" fill="#3a2708" opacity=".6"/>
    </g>`;
}

function carteCle(x) {
  const active = etat.cle?.empreinte === x.empreinte;
  const carte = elem("article", `tr-card${active ? " is-active" : ""}${x.privee ? "" : " is-publique"}`);
  carte.dataset.empreinte = x.empreinte;
  const visuel = elem("div", "tr-cle");
  visuel.innerHTML = svgCle(x);
  const tete = elem("div", "tr-head");
  const titre = elem("div", "tr-titre");
  titre.append(elem("h3", "", x.cert?.titulaire || "Clé RSA"), elem("p", "tr-fp mono", court(x.cert?.empreinte_sha256 || x.empreinte)));
  const [lib, ton] = badgeCle(x, active);
  tete.append(titre, elem("span", `tr-badge ${ton}`, lib));

  const dl = elem("dl", "tr-meta");
  const protection = !x.privee ? "Aucune clé privée" : x.chiffree ? "Mot de passe" : "Non protégée";
  [["Taille", `RSA ${x.taille}`], ["Valide jusqu'au", x.cert ? new Date(x.cert.fin).toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: "numeric" }) : "—"],
   ["Protection", protection], ["Enregistrée", x.enregistree ? formatDate(x.enregistree) : "—"]].forEach(([t, v]) => {
    const d = elem("div");
    d.append(elem("dt", "", t), elem("dd", t === "Protection" && x.privee && !x.chiffree ? "is-warn" : "", v));
    dl.append(d);
  });

  const actions = elem("div", "tr-actions");
  const utiliser = elem("button", `btn btn-sm ${active ? "btn-secondary" : "btn-primary"}`, active ? "Clé active" : "Utiliser");
  utiliser.type = "button";
  utiliser.disabled = active;
  actions.append(utiliser);
  if (x.pfx) {
    const pfx = elem("button", "btn btn-secondary btn-sm", ".pfx");
    pfx.type = "button";
    pfx.title = "Télécharger la clé et le certificat (.pfx)";
    pfx.addEventListener("click", () => telecharger(`${nomFichierSur(x.cert?.titulaire)}.pfx`, b64EnOctets(x.pfx), "application/x-pkcs12"));
    actions.append(pfx);
  }
  const suppr = elem("button", "btn-link tr-suppr", "Supprimer");
  suppr.type = "button";
  actions.append(suppr);

  // Déverrouillage d'une clé protégée : mot de passe vérifié par le serveur, jamais enregistré.
  const verrou = elem("form", "tr-verrou");
  verrou.hidden = true;
  const champ = Object.assign(elem("input"), { type: "password", placeholder: "Mot de passe de la clé", autocomplete: "current-password" });
  champ.setAttribute("aria-label", `Mot de passe de la clé de ${x.cert?.titulaire || "ce titulaire"}`);
  const ok = elem("button", "btn btn-primary btn-sm", "Déverrouiller");
  verrou.append(champ, ok);

  utiliser.addEventListener("click", () => {
    if (x.privee && x.chiffree) { verrou.hidden = false; champ.focus(); return; }
    activerCle(x, "");
  });
  verrou.addEventListener("submit", async (e) => {
    e.preventDefault();
    ok.disabled = true;
    try {
      const fichier = x.pfx || btoa(x.privee);
      await api("inspect-key", { fichier, nom: x.pfx ? "cle.pfx" : "cle.pem", mdp: champ.value, titulaire: x.cert?.titulaire || "" });
      activerCle(x, champ.value);
    } catch {
      statut($("#tr-status"), "err", "Mot de passe incorrect : la clé reste verrouillée");
      champ.select();
    } finally {
      ok.disabled = false;
    }
  });
  suppr.addEventListener("click", () => {
    if (!suppr.classList.contains("is-confirm")) {
      suppr.classList.add("is-confirm");
      suppr.textContent = "Confirmer la suppression";
      setTimeout(() => { suppr.classList.remove("is-confirm"); suppr.textContent = "Supprimer"; }, 4000);
      return;
    }
    ecrireTrousseau(lireTrousseau().filter((y) => y.empreinte !== x.empreinte));
    statut($("#tr-status"), "", `Clé de ${x.cert?.titulaire || "ce titulaire"} retirée du trousseau${active ? " (elle reste active jusqu'à la fermeture de l'onglet)" : ""}`);
    rendreTrousseau();
  });

  carte.append(visuel, tete, dl, actions, verrou);
  return carte;
}

function activerCle(x, mdp) {
  const precedente = etat.cle?.empreinte;
  const { enregistree, ...cle } = x;
  etat.cle = { ...cle, mdp };
  afficherFichiersCle();
  majCle();
  rafraichirFeuille($("#k-grid"));
  void remplirFeuilleCle();
  rendreTrousseau();
  // La clé choisie entre dans la serrure, lève les goupilles, tourne : le pêne recule (2,2 s).
  // L'ancienne clé active tourne en sens inverse et sort de sa serrure.
  const carteDe = (e) => [...$$(".tr-card")].find((el) => el.dataset.empreinte === e);
  const carte = carteDe(x.empreinte), avant = precedente !== x.empreinte && carteDe(precedente);
  if (avant) { avant.classList.add("is-retire"); setTimeout(() => avant.classList.remove("is-retire"), 1000); }
  if (carte && !reduit && window.sceneSerrure) {
    // la scène en coupe joue le déverrouillage ; la carte s'allume à la fermeture
    void window.sceneSerrure(x).then(() => {
      const c2 = carteDe(x.empreinte);
      if (c2) { c2.classList.add("is-eclaire"); onde(c2); setTimeout(() => c2.classList.remove("is-eclaire"), 1200); }
    });
  } else if (carte) {
    carte.classList.add("is-engage");
    setTimeout(() => { if (carte.isConnected) onde(carte.querySelector(".cle-serrure") || carte); }, reduit ? 0 : 1560);
    setTimeout(() => carte.classList.remove("is-engage"), 2300);
  }
  statut($("#tr-status"), "ok", `${x.cert?.titulaire || "Clé"} est la clé active : elle signera vos documents`);
}

function rendreTrousseau() {
  const t = lireTrousseau(), liste = $("#tr-list");
  liste.textContent = "";
  t.forEach((x) => liste.append(carteCle(x)));
  $("#tr-vide").hidden = t.length > 0;
  $("#tr-count").hidden = !t.length;
  $("#tr-count").textContent = String(t.length);
}

/* Liste de révocation de l'autorité (lisible par tous, comme la CRL). */
async function chargerRevoques() {
  const st = $("#rv-status");
  try {
    const r = await api("revoques", {});
    statut(st);
    if (!r.disponible) {
      $("#rv-table").hidden = true;
      $("#rv-vide").hidden = true;
      statut(st, "", "Autorité non configurée sur ce serveur : aucune liste de révocation");
      return;
    }
    const mien = new Set(lireTrousseau().map((x) => x.cert?.serie).filter(Boolean));
    if (etat.cle?.cert?.serie) mien.add(etat.cle.cert.serie);
    const corps = $("#rv-body");
    corps.textContent = "";
    r.revoques.forEach((x) => {
      const tr = elem("tr", mien.has(x.serie) ? "is-mine" : "");
      tr.append(
        elem("td", "", x.titulaire || "—"),
        elem("td", "mono", x.serie),
        elem("td", "", formatDate(x.date)),
        elem("td", "rv-raison", x.raison),
      );
      corps.append(tr);
    });
    $("#rv-table").hidden = !r.revoques.length;
    $("#rv-vide").hidden = r.revoques.length > 0;
    // Une clé du trousseau révoquée ailleurs (autre onglet, ligne de commande) : son badge suit.
    const series = new Set(r.revoques.map((x) => x.serie));
    const t = lireTrousseau();
    let change = false;
    t.forEach((x) => {
      if (x.cert && series.has(x.cert.serie) && x.confiance?.etat !== "revoque") {
        x.confiance = { ...(x.confiance || {}), etat: "revoque", detail: "révoqué par l'autorité de la plateforme" };
        x.approuve = false;
        change = true;
      }
    });
    if (change) {
      ecrireTrousseau(t);
      const active = etat.cle?.cert && series.has(etat.cle.cert.serie) && t.find((x) => x.empreinte === etat.cle.empreinte);
      if (active) {
        Object.assign(etat.cle, { confiance: active.confiance, approuve: false });
        majCle();
      } else rendreTrousseau();
    }
  } catch (e) {
    statut(st, "err", `Liste de révocation indisponible : ${e.message}`);
  }
}

function brancherTrousseau() {
  $("#tr-aller").addEventListener("click", () => aller("cles"));
  $("#rv-maj").addEventListener("click", () => void chargerRevoques());
  void chargerRevoques();
  // Un autre onglet a modifié le trousseau.
  window.addEventListener("storage", (e) => { if (e.key === TROUSSEAU) rendreTrousseau(); });
  rendreTrousseau();
}

/* ------------------------------------------------------------------ démarrage */
function demarrer() {
  ["#k-grid", "#s-grid", "#v-grid-a", "#v-grid-b"].forEach((s) => construireGrille($(s)));
  $$(".stage").forEach((st) => { brancherLampe(st); brancherPoussiere(st); });
  $$(".nav-item").forEach((b) => b.addEventListener("click", () => aller(b.dataset.view)));

  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.target.closest("input, textarea, select")) return;
    const i = ["1", "2", "3", "4", "5"].indexOf(e.key);
    if (i >= 0) aller(VUES[i], true); // raccourci clavier : changement immédiat, sans animation
  });

  // Empêche le navigateur d'ouvrir un fichier lâché à côté d'une zone de dépôt.
  ["dragover", "drop"].forEach((t) => window.addEventListener(t, (e) => {
    if (!e.target.closest?.(".drop")) e.preventDefault();
  }));

  brancherCles();
  brancherSigner();
  brancherVerifier();
  brancherInspecter();
  brancherTrousseau();
  etat.cle = cleMemorisee();
  majCle();
  if (etat.cle) { afficherFichiersCle(); void remplirFeuilleCle(); enregistrerCle(etat.cle); }
  aller(location.hash.slice(1) || "cles");
}

demarrer();
