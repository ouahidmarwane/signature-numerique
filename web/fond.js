/* ==========================================================================
   Champ chiffré : le fond de l'interface.

   - une grille d'empreintes hexadécimales, en blocs de 8 comme sur la feuille ;
   - quelques formules RSA, en encre très pâle ;
   - un cercle modulaire (table de multiplication modulo n) dont le
     multiplicateur dérive lentement ;
   - le pointeur agit comme une lampe : il révèle les chiffres autour de lui ;
   - à l'ouverture, le champ se « déchiffre » de gauche à droite ;
   - les vrais événements (clé créée, sceau posé, tampon) envoient une onde
     (événement window « chiffre:onde », detail { x, y, ton }).

   Canvas unique, 30 images/s au plus, en pause quand l'onglet est caché.
   Mouvement réduit : rendu fixe, seule la lampe suit le pointeur.
   ========================================================================== */
(() => {
  "use strict";

  const reduit = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const HEX = "0123456789abcdef";
  const CW = 15, CH = 24;              // cellule de la grille
  const BLOC = 8;                      // 8 caractères puis un espace
  const LAMPE = 240;                   // rayon de la lampe, en px
  const COULEURS = {
    laiton: [201, 164, 92],
    pos: [76, 195, 138],
    neg: [229, 72, 77],
  };
  const FORMULES = [
    { t: "s = H(m)ᵈ mod n", x: .60, y: .055 },
    { t: "e = 65 537", x: .86, y: .14 },
    { t: "φ(n) = (p − 1)(q − 1)", x: .04, y: .93 },
    { t: "d ≡ e⁻¹ mod φ(n)", x: .70, y: .955 },
    { t: "H(m) ≟ sᵉ mod n", x: .30, y: .975 },
  ];

  const cv = document.createElement("canvas");
  cv.className = "fond-chiffre";
  cv.setAttribute("aria-hidden", "true");
  document.body.prepend(cv);
  const ctx = cv.getContext("2d");
  const base = document.createElement("canvas");   // couche pâle, redessinée par cellule
  const bctx = base.getContext("2d");

  let W = 0, H = 0, dpr = 1, cols = 0, rows = 0;
  let car, chaleur, vide, chaudes;                  // par cellule
  let ptr = { x: -9999, y: -9999, tx: -9999, ty: -9999, actif: false };
  let ondes = [];
  let t0 = performance.now(), dernier = 0;
  let formulesPos = [];

  const alea = () => HEX[Math.trunc(Math.random() * 16)];
  const mono = `400 12px "JetBrains Mono", ui-monospace, Consolas, monospace`;
  const serif = `italic 400 19px "Newsreader", Georgia, serif`;

  function taille() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = innerWidth; H = innerHeight;
    for (const c of [cv, base]) { c.width = Math.round(W * dpr); c.height = Math.round(H * dpr); }
    cv.style.width = `${W}px`; cv.style.height = `${H}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    bctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cols = Math.ceil(W / CW) + 1; rows = Math.ceil(H / CH) + 1;
    const n = cols * rows;
    car = new Array(n); chaleur = new Float32Array(n); vide = new Uint8Array(n);
    geo = null;
    for (let i = 0; i < n; i++) car[i] = (i % cols) % (BLOC + 1) === BLOC ? " " : alea();
    placerFormules();
    redessinerBase();
  }

  // Les formules réservent leur place : les cellules dessous restent vides.
  function placerFormules() {
    ctx.font = serif;
    formulesPos = FORMULES.map((f) => {
      const w = ctx.measureText(f.t).width;
      const x = Math.min(Math.max(16, f.x * W), W - w - 16), y = Math.min(f.y * H, H - 12);
      const c0 = Math.floor((x - 8) / CW), c1 = Math.ceil((x + w + 8) / CW);
      const r0 = Math.floor((y - 22) / CH), r1 = Math.ceil((y + 8) / CH);
      for (let r = Math.max(0, r0); r < Math.min(rows, r1); r++)
        for (let c = Math.max(0, c0); c < Math.min(cols, c1); c++) vide[r * cols + c] = 1;
      return { t: f.t, x, y, w };
    });
  }

  function redessinerBase() {
    bctx.clearRect(0, 0, W, H);
    bctx.font = mono; bctx.textBaseline = "middle"; bctx.fillStyle = "rgba(237, 237, 237, .05)";
    for (let i = 0; i < car.length; i++) if (!vide[i] && car[i] !== " ") cellule(bctx, i);
  }
  function cellule(c, i) { c.fillText(car[i], (i % cols) * CW + 3, Math.trunc(i / cols) * CH + CH / 2); }
  function changer(i) {
    if (vide[i] || car[i] === " ") return;
    car[i] = alea();
    const x = (i % cols) * CW, y = Math.trunc(i / cols) * CH;
    bctx.clearRect(x, y, CW, CH);
    cellule(bctx, i);
  }

  // ---------------------------------------------------------------- dessin
  const ligne = (i) => Math.trunc(i / cols);
  const muette = (i) => vide[i] || car[i] === " ";
  const centreX = (c) => c * CW + 7;
  const centreY = (l) => l * CH + CH / 2;

  // Copie une cellule de la couche pâle vers le canevas.
  function copierCellule(i) {
    const x = (i % cols) * CW, y = ligne(i) * CH;
    ctx.drawImage(base, x * dpr, y * dpr, CW * dpr, CH * dpr, x, y, CW, CH);
  }

  // Parcourt les cellules d'un carré de rayon `r` autour de (x, y).
  function autour(x, y, r, fn) {
    const cMin = Math.max(0, Math.floor((x - r) / CW)), cMax = Math.min(cols - 1, Math.ceil((x + r) / CW));
    const lMin = Math.max(0, Math.floor((y - r) / CH)), lMax = Math.min(rows - 1, Math.ceil((y + r) / CH));
    for (let l = lMin; l <= lMax; l++) {
      for (let c = cMin; c <= cMax; c++) {
        const i = l * cols + c;
        if (!muette(i)) fn(i, Math.hypot(centreX(c) - x, centreY(l) - y), c, l);
      }
    }
  }

  function dessiner(maintenant) {
    const t = (maintenant - t0) / 1000;
    const intro = reduit ? 1 : Math.min(1, t / 1.6);
    ctx.clearRect(0, 0, W, H);

    mesurer();
    cercle(t, intro);
    if (intro < 1) ouverture(t); else ctx.drawImage(base, 0, 0, W, H);
    if (!reduit && intro >= 1) vivre();
    propagerOndes(t);
    const vues = lampe();
    dessinerChaudes(vues);
    dessinerFormules(t);
  }

  // Ouverture : chaque cellule se fixe quand le balayage la dépasse.
  function ouverture(t) {
    ctx.font = mono; ctx.textBaseline = "middle";
    for (let i = 0; i < car.length; i++) {
      if (!muette(i)) ouvrirCellule(i, t);
    }
  }
  function ouvrirCellule(i, t) {
    const col = i % cols, y = centreY(ligne(i));
    const fixe = .1 + (col / cols) * 1.1 + ((i * 7919) % 97) / 97 * .3;
    if (t < fixe) {
      if (abriter(centreX(col), y)) { copierCellule(i); return; }
      ctx.fillStyle = `rgba(201, 164, 92, ${.1 + .14 * Math.min(1, (fixe - t) * 3)})`;
      ctx.fillText(alea(), col * CW + 3, y);
      return;
    }
    const age = t - fixe;
    if (age < .45) {
      ctx.globalAlpha = Math.min(1, age / .2);
      copierCellule(i);
      ctx.globalAlpha = 1;
      chaleur[i] = Math.max(chaleur[i], .9 * (1 - age / .45));
    } else {
      copierCellule(i);
    }
  }

  // Le champ vit : quelques empreintes se recalculent, très lentement.
  function vivre() {
    const n = Math.max(1, Math.trunc(car.length * .0016));
    for (let k = 0; k < n; k++) {
      const i = Math.trunc(Math.random() * car.length);
      if (muette(i)) continue;
      changer(i); chaleur[i] = Math.max(chaleur[i], .55);
    }
  }

  // Ondes des événements cryptographiques.
  const VITESSE = 760, BANDE = 70;
  function propagerOndes(t) {
    ondes = ondes.filter((o) => (t - o.t) * VITESSE < Math.hypot(W, H) + BANDE);
    for (const o of ondes) {
      const r = (t - o.t) * VITESSE;
      const r0 = Math.max(0, r - BANDE), r1 = r + BANDE;
      autour(o.x, o.y, r1, (i, d) => {
        if (d < r0 || d > r1) return;
        if (Math.abs(d - r) < 7) changer(i);
        chaleur[i] = Math.max(chaleur[i], 1 - Math.abs(d - r) / BANDE);
      });
    }
  }

  // Lampe : le pointeur révèle les chiffres. Renvoie les cellules dessinées.
  function lampe() {
    const lissage = reduit ? 1 : .18;
    ptr.x += (ptr.tx - ptr.x) * lissage;
    ptr.y += (ptr.ty - ptr.y) * lissage;
    ctx.font = mono; ctx.textBaseline = "middle";
    const vues = new Set();
    if (!ptr.actif) return vues;
    autour(ptr.x, ptr.y, LAMPE, (i, d, c, l) => {
      if (d > LAMPE || abriter(centreX(c), centreY(l))) return;
      const k = (1 - d / LAMPE) ** 2;
      const h = chaleur[i];
      ctx.fillStyle = `rgba(${mix(k, h)}, ${(.05 + .3 * k + .2 * h).toFixed(3)})`;
      cellule(ctx, i);
      vues.add(i);
    });
    return vues;
  }

  // Cellules encore chaudes (recalculées ou touchées par une onde).
  function dessinerChaudes(vues) {
    const ton = COULEURS[ondes.at(-1)?.ton] || COULEURS.laiton;
    chaudes = 0;
    for (let i = 0; i < chaleur.length; i++) {
      const h = chaleur[i];
      if (h <= .01) { chaleur[i] = 0; continue; }
      chaudes++;
      if (!vues.has(i) && !abriter(centreX(i % cols), centreY(ligne(i)))) {
        ctx.fillStyle = `rgba(${ton[0]}, ${ton[1]}, ${ton[2]}, ${(h * .32).toFixed(3)})`;
        cellule(ctx, i);
      }
      chaleur[i] = reduit ? 0 : h * .93;
    }
  }

  // Formules, révélées par la lampe.
  function dessinerFormules(t) {
    ctx.font = serif; ctx.textBaseline = "alphabetic";
    const fF = reduit ? 1 : Math.min(1, Math.max(0, (t - .9) / .8));
    const portee = LAMPE * 1.3;
    for (const f of formulesPos) {
      const d = ptr.actif ? Math.hypot(f.x + f.w / 2 - ptr.x, f.y - 6 - ptr.y) : Infinity;
      const k = d < portee ? (1 - d / portee) ** 2 : 0;
      ctx.fillStyle = `rgba(214, 190, 140, ${(fF * (.09 + .42 * k)).toFixed(3)})`;
      ctx.fillText(f.t, f.x, f.y);
    }
  }

  // Lampe chaude + chaleur de l'onde : mélange gris -> laiton.
  function mix(k, h) {
    const m = Math.min(1, k * .9 + h);
    return [Math.round(237 + (217 - 237) * m), Math.round(237 + (189 - 237) * m), Math.round(237 + (133 - 237) * m)].join(", ");
  }

  // Cercle modulaire : le point a est relié à k·a mod n. Il est centré sur le
  // bureau visible (.stage), pour que la feuille repose sur la rosace.
  let geo = null, abris = [];
  // Le texte de l'en-tête reste lisible : ni lampe ni onde derrière lui.
  function abriter(x, y) {
    for (const a of abris) if (x > a.l && x < a.r && y > a.t && y < a.b) return true;
    return false;
  }
  const LEGENDE = "a ↦ 00.00 · a  mod 144";
  function mesurer() {
    const st = [...document.querySelectorAll(".stage")].find((e) => e.offsetParent !== null);
    let g;
    if (st) {
      const r = st.getBoundingClientRect();
      g = { cx: r.left + r.width / 2, cy: r.top + r.height / 2,
            R: Math.min(r.width, r.height) * .47, lx: r.left + 20, ly: r.bottom - 18 };
    } else {
      g = { cx: W * .75, cy: H * .55, R: Math.min(W, H) * .38, lx: 16, ly: H - 18 };
    }
    abris = [...document.querySelectorAll(".view:not([hidden]) .page-head > *")].map((e) => {
      const r = e.getBoundingClientRect();
      return { l: r.left - 10, r: r.right + 10, t: r.top - 6, b: r.bottom + 6 };
    });
    const cle = [g.cx, g.cy, g.R].map(Math.round).join();
    if (geo?.cle === cle) return;
    g.cle = cle;
    geo = g;
    // la légende réserve sa place dans la grille
    vide.fill(0);
    placerFormules();
    ctx.font = mono;
    const w = ctx.measureText(LEGENDE).width;
    for (let r = Math.floor((g.ly - 16) / CH); r <= Math.floor((g.ly + 4) / CH); r++)
      for (let c = Math.floor((g.lx - 6) / CW); c <= Math.ceil((g.lx + w + 6) / CW); c++)
        if (r >= 0 && r < rows && c >= 0 && c < cols) vide[r * cols + c] = 1;
    redessinerBase();
  }

  function cercle(t, intro) {
    if (!geo) return;
    const n = 144, { cx, cy, R } = geo;
    const k = reduit ? 7 : 2 + ((t * .045) % 58);
    const rot = reduit ? 0 : t * .012;
    const tracees = Math.floor(n * intro);

    ctx.lineWidth = 1;
    ctx.strokeStyle = "rgba(201, 164, 92, .26)";
    ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.stroke();
    ctx.strokeStyle = "rgba(201, 164, 92, .06)";
    ctx.beginPath(); ctx.arc(cx, cy, R * 1.04, 0, Math.PI * 2); ctx.stroke();

    const pt = (a) => {
      const ang = (a / n) * Math.PI * 2 - Math.PI / 2 + rot;
      return [cx + Math.cos(ang) * R, cy + Math.sin(ang) * R];
    };
    ctx.strokeStyle = "rgba(201, 164, 92, .17)";
    ctx.beginPath();
    for (let a = 0; a < tracees; a++) {
      const [x0, y0] = pt(a), [x1, y1] = pt((a * k) % n);
      ctx.moveTo(x0, y0); ctx.lineTo(x1, y1);
    }
    ctx.stroke();

    // graduations
    ctx.strokeStyle = "rgba(201, 164, 92, .38)";
    ctx.beginPath();
    for (let a = 0; a < n; a += 4) {
      const ang = (a / n) * Math.PI * 2 - Math.PI / 2 + rot;
      const l = a % 12 === 0 ? 9 : 4;
      ctx.moveTo(cx + Math.cos(ang) * R, cy + Math.sin(ang) * R);
      ctx.lineTo(cx + Math.cos(ang) * (R + l), cy + Math.sin(ang) * (R + l));
    }
    ctx.stroke();

    // légende : la vraie opération tracée
    ctx.font = mono; ctx.textBaseline = "alphabetic";
    ctx.fillStyle = `rgba(201, 164, 92, ${(.45 * intro).toFixed(3)})`;
    ctx.fillText(`a ↦ ${k.toFixed(2).padStart(5, "0")} · a  mod ${n}`, geo.lx, geo.ly);
  }

  // ---------------------------------------------------------------- boucle
  let rafId = 0;
  function boucle(m) {
    rafId = 0;
    if (document.hidden) return;
    if (m - dernier >= 32) { dernier = m; dessiner(m); }
    if (!reduit || chaudes || Math.abs(ptr.tx - ptr.x) > .5) demander();
  }
  function demander() { if (!rafId) rafId = requestAnimationFrame(boucle); }

  addEventListener("pointermove", (e) => {
    if (e.pointerType === "touch") return;
    ptr.tx = e.clientX; ptr.ty = e.clientY;
    if (!ptr.actif) { ptr.x = ptr.tx; ptr.y = ptr.ty; ptr.actif = true; }
    if (reduit) demander();
  }, { passive: true });
  document.documentElement.addEventListener("pointerleave", () => { ptr.actif = false; if (reduit) demander(); });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) demander(); });
  // Changement d'étape ou défilement : le bureau a pu bouger.
  addEventListener("scroll", demander, { passive: true });
  addEventListener("click", () => requestAnimationFrame(demander));

  addEventListener("chiffre:onde", (e) => {
    if (reduit) return;
    const d = e.detail || {};
    ondes.push({ x: d.x ?? W / 2, y: d.y ?? H / 2, ton: d.ton || "laiton",
                 t: (performance.now() - t0) / 1000 });
    demander();
  });

  let attente;
  addEventListener("resize", () => {
    clearTimeout(attente);
    attente = setTimeout(() => { taille(); demander(); }, 120);
  });

  // Les polices doivent être prêtes pour mesurer les formules.
  const demarrer = () => { taille(); t0 = performance.now(); demander(); };
  if ("fonts" in document) document.fonts.ready.then(demarrer, demarrer);
  else demarrer();
})();
