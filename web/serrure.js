/* Scène « déverrouillage » : vue en coupe d'une serrure à goupilles.
   La clé entre, ses encoches soulèvent les goupilles ; chaque encoche est taillée
   d'après un chiffre de l'empreinte SHA-256 de la clé, si bien que seule cette clé
   amène toutes les goupilles sur la ligne de cisaillement. Le rotor tourne alors,
   la came tire le pêne : la clé devient la clé active.

   sceneSerrure(cle) -> Promise résolue à la fermeture de la scène. */
(() => {
  const NS = "http://www.w3.org/2000/svg";
  const PX = [490, 550, 610, 670, 730];      // axes des goupilles
  const CISAILLE = 200;                        // haut du rotor
  const AXE = 246;                             // axe du rotor
  const REPOS = 262;                           // pointe d'une goupille sans clé
  const DEPART = -360;                         // décalage de la clé au départ
  const DRIVER = 36;                           // longueur des goupilles hautes
  const T = { entree: 500, butee: 2450, fixe: 2620, rot: 2900, clic: 3600, fin: 5200 };

  const esc = (t) => String(t ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const lisse = (p) => (p <= 0 ? 0 : p >= 1 ? 1 : p * p * (3 - 2 * p));
  const sortie = (p) => 1 - Math.pow(1 - Math.min(1, Math.max(0, p)), 3);
  const entre = (p) => { p = Math.min(1, Math.max(0, p)); return p < .5 ? 4 * p * p * p : 1 - Math.pow(-2 * p + 2, 3) / 2; };

  function geometrie(hex) {
    const chiffres = PX.map((_, i) => parseInt(hex[i] || "0", 16));
    const Y = chiffres.map((d) => 222 + d * 2.1);          // fond de chaque encoche
    const haut = (x) => {                                  // dessus de la lame en x (clé en place)
      if (x < 398 || x > 756) return null;
      let y = 214;
      for (let i = 0; i < 5; i++) y = Math.max(y, Y[i] - 1.35 * Math.max(0, Math.abs(x - PX[i]) - 6));
      if (x > 736) y = Math.max(y, 214 + (x - 736) * 2.9);
      return Math.min(y, 272);
    };
    let d = "M398 284 L398 214";
    for (let x = 398; x <= 756; x += 2) d += ` L${x} ${haut(x).toFixed(1)}`;
    d += " L756 284 Z";
    return { chiffres, Y, haut, lame: d };
  }

  function ressort(y0, y1) {
    const n = 7, h = (y1 - y0) / n;
    let d = `M0 ${y0}`;
    for (let i = 0; i < n; i++) d += ` L${i % 2 ? -8 : 8} ${(y0 + h * (i + .5)).toFixed(1)}`;
    return d + ` L0 ${y1}`;
  }

  function dessiner(c, g) {
    const metal = c.privee ? "laiton" : "acier";
    const chambres = PX.map((x) => `<rect x="${x - 13}" y="96" width="26" height="118" rx="3" class="sc-chambre"/>`).join("");
    const etiquettes = PX.map((x, i) => `<text x="${x}" y="62" class="sc-chiffre" data-i="${i}">${g.chiffres[i].toString(16).toUpperCase()}</text>`).join("");
    const pins = PX.map((x, i) => `
      <g class="sc-pile" data-i="${i}">
        <path class="sc-ressort" transform="translate(${x} 0)" d=""/>
        <rect class="sc-driver" x="${x - 9}" width="18" height="${DRIVER}" rx="3" fill="url(#acier-h)" stroke="#1b1e22" stroke-width="1.2"/>
      </g>`).join("");
    const keypins = PX.map((x, i) => {
      const L = g.Y[i] - CISAILLE;
      return `<path class="sc-keypin" data-i="${i}" d="M${x - 9} 0 h18 v${L - 7} l-9 7 l-9 -7 Z" fill="url(#laiton-h)" stroke="#2a1c05" stroke-width="1.2"/>`;
    }).join("");

    return `<svg class="sc-svg" viewBox="-280 0 1290 430" role="img" aria-label="Serrure à goupilles en coupe">
      <defs>
        <linearGradient id="sc-rotor" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stop-color="#d8b46a"/><stop offset=".5" stop-color="#9c7431"/><stop offset="1" stop-color="#5a3f12"/>
        </linearGradient>
        <radialGradient id="sc-lum"><stop offset="0" stop-color="#ffe7ae" stop-opacity=".95"/><stop offset=".4" stop-color="#e0a93b" stop-opacity=".35"/><stop offset="1" stop-color="#e0a93b" stop-opacity="0"/></radialGradient>
        <pattern id="sc-hachures" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <rect width="7" height="7" fill="#7d5a20"/><line x1="0" y1="0" x2="0" y2="7" stroke="#5a3f12" stroke-width="2"/>
        </pattern>
      </defs>
      ${etiquettes}
      <rect class="sc-pene" x="860" y="230" width="130" height="34" rx="4" fill="url(#acier-h)"/>
      <rect x="420" y="80" width="470" height="240" rx="20" fill="url(#laiton-h)" filter="url(#patine)"/>
      <rect x="432" y="92" width="446" height="216" rx="12" fill="url(#sc-hachures)" opacity=".55"/>
      ${chambres}
      <g class="sc-piles">${pins}</g>
      <rect x="420" y="${CISAILLE}" width="364" height="92" fill="url(#sc-rotor)"/>
      <g class="sc-rotor">
        <rect x="420" y="212" width="364" height="74" fill="#140d04" opacity=".85"/>
        ${PX.map((x) => `<rect x="${x - 13}" y="${CISAILLE}" width="26" height="12" fill="#140d04" opacity=".85"/>`).join("")}
        <g class="sc-keypins">${keypins}</g>
        <g class="sc-cle">
          <g transform="translate(70 116) scale(1.3)">
            <g fill="none" stroke="url(#${metal}-h)" stroke-width="10" filter="url(#patine)">
              <path d="M0,30 C-40,0 -40,-35 -20,-40 C-8,-43 0,-35 0,-25 C0,-35 8,-43 20,-40 C40,-35 40,0 0,30 Z" transform="translate(95 100) rotate(-90) scale(1.6)" stroke-width="6.2" stroke-linejoin="round"/>
              <circle cx="30" cy="100" r="16"/><circle cx="90" cy="100" r="17"/>
            </g>
          </g>
          <rect x="250" y="236" width="140" height="20" rx="10" fill="url(#${metal}-h)" filter="url(#patine)"/>
          <rect x="300" y="226" width="14" height="40" rx="5" fill="url(#${metal}-h)"/>
          <rect x="324" y="226" width="14" height="40" rx="5" fill="url(#${metal}-h)"/>
          <rect x="382" y="206" width="16" height="82" rx="4" fill="url(#${metal}-h)"/>
          <path d="${g.lame}" fill="url(#${metal}-h)" filter="url(#patine)"/>
          <text x="560" y="266" class="sc-gravure">${esc((c.cert?.titulaire || "CLÉ").toUpperCase().slice(0, 22))}</text>
        </g>
      </g>
      <rect x="404" y="150" width="16" height="190" rx="5" fill="url(#laiton-h)" filter="url(#patine)"/>
      <line class="sc-cisaille" x1="420" y1="${CISAILLE}" x2="784" y2="${CISAILLE}"/>
      <g class="sc-came" transform="translate(834 ${AXE})">
        <circle r="30" fill="url(#laiton-h)" filter="url(#patine)"/>
        <rect x="-8" y="0" width="16" height="48" rx="6" fill="url(#laiton-h)"/>
        <circle r="7" fill="#2b1d06"/>
      </g>
      <circle class="sc-halo" cx="420" cy="${AXE}" r="70" fill="url(#sc-lum)"/>
      <circle class="sc-anneau" cx="834" cy="${AXE}" r="24"/>
    </svg>`;
  }

  window.sceneSerrure = function sceneSerrure(c) {
    return new Promise((fini) => {
      const hex = ((c.cert?.empreinte_sha256 || c.empreinte || "").toLowerCase().replace(/[^0-9a-f]/g, "") || "0").padEnd(8, "0");
      const g = geometrie(hex);
      const nom = c.cert?.titulaire || (c.privee ? "Clé sans certificat" : "Clé publique");
      const retour = document.activeElement;

      const fond = document.createElement("div");
      fond.className = "scene-serrure";
      fond.setAttribute("role", "dialog");
      fond.setAttribute("aria-modal", "true");
      fond.setAttribute("aria-label", `Déverrouillage avec la clé de ${nom}`);
      fond.innerHTML = `
        <div class="sc-panneau">
          <header class="sc-tete">
            <div>
              <p class="sc-sur">Déverrouillage</p>
              <h2 class="sc-titre">${esc(nom)}</h2>
            </div>
            <button type="button" class="btn btn-secondary btn-sm sc-passer">Passer</button>
          </header>
          ${dessiner(c, g)}
          <ol class="sc-etapes">
            <li data-e="0">Insertion</li><li data-e="1">Goupilles alignées</li><li data-e="2">Rotation</li><li data-e="3">Déverrouillée</li>
          </ol>
          <p class="sc-legende">Chaque goupille correspond à un chiffre de l'empreinte SHA-256 de la clé
            (<span class="mono">${hex.slice(0, 5).toUpperCase().split("").join(" ")}</span>) : seule cette clé les amène toutes sur la ligne d'ouverture.</p>
        </div>`;
      document.body.append(fond);

      const $ = (s) => fond.querySelector(s);
      const cle = $(".sc-cle"), rotor = $(".sc-rotor"), came = $(".sc-came"), pene = $(".sc-pene");
      const keypins = [...fond.querySelectorAll(".sc-keypin")];
      const drivers = [...fond.querySelectorAll(".sc-driver")];
      const ressorts = [...fond.querySelectorAll(".sc-ressort")];
      const chiffres = [...fond.querySelectorAll(".sc-chiffre")];
      const etapes = [...fond.querySelectorAll(".sc-etapes li")];
      const L = g.Y.map((y) => y - CISAILLE);

      let t0 = 0, raf = 0, clic = false, ferme = false;
      const decalage = (t) => {
        if (t < T.entree) return DEPART + Math.sin(t / 140) * 1.2;
        if (t < T.butee) {
          const p = (t - T.entree) / (T.butee - T.entree);
          // avance régulière, avec de petits à-coups quand une goupille résiste
          return DEPART + (4 - DEPART) * entre(p) - Math.max(0, Math.sin(p * Math.PI * 10)) * 1.4 * (1 - p);
        }
        return 4 * (1 - sortie((t - T.butee) / (T.fixe - T.butee)));
      };

      const etape = (n) => etapes.forEach((li, i) => { li.classList.toggle("is-faite", i < n); li.classList.toggle("is-en-cours", i === n); });

      const image = (t) => {
        const dx = decalage(t);
        cle.setAttribute("transform", `translate(${dx.toFixed(2)} 0)`);
        PX.forEach((x, i) => {
          const h = g.haut(x - dx);
          const pointe = h == null ? REPOS : Math.min(REPOS, h);
          const hautKey = pointe - L[i];
          keypins[i].setAttribute("transform", `translate(0 ${hautKey.toFixed(2)})`);
          const yDriver = hautKey - DRIVER;
          drivers[i].setAttribute("y", yDriver.toFixed(2));
          ressorts[i].setAttribute("d", ressort(98, yDriver));
          const aligne = t >= T.butee + 60 + i * 80 && Math.abs(hautKey - CISAILLE) < .6;
          chiffres[i].classList.toggle("is-aligne", aligne);
        });
        fond.classList.toggle("is-aligne", t >= T.butee + 60 + 5 * 80);

        const pr = lisse((t - T.rot) / (T.clic - T.rot));
        const s = 1 - .84 * pr;
        rotor.setAttribute("transform", `translate(0 ${AXE}) scale(1 ${s.toFixed(3)}) translate(0 ${-AXE})`);
        came.setAttribute("transform", `translate(834 ${AXE}) rotate(${(-90 * pr).toFixed(2)})`);
        pene.setAttribute("transform", `translate(${(-112 * lisse((t - T.rot - 250) / (T.clic - T.rot - 250))).toFixed(2)} 0)`);

        if (t >= T.clic && !clic) {
          clic = true;
          fond.classList.add("is-ouvert");
          $(".sc-sur").textContent = "Déverrouillée";
        }
        etape(t < T.butee ? 0 : t < T.rot ? 1 : t < T.clic ? 2 : 4);
      };

      const fermer = () => {
        if (ferme) return;
        ferme = true;
        cancelAnimationFrame(raf);
        image(T.fin);
        fond.classList.add("is-sortie");
        document.removeEventListener("keydown", clavier, true);
        setTimeout(() => { fond.remove(); retour?.focus?.({ preventScroll: true }); fini(); }, 380);
      };
      const clavier = (e) => {
        if (e.key === "Escape") { e.preventDefault(); fermer(); }
        else if (e.key === "Tab") { e.preventDefault(); $(".sc-passer").focus(); }
      };
      document.addEventListener("keydown", clavier, true);
      $(".sc-passer").addEventListener("click", fermer);
      fond.addEventListener("click", (e) => { if (e.target === fond) fermer(); });

      const boucle = (now) => {
        if (!t0) t0 = now;
        const t = now - t0;
        image(t);
        if (t >= T.fin) fermer(); else raf = requestAnimationFrame(boucle);
      };
      image(0);
      requestAnimationFrame(() => { fond.classList.add("is-ouverte"); $(".sc-passer").focus({ preventScroll: true }); raf = requestAnimationFrame(boucle); });
    });
  };
})();
