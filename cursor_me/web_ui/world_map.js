/* Offline high-craft SVG World Traffic Map driven by actual live PC activity.
 * - Real direction: outbound flows hub -> server; inbound flows server -> hub.
 * - Real speed: dot velocity responds to live download+upload KB/s.
 * - Real firewall/divert: blocked routes render dashed crimson stopping at a shield marker.
 * - Real lockdown: draws a protective shield ring around your origin hub.
 * - Click any destination node to jump straight to `traffic` filtered to that country.
 */
(function () {
  const W = 860;
  const H = 275;

  // Higher-detail simplified offline continent silhouettes (lon -180..180, lat 82..-56)
  const CONTINENTS = [
    // North America + Central America
    "M24,38 L52,24 L94,18 L142,20 L176,30 L198,24 L224,34 L240,48 L224,58 L206,56 L196,68 L220,76 L212,86 L196,94 L204,104 L190,118 L174,116 L168,128 L182,136 L190,148 L176,154 L158,144 L144,132 L126,120 L108,108 L92,98 L76,84 L62,72 L44,64 L26,56 Z",
    // Cuba / Caribbean
    "M198,126 L216,126 L218,131 L200,131 Z",
    // Greenland
    "M264,14 L318,10 L346,24 L336,42 L310,50 L278,48 L258,34 Z",
    // South America
    "M190,148 L218,142 L248,150 L274,166 L292,184 L286,204 L266,222 L248,238 L234,256 L220,256 L212,238 L208,214 L198,194 L184,174 Z",
    // Europe
    "M392,38 L412,26 L442,22 L470,26 L488,36 L480,50 L492,60 L486,74 L466,80 L446,84 L434,94 L424,84 L406,86 L396,94 L388,88 L394,74 L384,64 L390,48 Z",
    // UK + Ireland
    "M378,56 L388,54 L390,68 L380,72 Z",
    "M368,62 L374,62 L374,68 L368,68 Z",
    // Iceland
    "M352,32 L368,30 L370,38 L354,40 Z",
    // Africa
    "M388,104 L418,96 L450,100 L476,108 L496,124 L512,136 L520,152 L506,174 L494,198 L476,220 L458,236 L444,232 L434,206 L422,184 L406,172 L386,162 L374,142 L378,120 Z",
    // Madagascar
    "M524,198 L532,196 L532,216 L524,220 Z",
    // Asia (with India peninsula & Arabian peninsula clearly defined)
    "M488,30 L536,18 L602,16 L678,20 L748,28 L792,42 L774,56 L752,68 L742,84 L734,102 L722,118 L704,132 L688,142 L670,136 L656,148 L644,142 L630,132 L614,152 L602,140 L586,128 L568,124 L554,144 L540,138 L526,118 L512,126 L496,118 L484,104 L478,86 L488,68 L482,48 Z",
    // Sri Lanka
    "M616,158 L620,156 L622,164 L616,164 Z",
    // Japan
    "M758,76 L768,70 L774,82 L764,96 L756,92 Z",
    // Philippines / Indonesia
    "M726,126 L734,126 L736,144 L728,144 Z",
    "M674,162 L704,166 L724,172 L714,178 L678,170 Z",
    "M734,166 L756,168 L758,176 L736,174 Z",
    // Australia
    "M704,190 L744,186 L776,198 L788,218 L774,238 L744,244 L718,236 L700,222 L696,204 Z",
    // New Zealand
    "M804,232 L814,224 L818,242 L808,250 Z",
  ];

  function proj(lat, lon) {
    const x = ((Number(lon) + 180) / 360) * W;
    const clampedLat = Math.max(-56, Math.min(82, Number(lat)));
    const y = ((82 - clampedLat) / 138) * H;
    return [x, y];
  }

  function arcColor(a) {
    if (a.is_blocked || a.state_key === "danger") return "#fb7185";
    if (a.state_key === "warn") return "#f5c518";
    return "#34d399";
  }

  function esc(v) {
    return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  let built = false;
  let tooltipEl = null;

  function ensureBase(container) {
    if (built) return;
    container.innerHTML = `
      <div class="wmap-wrap">
        <svg id="wmapSvg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet" class="wmap-svg">
          <defs>
            <filter id="glowOk" x="-50%" y="-50%" width="200%" height="200%">
              <feGaussianBlur stdDeviation="2.2" result="b" />
              <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
            </filter>
            <filter id="glowBad" x="-50%" y="-50%" width="200%" height="200%">
              <feGaussianBlur stdDeviation="3.4" result="b" />
              <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
            </filter>
          </defs>
          <g id="wmapGrid"></g>
          <g id="wmapLand"></g>
          <g id="wmapArcs"></g>
          <g id="wmapNodes"></g>
          <g id="wmapLabels"></g>
        </svg>
        <div id="wmapTip" class="wmap-tip hidden"></div>
      </div>`;
    const grid = container.querySelector("#wmapGrid");
    let glines = "";
    for (let lon = -150; lon <= 150; lon += 30) {
      const [x] = proj(0, lon);
      glines += `<line x1="${x.toFixed(1)}" y1="0" x2="${x.toFixed(1)}" y2="${H}" class="wmap-grid-line" />`;
    }
    for (let lat = -30; lat <= 60; lat += 30) {
      const [, y] = proj(lat, 0);
      glines += `<line x1="0" y1="${y.toFixed(1)}" x2="${W}" y2="${y.toFixed(1)}" class="wmap-grid-line" />`;
    }
    grid.innerHTML = glines;
    container.querySelector("#wmapLand").innerHTML = CONTINENTS.map((d) => `<path d="${d}" class="wmap-land" />`).join("");
    tooltipEl = container.querySelector("#wmapTip");
    built = true;
  }

  function showTip(ev, html) {
    if (!tooltipEl) return;
    const wrap = tooltipEl.parentElement.getBoundingClientRect();
    tooltipEl.innerHTML = html;
    tooltipEl.classList.remove("hidden");
    const tw = tooltipEl.offsetWidth || 200;
    const th = tooltipEl.offsetHeight || 56;
    let lx = ev.clientX - wrap.left + 12;
    let ly = ev.clientY - wrap.top - th - 8;
    if (lx + tw + 8 > wrap.width) lx = ev.clientX - wrap.left - tw - 12;
    if (ly < 6) ly = ev.clientY - wrap.top + 14;
    tooltipEl.style.left = `${Math.max(6, lx)}px`;
    tooltipEl.style.top = `${Math.max(6, ly)}px`;
  }

  function hideTip() {
    if (tooltipEl) tooltipEl.classList.add("hidden");
  }

  window.renderWorldTrafficMap = function (container, home, arcs, stats, onSelectCountry) {
    if (!container) return;
    ensureBase(container);
    const arcsG = container.querySelector("#wmapArcs");
    const nodesG = container.querySelector("#wmapNodes");
    const labelsG = container.querySelector("#wmapLabels");

    const hLat = home?.lat ?? 20.59;
    const hLon = home?.lon ?? 78.96;
    const [hx, hy] = proj(hLat, hLon);
    const list = Array.isArray(arcs) ? arcs : [];
    const totalKbps = Number(stats?.total_kbps || 0);
    const locked = Boolean(stats?.lockdown);

    // Live traffic velocity: higher KB/s => faster traveling packets
    const speedBoost = Math.min(2.0, Math.log10(totalKbps + 10) * 0.48);

    arcsG.innerHTML = list.map((a, idx) => {
      const [tx, ty] = proj(a.lat, a.lon);
      const dist = Math.hypot(tx - hx, ty - hy);
      const mx = (hx + tx) / 2;
      const my = (hy + ty) / 2 - Math.min(76, Math.max(18, dist * 0.25));
      const col = arcColor(a);
      const sw = Math.min(2.8, 1.0 + Math.log2((a.links || 1) + 1) * 0.55);
      const isIn = a.direction === "INBOUND";
      const dash = (a.is_blocked || a.is_sim) ? `stroke-dasharray="4 4"` : "";

      if (a.is_blocked) {
        // Blocked / sinkholed: stop halfway with a tiny shield X marker!
        const bx = 0.25 * hx + 0.5 * mx + 0.25 * tx;
        const by = 0.25 * hy + 0.5 * my + 0.25 * ty;
        const stubD = `M${tx.toFixed(1)},${ty.toFixed(1)} Q${((tx + bx) / 2).toFixed(1)},${((ty + by) / 2 - 8).toFixed(1)} ${bx.toFixed(1)},${by.toFixed(1)}`;
        return `
          <path d="${stubD}" fill="none" stroke="${col}" stroke-width="${sw.toFixed(2)}" stroke-opacity="0.7" stroke-dasharray="3 3" />
          <g transform="translate(${bx.toFixed(1)},${by.toFixed(1)})">
            <circle r="5.5" fill="#16070a" stroke="${col}" stroke-width="1.3" />
            <line x1="-2.2" y1="-2.2" x2="2.2" y2="2.2" stroke="${col}" stroke-width="1.3" />
            <line x1="2.2" y1="-2.2" x2="-2.2" y2="2.2" stroke="${col}" stroke-width="1.3" />
          </g>`;
      }

      // Direction-aware Bezier: outbound flows hub->server, inbound flows server->hub!
      const pathD = isIn
        ? `M${tx.toFixed(1)},${ty.toFixed(1)} Q${mx.toFixed(1)},${my.toFixed(1)} ${hx.toFixed(1)},${hy.toFixed(1)}`
        : `M${hx.toFixed(1)},${hy.toFixed(1)} Q${mx.toFixed(1)},${my.toFixed(1)} ${tx.toFixed(1)},${ty.toFixed(1)}`;
      const dur = Math.max(1.1, 3.8 - speedBoost - Math.min(0.9, (a.links || 1) * 0.12)).toFixed(2);
      const glow = a.state_key === "danger" ? "glowBad" : "glowOk";
      return `
        <path d="${pathD}" fill="none" stroke="${col}" stroke-width="${sw.toFixed(2)}"
              stroke-opacity="${a.state_key === "danger" ? "0.82" : "0.42"}" ${dash} />
        <circle r="${a.state_key === "danger" ? 2.8 : 2.0}" fill="${col}" filter="url(#${glow})">
          <animateMotion dur="${dur}s" repeatCount="indefinite" path="${pathD}" begin="-${(idx * 0.31).toFixed(2)}s" />
        </circle>`;
    }).join("");

    // Origin hub (with live LOCKDOWN shield ring when firewall lockdown is ON!)
    let nodesHtml = `
      <g class="wmap-home">
        ${locked ? `<circle cx="${hx.toFixed(1)}" cy="${hy.toFixed(1)}" r="15" fill="rgba(251,113,133,0.08)" stroke="#fb7185" stroke-width="1.2" stroke-dasharray="4 3" />` : ""}
        <circle cx="${hx.toFixed(1)}" cy="${hy.toFixed(1)}" r="8" fill="none" stroke="${locked ? "#fb7185" : "#93c5fd"}" stroke-opacity="0.45">
          <animate attributeName="r" values="5;14;5" dur="2.4s" repeatCount="indefinite" />
          <animate attributeName="stroke-opacity" values="0.7;0;0.7" dur="2.4s" repeatCount="indefinite" />
        </circle>
        <circle cx="${hx.toFixed(1)}" cy="${hy.toFixed(1)}" r="3.9" fill="${locked ? "#fb7185" : "#93c5fd"}" filter="url(#glowOk)" />
      </g>`;

    // Active destination nodes
    const placedLabels = [];
    let labelsHtml = `<text x="${(hx + 7).toFixed(1)}" y="${(hy + 12).toFixed(1)}" class="wmap-lbl-home">${esc(locked ? "you [sealed]" : `you · ${home?.cc || "PC"}`)}</text>`;
    placedLabels.push([hx, hy + 8]);

    list.forEach((a, idx) => {
      const [tx, ty] = proj(a.lat, a.lon);
      const col = arcColor(a);
      const r = Math.min(6.4, 2.8 + Math.log2((a.links || 1) + 1) * 1.0);
      nodesHtml += `
        <g class="wmap-node" data-idx="${idx}" style="cursor:pointer;">
          <circle cx="${tx.toFixed(1)}" cy="${ty.toFixed(1)}" r="${(r + 4.5).toFixed(1)}" fill="${col}" fill-opacity="0.16" />
          <circle cx="${tx.toFixed(1)}" cy="${ty.toFixed(1)}" r="${r.toFixed(1)}" fill="${col}" filter="url(#${a.state_key === "danger" ? "glowBad" : "glowOk"})" />
        </g>`;

      // Smart non-overlapping labels for top hubs or danger/sim nodes
      const showLbl = idx < 7 || a.state_key === "danger" || a.is_sim;
      if (showLbl) {
        const lx = tx + (tx > W - 75 ? -52 : 7);
        const ly = ty + 3;
        const collides = placedLabels.some(([px, py]) => Math.abs(px - lx) < 48 && Math.abs(py - ly) < 12);
        if (!collides) {
          placedLabels.push([lx, ly]);
          const txt = a.is_sim ? "SIM" : `${a.cc} ${a.links}`;
          labelsHtml += `<text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" class="wmap-lbl" style="fill:${col};">${esc(txt)}</text>`;
        }
      }
    });

    nodesG.innerHTML = nodesHtml;
    labelsG.innerHTML = labelsHtml;

    const homeEl = nodesG.querySelector(".wmap-home");
    if (homeEl) {
      homeEl.addEventListener("mousemove", (ev) => {
        showTip(
          ev,
          `<div class="wt-head" style="color:${locked ? "#fb7185" : "#93c5fd"};">you · ${esc(home?.city || "local")} (${esc(home?.cc || "PC")})${locked ? " · LOCKDOWN" : ""}</div>`
          + `<div class="wt-sub">${esc(home?.isp || "origin hub")} · out ${stats?.outbound || 0} / in ${stats?.inbound || 0} · blk ${stats?.blocked || 0}</div>`
        );
      });
      homeEl.addEventListener("mouseleave", hideTip);
    }

    nodesG.querySelectorAll(".wmap-node").forEach((el) => {
      const a = list[Number(el.dataset.idx)];
      if (!a) return;
      el.addEventListener("mousemove", (ev) => {
        const col = arcColor(a);
        const ports = (a.ports || []).length ? `:${a.ports.join(",")}` : "";
        const dirTag = a.is_blocked ? "BLOCKED" : (a.direction === "INBOUND" ? "IN -> YOU" : "YOU -> OUT");
        showTip(
          ev,
          `<div class="wt-head" style="color:${col};">${esc(a.city || a.country)} · ${esc(a.cc)} · ${dirTag}</div>`
          + `<div class="wt-main">${esc((a.apps || []).join(", "))} → ${esc(a.host || a.sample_ip)}${esc(ports)}</div>`
          + `<div class="wt-sub">${esc((a.orgs || []).join(" · ") || a.sample_ip)} · ${a.links} link${a.links === 1 ? "" : "s"} (click to filter)</div>`
        );
      });
      el.addEventListener("mouseleave", hideTip);
      el.addEventListener("click", () => {
        if (typeof onSelectCountry === "function" && a.cc && !a.is_sim) {
          onSelectCountry(a.cc);
        }
      });
    });
  };
})();
