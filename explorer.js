// The Gaia DR4 explorer: the window's page (app.js) as a website,
// eartigau.github.io/gaia-dr4-explorer (gaia_gui/website.py, explorer.py).
//
// Reading needs the password only: every file of the site is gzipped, then
// encrypted (AES-GCM, key from the password by PBKDF2-SHA256: d/salt.json),
// under the first 32 hexadecimal characters of the HMAC of its name. This
// script asks the password, then loads app.js, whose calls to the window's
// server (api()) it answers: from the published files, and from the index
// for the list, the survey search, the HR diagram and the neighbours (the
// server's SQL, index.py, done here).
//
// Changing anything needs GitHub: a change is an issue of the private
// repository eartigau/gaia-gui (label 'explorer') opened with the person's
// own token, which GitHub signs with their name; the window's server
// carries it out and the site is published again (explorer.py). Until
// then the page shows it pending (favourites, screams and surveys at once,
// the rest as a job).
"use strict";
(() => {
  const KEY_STORE = "gaia_explorer_key_v1";
  const GH_STORE = "gaia_explorer_github_v1";
  const PENDING_STORE = "gaia_explorer_pending_v1";
  const BASE = location.pathname.replace(/[^/]*$/, "");          // /gaia-dr4-explorer/
  const PARENT = BASE.replace(/[^/]+\/$/, "");                       // /
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

  let KEY = null, MAC = null;
  let META = null, IDX = null, N = 0, RECORDS = null;
  let GH = null;
  let PENDING = [];
  const OV = { fav: new Map(), scream: new Map(), surveys: new Map(), version: 0 };
  const LOG = { lines: [], n: 0, seenPublished: 0 };
  const NAMES = new Map();
  const BUNDLES = new Map();
  const SURVEYS = new Map();
  const ORDER = new Map();

  // ── the key ────────────────────────────────────────────────────────────
  const b64 = (bytes) => btoa(String.fromCharCode(...bytes));
  const unb64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  async function rawKey(password) {
    const info = await (await fetch(BASE + "d/salt.json", { cache: "no-cache" })).json();
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt: unb64(info.salt), iterations: info.rounds, hash: "SHA-256" }, base, 256));
  }
  async function setKey(raw) {
    KEY = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
    MAC = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    NAMES.clear();
  }
  async function opaque(name) {
    if (!NAMES.has(name)) {
      const mac = new Uint8Array(await crypto.subtle.sign("HMAC", MAC, new TextEncoder().encode(name)));
      NAMES.set(name, Array.from(mac.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join(""));
    }
    return NAMES.get(name);
  }
  // where a file is: a target's (t/<folder>) in the repository its name
  //   gives, the others in the page's own (website.Sealer.place)
  async function place(name) {
    const h = await opaque(name);
    const repos = (META && META.repos) || [];
    let dir = BASE;
    if (name.startsWith("t/") && repos.length > 1) dir = `${PARENT}${repos[1 + parseInt(h.slice(0, 4), 16) % (repos.length - 1)]}/`;
    return `${dir}d/${h.slice(0, 2)}/${h}.bin`;
  }
  async function load(name) {
    const answer = await fetch(await place(name), { cache: "no-cache" });
    if (answer.status === 404) return null;
    if (!answer.ok) throw new Error(`${name}: HTTP ${answer.status}`);
    const all = new Uint8Array(await answer.arrayBuffer());
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: all.slice(0, 12) }, KEY, all.slice(12));
    const stream = new Blob([plain]).stream().pipeThrough(new DecompressionStream("gzip"));
    return JSON.parse(await new Response(stream).text());
  }

  // ── the index (index.py's queries, here) ───────────────────────────────
  const C = () => IDX.columns;
  const SCHEMES = ["apero", "simbad", "catalogue", "folder"];
  const GROUPS = ["♥ favourites", "😱 screams", "", "waiting for data"];
  const BY = new Map();
  let SEARCH = null;
  const NATURAL = {};
  function searchable(names) {
    const out = [];
    for (const n of names) {
      const k = String(n == null ? "" : n).toLowerCase().replace(/[\s_]+/g, "");
      if (!k) continue;
      out.push(k);
      if ((k.startsWith("gj") || k.startsWith("gl")) && /\d/.test(k[2] || "")) out.push((k.startsWith("gj") ? "gl" : "gj") + k.slice(2));
    }
    return [...new Set(out)].join(" ");
  }
  const natural = (t) => String(t == null ? "" : t).toLowerCase().replace(/\d+/g, (m) => m.padStart(9, "0"));
  function setIndex(idx) {
    IDX = idx; N = idx.n;
    BY.clear();
    C().folder.forEach((f, i) => BY.set(f, i));
    SEARCH = C().folder.map((f, i) => searchable([C().name[i], f, ...SCHEMES.map((s) => C()["n_" + s][i])]));
    for (const s of SCHEMES) delete NATURAL[s];
    ORDER.clear();
  }
  function nat(scheme, i) {
    if (!NATURAL[scheme]) NATURAL[scheme] = C()["n_" + scheme].map((n, k) => natural(n || C().name[k]));
    return NATURAL[scheme][i];
  }
  const fav = (i) => (OV.fav.has(C().folder[i]) ? OV.fav.get(C().folder[i]) : !!C().favorite[i]);
  const scr = (i) => (OV.scream.has(C().folder[i]) ? OV.scream.get(C().folder[i]) : !!C().scream[i]);
  const grp = (i) => (fav(i) ? 0 : scr(i) ? 1 : C().has_epochs[i] ? 2 : 3);
  function log10Fap(dchi2, n) {
    const x = Math.max(+dchi2, 0);
    const logp = -x / 2 + Math.log1p(x / 2);
    n = Math.max(+n, 1);
    if (logp < -25) return -(Math.log(n) + logp) / Math.LN10;
    const p = Math.exp(logp);
    const fap = -Math.expm1(n * Math.log1p(-Math.min(p, 1 - 1e-16)));
    return -Math.log10(Math.max(fap, 1e-300));
  }
  function peakBelow(rec, pmax) {
    if (!rec || !rec.period || !rec.period.length) return [null, null];
    const P = rec.period, D = rec.dchi2;
    let k = P.length - 1;
    if (pmax != null) {
      let lo = 0, hi = P.length;
      while (lo < hi) { const m = (lo + hi) >> 1; if (P[m] <= pmax) lo = m + 1; else hi = m; }
      k = lo - 1;
      if (k < 0) return [null, null];
    }
    let top = pmax != null ? pmax : 2 * rec.baseline_days;
    if (rec.baseline_days) top = Math.min(top, 2 * rec.baseline_days);
    return [log10Fap(D[k], (1 / rec.pmin - 1 / top) * rec.baseline_days), P[k]];
  }
  async function records() { if (!RECORDS) RECORDS = (await load("records")) || {}; return RECORDS; }
  const fapOf = (i, pmax) => (pmax ? peakBelow(RECORDS[C().folder[i]], pmax) : [C().fap_log[i], C().peak_period[i]]);
  function cmpNull(a, b, dir) {   // nulls last, then dir
    const na = a == null, nb = b == null;
    if (na || nb) return na === nb ? 0 : na ? 1 : -1;
    return a < b ? -dir : a > b ? dir : 0;
  }
  async function query(q) {
    const scheme = SCHEMES.includes(q.scheme) ? q.scheme : "apero";
    const pmax = q.pmax ? +q.pmax : null;
    if (pmax) await records();
    const dir = +q.dir || 1;
    const members = q.survey ? new Set(surveyMembers(q.survey)) : null;
    const key = JSON.stringify([q.sort, dir, scheme, q.q, q.dmax, q.fav, q.scream, q.px, pmax, q.survey, OV.version, IDX.stamp]);
    let order = ORDER.get(key);
    if (!order) {
      const needle = q.q ? searchable([q.q]).split(" ")[0] : "";
      const dmax = q.dmax ? +q.dmax : null;
      const wantFav = q.fav === "1", wantScr = q.scream === "1";
      order = [];
      for (let i = 0; i < N; i++) {
        if (members && !members.has(C().folder[i])) continue;
        if (q.px === "1" && !(C().n_px || [])[i]) continue;
        if (dmax && !(C().dist_pc[i] == null || C().dist_pc[i] <= dmax || fav(i) || scr(i))) continue;
        if (needle && !SEARCH[i].includes(needle)) continue;
        if ((wantFav || wantScr) && !((wantFav && fav(i)) || (wantScr && scr(i)))) continue;
        order.push(i);
      }
      const fapv = pmax ? new Map(order.map((i) => [i, fapOf(i, pmax)[0]])) : null;
      const by = {
        name: (a, b) => (nat(scheme, a) < nat(scheme, b) ? -dir : nat(scheme, a) > nat(scheme, b) ? dir : 0),
        g: (a, b) => cmpNull(C().g_mag[a], C().g_mag[b], dir),
        plx: (a, b) => cmpNull(C().parallax[a], C().parallax[b], -dir),
        fap: (a, b) => cmpNull(fapv ? fapv.get(a) : C().fap_log[a], fapv ? fapv.get(b) : C().fap_log[b], -dir),
      }[q.sort] || ((a, b) => (nat(scheme, a) < nat(scheme, b) ? -dir : nat(scheme, a) > nat(scheme, b) ? dir : 0));
      order.sort((a, b) => grp(a) - grp(b) || by(a, b) || (nat(scheme, a) < nat(scheme, b) ? -1 : nat(scheme, a) > nat(scheme, b) ? 1 : 0));
      ORDER.set(key, order);
      if (ORDER.size > 40) ORDER.delete(ORDER.keys().next().value);
    }
    const groups = [0, 0, 0, 0];
    order.forEach((i) => { groups[grp(i)] += 1; });
    const offset = +q.offset || 0, limit = Math.min(+q.limit || 100, 1000);
    const rows = order.slice(offset, offset + limit).map((i) => {
      const names = C().names[i] || {};
      const nm = names[scheme] || {};
      const [fap, peak] = fapOf(i, pmax);
      return { folder: C().folder[i], name: C().name[i], shown: C()["n_" + scheme][i] || C().name[i],
        fallback: !!nm.fallback, why: nm.why || "", others: Object.entries(names).map(([k, v]) => `${k}: ${v && v.name}`).join("\n"),
        g_mag: C().g_mag[i], parallax: C().parallax[i], fap_log: fap, peak_period: peak,
        has_epochs: !!C().has_epochs[i], has_fit: !!C().has_fit[i], has_orbit: !!C().has_orbit[i], has_limits: !!C().has_limits[i],
        has_tess: !!C().has_tess[i], favorite: fav(i), scream: scr(i), scream_why: C().scream_why[i],
        exo: C().exo_json[i], nss: C().nss[i], grp: grp(i),
        n_px: (C().n_px || [])[i] || 0, n_comments: (C().n_comments || [])[i] || 0, rv_archive_n: (C().rv_archive_n || [])[i] || null,
        rv_archive: (C().rv_archive || [])[i] || null };
    });
    return { total: N, matched: order.length, offset, groups: GROUPS.map((g, k) => [g, groups[k]]), rows, version: listVersion() };
  }
  const SEARCH_SORT = { name: null, mass: "host_msun", dist: "dist_pc", g: "g_mag", bprp: "bp_rp", mg: "mg", ruwe: "ruwe", ntr: "n_transits",
    jitter: "jitter", fap: "fap_log", sptype: "sptype", acc: "acc_sigma", mk: "mk", elev: "elev_k", elev_z: "elev_z", mass_mk: "mass_mk",
    ppair: "p_pair", pany: "p_any", blend: "blend_p_lum", bdark: "blend_p_dark", mc: "orbit_mc", k: "orbit_k", rvarch: "rv_archive_n", pblend: "p_blend" };
  // a fitted orbit's signal [P d, Mc MJup] within all the bounds given (index.ORBIT_RANGES)
  const ORBIT_RANGES = [["orbit_p_min", 0, ">="], ["orbit_p_max", 0, "<="], ["mc_min", 1, ">="], ["mc_max", 1, "<="]];
  const SEARCH_RANGES = [["mass_min", "host_msun", ">="], ["mass_max", "host_msun", "<="], ["dist_min", "dist_pc", ">="], ["dist_max", "dist_pc", "<="],
    ["g_min", "g_mag", ">="], ["g_max", "g_mag", "<="], ["bprp_min", "bp_rp", ">="], ["bprp_max", "bp_rp", "<="], ["mg_min", "mg", ">="], ["mg_max", "mg", "<="],
    ["ruwe_max", "ruwe", "<="], ["ntr_min", "n_transits", ">="], ["fap_min", "fap_log", ">="], ["jitter_max", "jitter", "<="], ["acc_sigma_min", "acc_sigma", ">="],
    ["elev_max", "elev_k", "<="], ["elev_min", "elev_k", ">="], ["mk_min", "mk", ">="], ["mk_max", "mk", "<="], ["elev_z_max", "elev_z", "<="],
    ["ppair_min", "p_pair", ">="], ["ppair_max", "p_pair", "<="], ["pany_min", "p_any", ">="], ["blend_min", "blend_p_lum", ">="], ["bdark_min", "blend_p_dark", ">="],
    ["rvarch_min", "rv_archive_n", ">="], ["pblend_min", "p_blend", ">="], ["pblend_max", "p_blend", "<="]];
  const SEARCH_FLAGS = [["has_fit", "has_fit"], ["has_orbit", "has_orbit"], ["has_limits", "has_limits"], ["has_rv", "has_rv"], ["fav", "favorite"], ["scream", "scream"],
    ["commented", "n_comments"], ["measured", "n_px"]];
  const SEARCH_KEYS = ["folder", "shown", "name", "host_msun", "host_kind", "kind", "sptype", "dist_pc", "g_mag", "bp_rp", "mg", "ruwe", "n_transits", "jitter",
    "fap_log", "peak_period", "has_orbit", "has_limits", "has_rv", "favorite", "scream", "exo", "nss", "baseline_d", "acc_total", "acc_err", "acc_sigma",
    "ks_mag", "mk", "elev_k", "elev_z", "mass_mk", "p_pair", "pair_bf", "pair_flag", "p_any", "blend_cls", "blend_label", "blend_dbic",
    "blend_p_none", "blend_p_dark", "blend_p_lum", "orbit_mc", "orbits", "dec", "orbit_k", "orbits_rv", "n_comments", "rv_archive_n", "rv_archive", "p_blend", "p_blend_px", "n_px"];
  function matches(crit) {
    const needle = crit.q ? searchable([crit.q]).split(" ")[0] : "";
    const kinds = (crit.kinds || []).filter(Boolean);
    const excl = crit.exclude ? new Set(crit.exclude) : null;
    const sp = crit.sptype ? String(crit.sptype).toLowerCase() : "";
    const orb = ORBIT_RANGES.filter(([k]) => crit[k] != null && crit[k] !== "");
    // a published planet's signal (1) or a candidate's (0): index.orbit_summary
    const status = crit.orbit_status === "published" ? 1 : crit.orbit_status === "candidate" ? 0 : null;
    // above an airmass at a site some time of the year: the declinations
    //   within that airmass's zenith distance of its latitude (index.site_decs)
    let decs = null;
    if (crit.site) {
      const lat = ((META && META.sites) || {})[crit.site];
      if (lat == null) throw new Error(`no site ${crit.site}`);
      const x = Math.min(Math.max(+crit.airmass || 2, 1), (META && META.airmass_max) || 2.2);
      const z = Math.acos(1 / x) * 180 / Math.PI;
      decs = [Math.max(-90, lat - z), Math.min(90, lat + z)];
    }
    const orbits = C().orbits_json || [];
    const out = [];
    for (let i = 0; i < N; i++) {
      if (!C().has_epochs[i]) continue;
      let ok = true;
      for (const [k, col, op] of SEARCH_RANGES) {
        const v = crit[k];
        if (v == null || v === "") continue;
        const x = (C()[col] || [])[i];
        if (x == null || !(op === ">=" ? x >= +v : x <= +v)) { ok = false; break; }
      }
      if (!ok) continue;
      if (SEARCH_FLAGS.some(([k, col]) => crit[k] && !(col === "favorite" ? fav(i) : col === "scream" ? scr(i) : (C()[col] || [])[i]))) continue;
      if (kinds.length && !kinds.includes(C().kind[i])) continue;
      if (sp && !String(C().sptype[i] || "").toLowerCase().includes(sp)) continue;
      if (needle && !SEARCH[i].includes(needle)) continue;
      if (excl && excl.has(C().folder[i])) continue;
      if ((orb.length || status !== null) && !(orbits[i] || []).some((sig) => (status === null || sig[2] === status)
        && orb.every(([k, j, op]) => sig[j] != null && (op === ">=" ? sig[j] >= +crit[k] : sig[j] <= +crit[k])))) continue;
      if (decs && !(C().dec[i] != null && C().dec[i] >= decs[0] && C().dec[i] <= decs[1])) continue;
      out.push(i);
    }
    return out;
  }
  function search(crit, sort, dir, offset, limit, scheme, members) {
    scheme = SCHEMES.includes(scheme) ? scheme : "apero";
    dir = +dir || 1;
    const idx = matches(crit);
    const col = SEARCH_SORT[sort];
    idx.sort((a, b) => (col ? cmpNull(C()[col][a], C()[col][b], dir) || (nat(scheme, a) < nat(scheme, b) ? -1 : nat(scheme, a) > nat(scheme, b) ? 1 : 0)
      : (nat(scheme, a) < nat(scheme, b) ? -dir : nat(scheme, a) > nat(scheme, b) ? dir : 0)));
    const mem = new Set(members || []);
    const rows = idx.slice(+offset || 0, (+offset || 0) + (+limit || 300)).map((i) => {
      const d = {};
      for (const k of SEARCH_KEYS) {
        d[k] = k === "shown" ? (C()["n_" + scheme][i] || C().name[i]) : k === "exo" ? C().exo_json[i]
          : k === "orbits" ? (C().orbits_json ? C().orbits_json[i] : null)
          : k === "favorite" ? fav(i) : k === "scream" ? scr(i) : C()[k] ? C()[k][i] : null;
      }
      for (const k of ["has_orbit", "has_limits", "has_rv"]) d[k] = !!d[k];
      d.member = mem.has(d.folder);
      return d;
    });
    return { matched: idx.length, offset: +offset || 0, rows };
  }
  function rowsOf(folders, scheme) {
    const mine = new Set(folders);
    return search({}, "name", 1, 0, 1e7, scheme, folders).rows.filter((r) => mine.has(r.folder));
  }
  async function hrd(q) {
    const scheme = SCHEMES.includes(q.scheme) ? q.scheme : "apero";
    const pmax = q.pmax ? +q.pmax : null;
    if (pmax) await records();
    const members = q.survey ? new Set(surveyMembers(q.survey)) : null;
    const cols = { folder: [], name: [], mg: [], c: [], cfrom: [], kind: [], fav: [], fap: [], mk: [], elev: [], z: [], mass_mk: [], p_pair: [] };
    const r = (v, d) => (v == null ? null : Math.round(v * 10 ** d) / 10 ** d);
    for (let i = 0; i < N; i++) {
      if (C().mg[i] == null || (members && !members.has(C().folder[i]))) continue;
      cols.folder.push(C().folder[i]); cols.name.push(C()["n_" + scheme][i]); cols.mg.push(C().mg[i]); cols.c.push(C().bp_rp[i]);
      cols.cfrom.push(C().cfrom[i]); cols.kind.push(C().kind[i]); cols.fav.push(fav(i)); cols.fap.push(r(fapOf(i, pmax)[0], 2));
      cols.mk.push(r(C().mk[i], 3)); cols.elev.push(r(C().elev_k[i], 3)); cols.z.push(r(C().elev_z[i], 2));
      cols.mass_mk.push(r(C().mass_mk[i], 4)); cols.p_pair.push(r(C().p_pair[i], 4));
    }
    return { points: cols, ...(META.hrd || {}) };
  }
  function near(folder, radius = 3.0) {
    const k = BY.get(folder);
    if (k == null || C().ra[k] == null || C().parallax[k] == null) return [];
    const ra0 = C().ra[k], de0 = C().dec[k], p0 = C().parallax[k], e0 = C().parallax_error[k] || 0;
    const cosd = Math.cos(de0 * Math.PI / 180);
    const out = [];
    for (let i = 0; i < N; i++) {
      if (i === k || C().ra[i] == null || C().parallax[i] == null || C().parallax_fixed[i]) continue;
      const de = C().dec[i];
      if (de < de0 - radius || de > de0 + radius) continue;
      const sep = Math.hypot((((C().ra[i] - ra0 + 180) % 360 + 360) % 360 - 180) * cosd, de - de0);
      const p = C().parallax[i], e = C().parallax_error[i] || 0;
      if (sep <= radius && Math.abs(p - p0) <= Math.max(5 * Math.hypot(e, e0), 0.05 * p0)) {
        out.push({ folder: C().folder[i], name: C().name[i], parallax: p, parallax_error: C().parallax_error[i], sep_deg: Math.round(sep * 1e4) / 1e4 });
      }
    }
    return out.sort((a, b) => a.sep_deg - b.sep_deg).slice(0, 50);
  }

  // ── a target, a survey ─────────────────────────────────────────────────
  // the version of a target's file the index speaks of (none: an older export)
  const versionOf = (folder) => { const i = BY.get(folder); return i == null ? null : (C().v || [])[i] || null; };
  const isOld = (folder, b) => { const v = versionOf(folder); return !!(v && (!b || b.v !== v)); };
  async function bundle(folder) {
    const i = BY.get(folder);
    const key = i == null ? "" : `${C().key[i]}|${versionOf(folder)}`;
    const hit = BUNDLES.get(folder);
    if (hit && hit.key === key) return hit.data;
    const tries = hit && hit.want === key ? hit.tries : 0;
    const data = load("t/" + folder).catch(() => null);
    BUNDLES.set(folder, { key, data, tries: 0 });
    if (BUNDLES.size > 30) BUNDLES.delete(BUNDLES.keys().next().value);
    // served a minute after the index: the file before this one is shown, not
    //   kept, and asked again until the new one is there
    const got = await data;
    if (isOld(folder, got) && tries < 40) {
      BUNDLES.set(folder, { key: null, want: key, data, tries: tries + 1 });
      if (!AGAIN.has(folder)) AGAIN.set(folder, setTimeout(() => { AGAIN.delete(folder); again(folder); }, 8000));
    }
    return got;
  }
  const AGAIN = new Map();
  async function again(folder) {
    if (typeof S === "undefined" || S.folder !== folder) return;      // looked at no more
    if (!isOld(folder, await bundle(folder))) redraw();
  }
  function listing(folder) {
    const i = BY.get(folder);
    if (i == null) return null;
    return { stamp: C().key[i], names: C().names[i] || {}, has_epochs: !!C().has_epochs[i], favorite: fav(i), scream: scr(i) };
  }
  async function target(folder) {
    const b = await bundle(folder);
    const i = BY.get(folder);
    let t = b && b.target ? JSON.parse(JSON.stringify(b.target)) : null;
    if (!t) {
      if (i == null) throw new Error(`no target ${folder}`);
      t = { folder, info: { name: C().name[i] }, fit: null, residuals: null, periodogram: null, limits: null, orbit: null,
        orbit_mcmc: null, gaia_source: null, auto: null, consts: null, hz: null, accel: null, exo: null, nss: null, pdfs: [] };
    }
    t.listing = listing(folder);
    t.info = t.info || {};
    // what was set here and is not in this file yet: shown as asked
    for (const p of PENDING) {
      if ((p.body || {}).folder !== folder || p.state === "failed" || (p.state === "published" && !isOld(folder, b))) continue;
      setHere(t, p);
    }
    // the comments asked here, not published yet: shown, pending
    t.comments = (t.comments || []).slice();
    for (const p of PENDING) {
      const b = p.body || {};
      if (p.endpoint !== "comment" || b.folder !== folder || ["published", "failed"].includes(p.state)) continue;
      if (b.action === "add") t.comments.push({ id: `pending-${p.n}`, login: p.login, name: GH ? GH.name : p.login, text: b.text, made: p.made, pending: true });
      else {
        const c = t.comments.find((x) => x.id === b.id);
        if (c && b.action === "edit") Object.assign(c, { text: b.text, pending: true });
        if (c && b.action === "delete") t.comments = t.comments.filter((x) => x !== c);
      }
    }
    // confirmed stellar (or no longer), asked here and not published yet
    for (const p of PENDING) {
      const b = p.body || {};
      if (p.endpoint !== "stellar" || b.folder !== folder || ["published", "failed"].includes(p.state)) continue;
      t.stellar = b.on ? { login: p.login, name: GH ? GH.name : p.login, note: b.note || "", made: p.made, pending: true } : null;
      t.stellar_pending = true;
    }
    if (i != null) { t.info.favorite = fav(i); t.info.scream = scr(i); }
    return t;
  }
  // a target's setting as asked (#n), on the file that does not hold it yet
  function setHere(t, p) {
    const b = p.body, info = t.info, how = `asked (#${p.n}), kept; on the site for everyone in a minute or two`;
    const none = (v) => v === null || v === undefined || v === "";
    if (p.endpoint === "host") {
      info.host_mass = none(b.host_mass) ? null : +b.host_mass;
      info.host_mass_unit = b.unit || "MJup";
      info.host_mass_note = `${b.note || "set here"}, ${how}`;
    } else if (p.endpoint === "rv") {
      if (none(b.rv)) { delete info.rv_kms; delete info.rv_error; delete info.rv_source; } else Object.assign(info, { rv_kms: +b.rv, rv_error: null, rv_source: how });
    } else if (p.endpoint === "plx_prior") {
      if (none(b.value)) delete info.parallax_prior;
      else { const fixed = !!b.fixed || !(+b.error > 0); info.parallax_prior = { value: +b.value, error: fixed ? 0 : +b.error, fixed, source: how }; }
    } else if (p.endpoint === "astro_model") info.astro_model = b.model;
    else if (p.endpoint === "orbit_reset") { t.orbit = null; t.orbit_mcmc = null; }
  }
  async function surveyData(slug) {
    if (!SURVEYS.has(slug)) SURVEYS.set(slug, load("survey/" + slug).catch(() => null));
    return SURVEYS.get(slug);
  }
  function publishedSurvey(slug) { return ((META && META.surveys) || []).find((s) => s.slug === slug); }
  function surveyMembers(slug) {
    const o = OV.surveys.get(slug) || {};
    const cached = SURVEYS.get(slug);
    const base = (cached && cached.resolved && cached.resolved.survey && cached.resolved.survey.members) || [];
    let out = base.map((m) => m.folder);
    if (o.add) out = out.concat([...o.add].filter((f) => !out.includes(f)));
    if (o.remove) out = out.filter((f) => !o.remove.has(f));
    return out;
  }
  async function surveyFull(slug) {
    const p = surveyData(slug);
    const d = await p;
    if (d && !p.resolved) p.resolved = d;
    SURVEYS.get(slug).resolved = d;
    return d;
  }
  function surveysList() {
    const out = ((META && META.surveys) || []).map((s) => ({ ...s }));
    for (const [slug, o] of OV.surveys) {
      let s = out.find((x) => x.slug === slug);
      if (o.created && !s) { s = { slug, name: o.created.name, description: o.created.description || "", n: 0, updated: o.made, work: null, pending: true }; out.push(s); }
      if (!s) continue;
      if (o.name != null) s.name = o.name;
      if (o.description != null) s.description = o.description;
      if (o.add || o.remove) s.n = surveyMembers(slug).length;
      if (o.deleted) out.splice(out.indexOf(s), 1);
    }
    return out;
  }

  // ── GitHub ─────────────────────────────────────────────────────────────
  async function ghApi(path, options = {}) {
    const answer = await fetch("https://api.github.com" + path, { ...options,
      headers: { Authorization: `Bearer ${GH.token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", ...(options.headers || {}) } });
    if (!answer.ok) { const err = new Error(`GitHub ${answer.status}: ${(await answer.text()).slice(0, 200)}`); err.status = answer.status; throw err; }
    return answer.status === 204 ? null : answer.json();
  }
  const repoOf = () => (META && META.requests_repo) || "eartigau/gaia-gui";
  const labelOf = () => (META && META.label) || "explorer";
  async function signIn() {
    const token = prompt(`Paste a GitHub token of yours that may write in ${repoOf()} (how to make one: "GitHub: how to" at the top right). It stays in this browser only.`);
    if (!token) return;
    GH = { token: token.trim() };
    try {
      const me = await ghApi("/user");
      const repo = await ghApi(`/repos/${repoOf()}`);
      if (!repo.permissions || !repo.permissions.push) throw new Error(`this token may not write in ${repoOf()}: ask Étienne Artigau to be added as a collaborator`);
      if (!repo.has_issues) throw new Error(`${repoOf()} has no issues: the changes cannot be asked`);
      GH = { token: GH.token, login: me.login, name: me.name || me.login };
      localStorage.setItem(GH_STORE, JSON.stringify(GH));
      say(`GitHub: signed in as ${GH.name} (${GH.login}); changes are asked in ${repoOf()}`);
    } catch (err) { GH = null; alert(`GitHub: ${err.message}`); }
    drawBanner();
    redraw();
  }
  // the target drawn again (one's own comments get their buttons): app.js's select
  function redraw() {
    try { if (typeof select === "function" && typeof S !== "undefined" && S.folder) { S.login = GH ? GH.login : null; select(S.folder); } } catch (err) { /* not loaded yet */ }
  }
  function signOut() {
    if (!GH || !confirm(`Sign out of GitHub (${GH.login}) in this browser?`)) return;
    localStorage.removeItem(GH_STORE);
    GH = null;
    drawBanner();
    redraw();
  }
  function savePending() { localStorage.setItem(PENDING_STORE, JSON.stringify(PENDING)); }

  // ── the changes ────────────────────────────────────────────────────────
  const KIND = { fetch: "fetch", prerelease: "DR4 pre-release", blend_run: "blendometer", analyse: "analysis", phot_fit: "photometry fit", rvfit: "RV fit (koloa)",
    rv_fetch: "RV archives (koloa)", kima: "kima", tess_check: "TESS check", phot_detect: "photometry detection limit",
    phot_mcmc: "photometry MCMC", limits: "MCMC limits", rv: "analysis", plx_prior: "analysis", astro_model: "analysis", orbit_mcmc: "orbit MCMC" };
  const LOCAL_ONLY = { settings: "the Parameters are the window's (paths of its machine): not on the website",
    survey_plan: "the observing plan is made by the window: not on the website yet" };
  const targetOf = (b) => b.folder || b.slug || b.query || "";
  function guessSlug(name) {
    const base = (String(name).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "survey").slice(0, 48);
    const have = new Set(surveysList().map((s) => s.slug));
    let slug = base, k = 2;
    while (have.has(slug)) { slug = `${base}-${k}`; k += 1; }
    return slug;
  }
  function overlay(p) {
    const b = p.body || {};
    if (p.endpoint === "favorite") OV.fav.set(b.folder, !!b.on);
    else if (p.endpoint === "scream") OV.scream.set(b.folder, !!b.on);
    else if (p.endpoint.startsWith("survey_") && b.slug) {
      const o = OV.surveys.get(b.slug) || {};
      if (p.endpoint === "survey_create") o.created = { name: b.name, description: b.description }, o.made = p.made;
      if (p.endpoint === "survey_update") { if (b.name != null) o.name = b.name; if (b.description != null) o.description = b.description; }
      if (p.endpoint === "survey_delete") o.deleted = true;
      if (p.endpoint === "survey_add") { o.add = o.add || new Set(); (b.folders || p.folders || []).forEach((f) => { o.add.add(f); if (o.remove) o.remove.delete(f); }); }
      if (p.endpoint === "survey_remove") { o.remove = o.remove || new Set(); (b.folders || []).forEach((f) => { o.remove.add(f); if (o.add) o.add.delete(f); }); }
      OV.surveys.set(b.slug, o);
    }
  }
  function rebuildOverlays() {
    OV.fav.clear(); OV.scream.clear(); OV.surveys.clear();
    PENDING.filter((p) => !["failed", "published"].includes(p.state)).forEach(overlay);
    OV.version += 1;
    ORDER.clear();
  }
  // the same thing asked again while it waits (a second click: nothing shows at
  //   once): not sent twice. Same as the last one on this target only: a fit, a
  //   reset and the fit again are three requests.
  const SENDING = new Map();
  function ask(endpoint, body) {
    const key = JSON.stringify([endpoint, body || {}]);
    if (SENDING.has(key)) return SENDING.get(key);
    const target = targetOf(body || {});
    const last = lastOf((p) => ["queued", "running"].includes(p.state) && targetOf(p.body || {}) === target);
    if (last && last.key === key) {
      say(`#${last.n} ${endpoint}${target ? " " + target : ""}: already asked, ${last.state === "running" ? "running" : "waiting its turn"}; not sent again`, "warn");
      return Promise.resolve(answerOf(last));
    }
    const sent = send(endpoint, body, key).finally(() => SENDING.delete(key));
    SENDING.set(key, sent);
    return sent;
  }
  async function send(endpoint, body, key) {
    if (LOCAL_ONLY[endpoint]) throw new Error(LOCAL_ONLY[endpoint]);
    if (!GH) { showHelp(); throw new Error("Changes are asked with GitHub: sign in (top right) to change anything."); }
    body = { ...(body || {}) };
    const p = { endpoint, body, made: new Date().toISOString().slice(0, 19) + "Z", login: GH.login, state: "queued", key };
    if (endpoint === "survey_create") { body.slug_guess = guessSlug(body.name || ""); p.body.slug = body.slug_guess; }
    if (endpoint === "survey_add" && body.criteria) {
      const mem = new Set(surveyMembers(body.slug));
      p.folders = matches(body.criteria).map((i) => C().folder[i]).filter((f) => !mem.has(f));
    }
    const target = targetOf(body);
    const sent = { endpoint, body: endpoint === "survey_create" ? { name: body.name, description: body.description, slug_guess: body.slug_guess } : body,
      made: p.made, page: META && META.page_version };
    const issue = await ghApi(`/repos/${repoOf()}/issues`, { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: `${endpoint}${target ? " · " + target : ""}`, labels: [labelOf()],
        body: `Asked from the Gaia DR4 explorer (${location.origin}${BASE}) by ${GH.name} (${GH.login}); the window's server carries it out, then the site is published again.\n\n\`\`\`json\n${JSON.stringify(sent, null, 1)}\n\`\`\`\n` }) });
    p.n = issue.number;
    PENDING.push(p);
    savePending();
    overlay(p);
    OV.version += 1;
    ORDER.clear();
    say(`#${p.n} ${endpoint}${target ? " " + target : ""}: asked (${repoOf()}#${p.n}); on the site once carried out and published`);
    watch();
    return answerOf(p);
  }
  // what app.js expects back at once
  function answerOf(p) {
    const { endpoint, body } = p;
    if (endpoint === "orbit") return { orbit_job: synthOrbit(p) };
    if (KIND[endpoint]) return { job: synthJob(p) };
    if (endpoint === "favorite") return { ok: true, favorite: !!body.on };
    if (endpoint === "scream") return { ok: true, scream: !!body.on };
    if (endpoint === "survey_create") return { survey: { slug: body.slug_guess, name: body.name, description: body.description || "", criteria: null, members: [] } };
    if (endpoint === "survey_update") return { survey: { slug: body.slug, name: body.name, description: body.description } };
    if (endpoint === "survey_add") return { added: (body.folders || p.folders || []).length };
    if (endpoint === "survey_remove") return { removed: (body.folders || []).length };
    return { ok: true, asked: p.n };
  }
  const stateText = (p) => ({ queued: `#${p.n} asked, waiting its turn`, running: `#${p.n} running on the server`,
    done: `#${p.n} done, being published`, published: `#${p.n} done`, failed: `#${p.n} failed` })[p.state] || p.state;
  function synthJob(p) {
    const live = ["queued", "running", "done"].includes(p.state);
    return { kind: KIND[p.endpoint] || p.endpoint, target: targetOf(p.body), state: live ? "running" : p.state === "failed" ? "failed" : "done",
      progress: p.state === "running" ? 0.5 : p.state === "done" ? 0.95 : 0, text: stateText(p), id: "r" + p.n, error: p.note || null,
      started: Date.parse(p.made) / 1000, queued: [] };
  }
  function synthOrbit(p) {
    const live = ["queued", "running", "done"].includes(p.state);
    return { id: "r" + p.n, folder: p.body.folder, state: live ? "running" : p.state === "failed" ? "failed" : "done",
      text: stateText(p), error: p.note || null, elapsed: Math.max(0, (Date.now() - Date.parse(p.made)) / 1000) };
  }
  const lastOf = (test) => { for (let k = PENDING.length - 1; k >= 0; k--) if (test(PENDING[k])) return PENDING[k]; return null; };

  // the requests followed: their issues (signed in), then the publication
  let WATCH = null;
  function watch() {
    if (WATCH) return;
    WATCH = setTimeout(async () => { WATCH = null; await follow(); if (PENDING.some((p) => p.state !== "published" && p.state !== "failed")) watch(); }, 8000);
  }
  async function follow() {
    const open = PENDING.filter((p) => ["queued", "running"].includes(p.state));
    if (GH && open.length) {
      try {
        const since = open.map((p) => p.made).sort()[0];
        const q = new URLSearchParams({ labels: labelOf(), state: "all", creator: GH.login, since, per_page: "100" });
        const issues = await ghApi(`/repos/${repoOf()}/issues?${q}`);
        for (const p of open) {
          const it = issues.find((x) => x.number === p.n);
          if (!it) continue;
          const labels = (it.labels || []).map((l) => l.name);
          const was = p.state;
          if (labels.includes(`${labelOf()}:failed`)) {
            p.state = "failed";
            const cs = await ghApi(`/repos/${repoOf()}/issues/${p.n}/comments`).catch(() => []);
            p.note = cs.length ? cs[cs.length - 1].body.replace(/^\*\*failed\*\*\s*\([^)]*\):?\s*/, "").split("\n")[0] : "failed";
          } else if (labels.includes(`${labelOf()}:done`)) { p.state = "done"; p.closed = it.closed_at; }
          else if (labels.includes(`${labelOf()}:running`)) p.state = "running";
          else if (it.state === "closed") { p.state = "failed"; p.note = "closed on GitHub"; }
          if (p.state !== was) {
            say(`${stateText(p)}${p.note ? ": " + p.note : ""}`, p.state === "failed" ? "stop" : "info");
            if (p.state === "failed") { rebuildOverlays(); }
          }
        }
        savePending();
      } catch (err) { /* GitHub not reached: next time */ }
    }
    await refresh(true);
  }

  // ── the site's state ───────────────────────────────────────────────────
  let LAST_META = 0;
  async function refresh(force) {
    if (!force && Date.now() - LAST_META < 60000) return;
    LAST_META = Date.now();
    let meta;
    try { meta = await load("meta"); } catch (err) { return; }
    if (!meta || (META && meta.publish_id === META.publish_id)) return;
    const newIndex = !META || meta.index_key !== META.index_key;
    META = meta;
    if (newIndex) {
      const idx = await load("index");
      idx.stamp = meta.index_key;
      setIndex(idx);
      if (RECORDS) RECORDS = null;
    }
    SURVEYS.clear();
    // the requests published: done for good
    const handled = new Map((meta.handled || []).map((h) => [h.n, h]));
    let changed = false;
    for (const p of PENDING) {
      const h = handled.get(p.n);
      if (h && p.state !== "published") { p.state = h.state === "done" ? "published" : "failed"; p.note = p.note || h.note; changed = true; }
      // done before this publication was made: in it, whatever its list says
      else if (p.state === "done" && p.closed && meta.published_utc && Date.parse(p.closed) <= Date.parse(meta.published_utc)) {
        p.state = "published"; changed = true;
      }
    }
    if (changed) {
      PENDING = PENDING.filter((p) => !(p.state === "published" || p.state === "failed") || Date.now() - Date.parse(p.made) < 3600e3);
      savePending();
      rebuildOverlays();
    }
    await readLog();
    drawBanner();
  }
  async function readLog() {
    if (META && META.log_n === LOG.seenPublished) return;
    const book = await load("log").catch(() => null);
    if (!book) return;
    for (const ln of book.lines) if (ln.n > LOG.seenPublished) LOG.lines.push({ ...ln, n: ++LOG.n });
    LOG.seenPublished = book.n;
  }
  function say(text, level = "info") {
    const now = new Date(), p2 = (v) => String(v).padStart(2, "0");
    const stamp = `${String(now.getFullYear()).slice(2)}${p2(now.getMonth() + 1)}${p2(now.getDate())} ${p2(now.getHours())}:${p2(now.getMinutes())}:${p2(now.getSeconds())}.${p2(Math.floor(now.getMilliseconds() / 10))}`;
    LOG.lines.push({ n: ++LOG.n, text: `${stamp} | ${text}`, level, target: null });
  }
  const listVersion = () => `${META ? META.index_key : ""}|${OV.version}`;
  function state(q) {
    if (Date.now() - LAST_META > 60000) refresh(false);
    const since = +q.since || 0;
    const sel = q.sel ? BY.get(q.sel) : null;
    const pj = lastOf((p) => KIND[p.endpoint]);
    const po = lastOf((p) => p.endpoint === "orbit");
    return { version: "website", data_dir: META ? `website · published ${META.published}` : "website",
      list_version: listVersion(), sel_stamp: sel == null ? null : `${C().key[sel]}|${versionOf(q.sel)}|${OV.version}`,
      job: pj ? synthJob(pj) : null, log: LOG.lines.filter((l) => l.n > since), retries: [],
      orbit_job: po ? synthOrbit(po) : null, auto: META && META.auto ? { ...META.auto, alive: true } : null,
      page_version: META && META.page_version, archive_user: META && META.archive_user, defaults: META && META.defaults,
      login: GH ? GH.login : null };
  }

  // ── app.js's calls ─────────────────────────────────────────────────────
  const EMPTY_RV = { instruments: [], koloa: null, lbl_found: [], kima: null, rvfit: null, rotation: { period: null, width: 0.1, source: "" }, kima_python: "on the server" };
  async function api(path, body) {
    const url = new URL(path, location.href);
    const q = Object.fromEntries(url.searchParams.entries());
    const route = url.pathname.replace(/^.*\/api\//, "");
    if (body !== undefined) {
      if (route === "survey_search") {
        const crit = { ...(body.criteria || {}) };
        const mem = body.slug ? surveyMembers(body.slug) : [];
        if (crit.hide_members && mem.length) crit.exclude = mem;
        return search(crit, body.sort || "name", body.dir, body.offset, Math.min(+body.limit || 300, 5000), body.scheme, mem);
      }
      return ask(route, body);
    }
    switch (route) {
      case "state": return state(q);
      case "list": return query(q);
      case "target": return target(q.folder);
      case "star": {
        if (q.refresh === "1") { ask("star_refresh", { folder: q.folder }).catch((e) => say(String(e.message || e), "warn")); }
        const b = await bundle(q.folder);
        return (b && b.star) || { state: "failed", error: "not asked yet: sign in with GitHub, then 'ask again'" };
      }
      case "transit": { const b = await bundle(q.folder); return (b && b.transit) || { geometry: null, check: null }; }
      case "phot": { const b = await bundle(q.folder); return (b && b.phot) || { state: "empty", note: "no DR4 epoch photometry in the window for this target" }; }
      case "rv": { const b = await bundle(q.folder); return (b && b.rv) || EMPTY_RV; }
      case "hrd": return hrd(q);
      case "plx_near": return { near: near(q.folder) };
      case "settings": return { fields: [], analysis: (META && META.analysis) || [], running_data_dir: "website" };
      case "surveys": return { surveys: surveysList() };
      case "survey": {
        const d = await surveyFull(q.slug);
        const s = surveysList().find((x) => x.slug === q.slug);
        if (!s) throw new Error(`no survey ${q.slug}`);
        const members = surveyMembers(q.slug);
        const added = new Map(((d && d.survey && d.survey.members) || []).map((m) => [m.folder, m.added]));
        const rows = rowsOf(members, q.scheme).map((r) => ({ ...r, added: added.get(r.folder) || "pending" }));
        const shown = new Set(rows.map((r) => r.folder));
        const info = d && d.survey ? Object.fromEntries(Object.entries(d.survey).filter(([k]) => k !== "members")) : { slug: q.slug, criteria: null };
        return { survey: { ...info, name: s.name, description: s.description }, rows, gone: members.filter((f) => !shown.has(f)).sort(),
          work: d ? d.work : null };
      }
      case "survey_analysis": {
        const d = await surveyFull(q.slug);
        const a = d && d.analysis ? (d.analysis[`${q.mode || "joint"}|${q.level || "0.95"}|${q.prior || "kipping"}`]
          || d.analysis[`${q.mode || "joint"}|${q.level || "0.95"}`]) : null;
        if (!a) {
          // a survey made or changed here: its analysis comes with the publication that carries the change
          const p = lastOf((x) => x.body && x.body.slug === q.slug && !["failed", "published"].includes(x.state));
          throw new Error(p ? `this survey was changed from the website (${stateText(p)}); its analysis comes with the site's next publication, a minute or two after`
            : "this survey's analysis is not published yet: it comes with the site's next publication, in a few minutes");
        }
        if (a.error) throw new Error(a.error);
        return a;
      }
      case "prot_simbad": return { period: null, rows: [], error: "SIMBAD's rotation periods are asked by the window only" };
      case "blend": {
        // the blendometer's panel (blendometer.panel): the target's result as
        //   published, 'running' while a run asked here is not published yet
        const f = q.folder;
        const b = f ? await bundle(f) : null;
        const out = { ...((b && b.blend) || { folder: f || null, has_orbit: !!(b && b.target && b.target.orbit), result: null }) };
        out.running = !!lastOf((p) => p.endpoint === "blend_run" && (p.body || {}).folder === f && ["queued", "running", "done"].includes(p.state));
        return out;
      }
      case "blend_state": return {};
      default: throw new Error(`${route}: not on the website`);
    }
  }

  // ── the page around app.js ─────────────────────────────────────────────
  function drawBanner() {
    const inner = document.querySelector(".site-banner-inner");
    if (!inner) return;
    let box = $("xp_box");
    if (!box) {
      box = document.createElement("span");
      box.id = "xp_box";
      box.className = "xp-box";
      inner.insertBefore(box, inner.querySelector(".home-link"));
    }
    box.innerHTML = "";
    const pub = document.createElement("span");
    pub.className = "pill";
    pub.textContent = META ? `published ${META.published.slice(5, 16)}` : "";
    pub.title = "The site shows what the window's server had at this time; a change asked here is on it once carried out and published again (a minute or two).";
    const gh = document.createElement("button");
    gh.type = "button"; gh.className = "home-link";
    gh.textContent = GH ? `GitHub: ${GH.login}` : "GitHub: sign in";
    gh.title = GH ? `changes asked as ${GH.name} (${GH.login}); click to sign out in this browser` : "sign in with a GitHub token to change anything (surveys, favourites, fits...)";
    gh.onclick = GH ? signOut : signIn;
    const help = document.createElement("button");
    help.type = "button"; help.className = "home-link"; help.textContent = "how to"; help.onclick = showHelp;
    const lock = document.createElement("button");
    lock.type = "button"; lock.className = "home-link"; lock.textContent = "Lock";
    lock.title = "Forget the password in this browser";
    lock.onclick = () => { localStorage.removeItem(KEY_STORE); location.reload(); };
    box.append(pub, gh, help, lock);
  }
  function showHelp() {
    let m = $("xp_help");
    if (!m) {
      m = document.createElement("div");
      m.id = "xp_help"; m.className = "modal";
      m.innerHTML = `<div class="modal-box card xp-help"><div class="head"><h3>The Gaia DR4 explorer: reading and changing</h3><span class="grow"></span>
        <button type="button" class="ghost" id="xp_help_close">✕</button></div>
        <p>Reading needs only the password. What the site shows is what the window's server (on Étienne Artigau's computer) had when it was last published.</p>
        <p><b>Changing anything</b> (a survey made or filled, a favourite, a host mass, an orbit at a peak, an MCMC, a fetch...) needs GitHub: the change is
        an issue of the private repository <span class="mono">${esc(repoOf())}</span>, opened with your own token, signed with your GitHub name. You must be one of
        its collaborators who may write (ask Étienne Artigau). The server carries it out, then the site is published again: it shows the change a minute or
        two later (longer when the computer sleeps). Until then the page shows it as asked.</p>
        <ol><li>Make a token: <a href="https://github.com/settings/tokens/new?scopes=repo&description=Gaia%20DR4%20explorer" target="_blank" rel="noopener">github.com/settings/tokens/new</a>
        (the link names it and ticks the scope "repo"); "Generate token", copy it (ghp_...). A fine-grained token cannot act on another person's repository as its collaborator.</li>
        <li>Click "GitHub: sign in" at the top right and paste it. It stays in this browser only, and goes nowhere but api.github.com.</li>
        <li>To forget it: click the same button. To revoke it: <a href="https://github.com/settings/tokens" target="_blank" rel="noopener">github.com/settings/tokens</a>.</li></ol>
        <p class="muted">Each request and what came of it: the issues labelled <span class="mono">${esc(labelOf())}</span> of ${esc(repoOf())}, and the Log. Not on the website: the Parameters (the window's paths), the observing plan of a survey, SIMBAD's rotation periods, the blendometer's own window, the PDFs.</p>
        <p class="muted">${GH ? `Signed in as ${esc(GH.name)} (${esc(GH.login)}).` : "Not signed in with GitHub in this browser."}</p></div>`;
      document.body.appendChild(m);
      m.addEventListener("click", (ev) => { if (ev.target === m || ev.target.id === "xp_help_close") m.hidden = true; });
    }
    m.hidden = false;
  }
  function gate(message) {
    let g = $("xp_gate");
    if (!g) {
      g = document.createElement("div");
      g.id = "xp_gate"; g.className = "modal xp-gate";
      g.innerHTML = `<form class="modal-box card xp-gate-box" id="xp_form"><h3>Gaia DR4 explorer</h3>
        <p class="muted small">The window of gaia-gui, as published: the epoch astrometry of Gaia DR4, its fits, orbits and limits, the surveys.
        Its files are encrypted: type the password you were given.</p>
        <div class="row"><input id="xp_password" type="password" autocomplete="current-password" placeholder="password">
        <button type="submit">Open</button></div><p id="xp_said" class="small warn"></p></form>`;
      document.body.appendChild(g);
      $("xp_form").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        $("xp_said").textContent = "opening…";
        try {
          const raw = await rawKey($("xp_password").value);
          await setKey(raw);
          await start();
          localStorage.setItem(KEY_STORE, b64(raw));
          g.hidden = true;
        } catch (err) { $("xp_said").textContent = "That password opens nothing here."; }
      });
    }
    g.hidden = false;
    $("xp_said").textContent = message || "";
    setTimeout(() => $("xp_password").focus(), 50);
  }
  // the blendometer's panel calls fetch() on /api/blend...: answered here
  const realFetch = window.fetch.bind(window);
  window.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input && input.url;
    if (KEY && url && /^\/api\/blend/.test(url)) {
      try {
        const body = init && init.body ? JSON.parse(init.body) : undefined;
        const out = await api(url, init && init.method === "POST" ? body || {} : undefined);
        return new Response(JSON.stringify(out), { status: 200, headers: { "Content-Type": "application/json" } });
      } catch (err) {
        return new Response(JSON.stringify({ error: String(err.message || err) }), { status: 400, headers: { "Content-Type": "application/json" } });
      }
    }
    return realFetch(input, init);
  };
  let STARTED = false;
  async function start() {
    const meta = await load("meta");
    if (!meta) throw new Error("no meta");
    META = meta;
    LAST_META = Date.now();
    const idx = await load("index");
    idx.stamp = meta.index_key;
    setIndex(idx);
    try { GH = JSON.parse(localStorage.getItem(GH_STORE)); } catch (err) { GH = null; }
    try { PENDING = JSON.parse(localStorage.getItem(PENDING_STORE)) || []; } catch (err) { PENDING = []; }
    // those published stay an hour: a target's file may be served after the index
    const handled = new Map((meta.handled || []).map((h) => [h.n, h.state]));
    PENDING = PENDING.filter((p) => p.n && GH && p.login === GH.login && (!handled.has(p.n) || Date.now() - Date.parse(p.made) < 3600e3));
    for (const p of PENDING) if (handled.has(p.n)) p.state = handled.get(p.n) === "done" ? "published" : "failed";
    savePending();
    rebuildOverlays();
    await readLog();
    say(`website: ${N} targets, published ${meta.published}` + (GH ? `; signed in with GitHub as ${GH.login}` : "; reading only (sign in with GitHub to change anything)"));
    drawBanner();
    if (PENDING.length) watch();
    if (STARTED) return;
    STARTED = true;
    // the window's markup and app.js, encrypted like the data (website.page_sealed)
    const page = await load("page");
    if (!page) throw new Error("no page");
    const gateBox = $("xp_gate");
    document.body.innerHTML = page.body;
    if (gateBox) document.body.appendChild(gateBox);
    drawBanner();
    window.EXPLORER = { api, signIn, showHelp };
    // the blendometer's panel (BlendPanel) first, then the window's app.js, in this order
    for (const code of [page.blend, page.app].filter(Boolean)) {
      const s = document.createElement("script");
      s.async = false;
      s.src = URL.createObjectURL(new Blob([code], { type: "text/javascript" }));
      document.body.appendChild(s);
    }
  }
  async function boot() {
    drawBanner();
    const said = localStorage.getItem(KEY_STORE);
    if (said) {
      try { await setKey(unb64(said)); await start(); return; } catch (err) { localStorage.removeItem(KEY_STORE); }
    }
    gate();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
