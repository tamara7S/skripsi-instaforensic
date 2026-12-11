/* =========================================================================
   Sistem Analisis Artefak Bukti Digital Login Instagram
   Framework: NIST SP 800-86 (Collection → Examination → Analysis → Reporting)
   ========================================================================= */

/* ---------------------- KONFIGURASI ---------------------- */

const RISK_WEIGHTS = {
  impossibleTravel: 60,
  newDevice: 40,
  proxy: 50,
  oddHour: 25,
  rapidLogin: 20,
  outsideHomeBase: 35,
  untrustedIsp: 25,
  newIp: 15,
};

const RISK_THRESHOLDS = { HIGH: 75, MEDIUM: 40 };

const PARAMS = [
  { key: "impossibleTravel", name: "Perpindahan Tidak Wajar", desc: "Jarak antar-lokasi > 200 km dalam waktu yang tidak masuk akal (> 800 km/jam)." },
  { key: "proxy", name: "Proxy, VPN, atau Hosting", desc: "Koneksi berasal dari server hosting, layanan cloud, atau jaringan VPN." },
  { key: "newDevice", name: "Perangkat Baru", desc: "Jenis HP atau browser ini belum pernah dipakai pada sesi sebelumnya." },
  { key: "outsideHomeBase", name: "Di Luar Wilayah Asal", desc: "Login berasal dari luar negara asal pemilik akun dengan jarak > 500 km." },
  { key: "oddHour", name: "Jam Dini Hari", desc: "Login tercatat pukul 01.00–04.59 sesuai jam lokal di negara asal." },
  { key: "untrustedIsp", name: "Provider Tidak Dikenal", desc: "Provider internet tidak termasuk mayoritas ISP utama yang biasa dipakai akun ini." },
  { key: "rapidLogin", name: "Login Beruntun", desc: "Terjadi lagi kurang dari 5 menit sejak login sebelumnya." },
  { key: "newIp", name: "Alamat IP Baru", desc: "Nomor IP belum pernah tercatat di riwayat login sebelumnya." },
];

const GEO_API_DELAY_MS = 2500; // jaga rate limit ipapi.co (free tier sangat ketat, ~1 req/detik aman)

/* ---------------------- CMD TRACER ---------------------- */
function cmdLog(msg, type="info") {
  const out = document.getElementById("cmdOutput");
  if(!out) return;
  const color = type === "error" ? "#ef4444" : type === "warn" ? "#f59e0b" : "#10b981";
  const time = new Date().toLocaleTimeString("id-ID", {hour12:false});
  out.innerHTML += `<div style="color:${color};"><span style="color:#64748b;">[${time}]</span> > ${escHtml(msg)}</div>`;
  out.parentElement.scrollTop = out.parentElement.scrollHeight;
}

/* ---------------------- STATE ---------------------- */

let state = {
  rawEntries: [],   // hasil parsing langsung dari JSON
  sessions: [],      // hasil enrichment lengkap (geolokasi + flags + score)
  charts: {},
  map: null,
  markers: [],
  filter: "ALL",
  search: "",
  runSeq: 0,
};

function resetFilterState() {
  state.filter = "ALL";
  state.search = "";
  const searchEl = $("tableSearch");
  if (searchEl) searchEl.value = "";
  document.querySelectorAll("#tableFilters .filter-pill").forEach(p => {
    p.classList.toggle("active", p.dataset.filter === "ALL");
  });
  document.querySelectorAll(".loc-group-card").forEach(c => c.classList.remove("active-city"));
}

/* ---------------------- DOM SHORTCUTS ---------------------- */

const $ = (id) => document.getElementById(id);

/* =========================================================================
   1. COLLECTION — Parsing file JSON Instagram
   ========================================================================= */

function parseLoginActivityJson(jsonObj) {
  const history = jsonObj?.account_history_login_history;
  if (!Array.isArray(history)) {
    throw new Error("struktur JSON tidak sesuai, kunci 'account_history_login_history' tidak ditemukan.");
  }

  const entries = history.map((entry, idx) => {
    const smap = entry.string_map_data || {};
    const ipRaw = smap["Alamat IP"]?.value || smap["IP Address"]?.value || "";
    const uaRaw = smap["Agen Pengguna"]?.value || smap["User Agent"]?.value || "";
    const waktuTimestamp = smap["Waktu"]?.timestamp || smap["Time"]?.timestamp || 0;
    const titleTimestamp = entry.title ? Date.parse(entry.title) / 1000 : 0;

    // pakai timestamp Waktu/Time jika ada (epoch unix detik atau milidetik), fallback ke title (ISO string)
    const rawEpoch = waktuTimestamp > 0 ? Number(waktuTimestamp) : titleTimestamp;
    const epoch = Number.isFinite(rawEpoch) && rawEpoch > 1e12 ? Math.floor(rawEpoch / 1000) : rawEpoch;

    return {
      idx,
      timestamp: epoch,
      date: new Date(epoch * 1000),
      ip: ipRaw.trim(),
      isIpv6: ipRaw.includes(":"),
      userAgent: uaRaw,
      port: smap["Port"]?.value || "",
      langCode: smap["Kode Bahasa"]?.value || smap["Language Code"]?.value || "",
    };
  }).filter(e => e.timestamp > 0 && e.ip);

  // sort kronologis ASCENDING (penting untuk impossible travel & rapid login)
  entries.sort((a, b) => a.timestamp - b.timestamp);
  entries.forEach((e, i) => { e.idx = i; });

  if (entries.length <= 20) {
    throw new Error(`Minimal diperlukan lebih dari 20 riwayat login (> 20 sesi) agar analisis Auto-Baseline akurat. File ini hanya memuat ${entries.length} sesi.`);
  }

  return entries;
}

/* =========================================================================
   2. EXAMINATION — User-Agent parsing, SHA-256, Geolokasi
   ========================================================================= */

function parseDevice(ua) {
  if (!ua) return { type: "Tidak diketahui", os: "—", label: "Tidak diketahui" };

  if (ua.includes("Instagram") && ua.includes("iPhone")) {
    const iosMatch = ua.match(/iOS\s([\d_]+)/);
    return { type: "iPhone (App)", os: iosMatch ? `iOS ${iosMatch[1].replace(/_/g, ".")}` : "iOS", label: "iPhone — Instagram App" };
  }
  if (ua.includes("Instagram") && ua.includes("iPad")) {
    return { type: "iPad (App)", os: "iPadOS", label: "iPad — Instagram App" };
  }
  if (ua.includes("Instagram") && ua.includes("Android")) {
    return { type: "Android (App)", os: "Android", label: "Android — Instagram App" };
  }
  if (ua.includes("iPhone")) {
    return { type: "iPhone (Browser)", os: "iOS", label: "iPhone — Browser" };
  }
  if (ua.includes("Android")) {
    return { type: "Android (Browser)", os: "Android", label: "Android — Browser" };
  }
  if (ua.includes("Windows")) {
    const browser = ua.includes("Edg/") ? "Edge" : ua.includes("OPR/") ? "Opera" : ua.includes("Firefox/") ? "Firefox" : "Chrome";
    return { type: `Windows (${browser})`, os: "Windows", label: `Windows — ${browser}` };
  }
  if (ua.includes("Macintosh")) {
    const browser = ua.includes("Edg/") ? "Edge" : ua.includes("OPR/") ? "Opera" : ua.includes("Firefox/") ? "Firefox" : ua.includes("Chrome/") ? "Chrome" : "Safari";
    return { type: `Mac (${browser})`, os: "macOS", label: `Mac — ${browser}` };
  }
  if (ua.includes("Linux")) {
    return { type: "Linux (Browser)", os: "Linux", label: "Linux — Browser" };
  }
  return { type: "Lainnya", os: "—", label: "Perangkat lain" };
}

async function sha256Hex(text) {
  const enc = new TextEncoder().encode(text);
  const hashBuffer = await crypto.subtle.digest("SHA-256", enc);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
}

const geoCache = new Map();
const GEO_STORAGE_KEY = "instaforensic_geo_v1";
const GEO_STORAGE_TTL_MS = 24 * 60 * 60 * 1000;

function readPersistentGeoCache(ip) {
  try {
    if (typeof localStorage === "undefined") return null;
    const raw = localStorage.getItem(GEO_STORAGE_KEY);
    if (!raw) return null;
    const store = JSON.parse(raw);
    const entry = store && store[ip];
    if (!entry || !entry.data || !entry.data.resolved) return null;
    if (Date.now() - Number(entry.ts || 0) > GEO_STORAGE_TTL_MS) return null;
    return entry.data;
  } catch {
    return null;
  }
}

function writePersistentGeoCache(ip, data) {
  try {
    if (typeof localStorage === "undefined" || !data || !data.resolved) return;
    const raw = localStorage.getItem(GEO_STORAGE_KEY);
    const store = raw ? JSON.parse(raw) : {};
    store[ip] = { ts: Date.now(), data };
    const keys = Object.keys(store);
    if (keys.length > 200) {
      keys.sort((a, b) => (store[a]?.ts || 0) - (store[b]?.ts || 0));
      for (let i = 0; i < keys.length - 200; i++) delete store[keys[i]];
    }
    localStorage.setItem(GEO_STORAGE_KEY, JSON.stringify(store));
  } catch {
    // abaikan bila penyimpanan lokal penuh atau dibatasi mode privat
  }
}

async function fetchJsonWithTimeout(url, timeoutMs = 6500) {
  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
  try {
    const res = await fetch(url, ctrl ? { signal: ctrl.signal } : {});
    const data = await res.json().catch(() => null);
    return { ok: res.ok, data };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function geolocateIp(ip, isIpv6) {
  if (isIpv6) {
    return {
      resolved: false,
      fromCache: true,
      lat: null, lon: null,
      city: null, country: null,
      isp: null,
      isProxy: false,
      note: "IPv6 — tidak dapat diresolusi via API publik",
    };
  }

  if (geoCache.has(ip)) {
    return { ...geoCache.get(ip), fromCache: true };
  }

  const cachedStored = readPersistentGeoCache(ip);
  if (cachedStored) {
    geoCache.set(ip, cachedStored);
    return { ...cachedStored, fromCache: true };
  }

  // Provider 1 (utama): ipinfo.io — HTTPS CORS (*), kuota longgar, akurasi kota BGP tinggi + org ASN
  try {
    const { ok, data } = await fetchJsonWithTimeout(`https://ipinfo.io/${encodeURIComponent(ip)}/json`);
    const parts = typeof data?.loc === "string" ? data.loc.split(",") : [];
    const lat = Number(parts[0]);
    const lon = Number(parts[1]);
    if (ok && data && !data.bogon && Number.isFinite(lat) && Number.isFinite(lon)) {
      const out = {
        resolved: true,
        lat, lon,
        city: data.city || "Tidak diketahui",
        country: formatCountryName(data.country),
        isp: normalizeIsp(data.org),
        ...detectProxy(data.org || "", false),
        provider: "ipinfo.io",
        tzOffsetHours: ianaTzOffsetHours(data.timezone, lon),
        note: null,
      };
      geoCache.set(ip, out);
      writePersistentGeoCache(ip, out);
      return { ...out, fromCache: false };
    }
  } catch (err) {
    console.warn(`[GEO] ${ip} ipinfo.io gagal:`, err.message);
  }

  // Provider 2 (fallback 1): ipwho.is — HTTPS tanpa API key, membawa atribut security (proxy/vpn/tor) & ASN lengkap
  try {
    const { ok, data } = await fetchJsonWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`);
    if (ok && data && data.success !== false && data.latitude && data.longitude) {
      const secFlag = !!(data.security?.proxy || data.security?.vpn || data.security?.tor);
      const out = {
        resolved: true,
        lat: data.latitude, lon: data.longitude,
        city: data.city || "Tidak diketahui",
        country: data.country || "",
        isp: normalizeIsp(data.connection?.org || data.connection?.isp),
        ...detectProxy(`${data.connection?.org || ""} ${data.connection?.isp || ""} ${data.connection?.domain || ""} AS${data.connection?.asn || ""}`, secFlag),
        provider: "ipwho.is",
        tzOffsetHours: Number.isFinite(data.timezone?.offset) ? Math.round(data.timezone.offset / 3600) : Math.round(data.longitude / 15),
        note: null,
      };
      geoCache.set(ip, out);
      writePersistentGeoCache(ip, out);
      return { ...out, fromCache: false };
    }
  } catch (err) {
    console.warn(`[GEO] ${ip} ipwho.is gagal:`, err.message);
  }

  // Provider 3 (fallback 2): ipapi.co — HTTPS tanpa API key + pencocokan ASN/Organisasi
  try {
    const { ok, data } = await fetchJsonWithTimeout(`https://ipapi.co/${encodeURIComponent(ip)}/json/`);
    if (ok && data && !data.error && data.latitude && data.longitude) {
      const out = {
        resolved: true,
        lat: data.latitude, lon: data.longitude,
        city: data.city || "Tidak diketahui",
        country: data.country_name || "",
        isp: normalizeIsp(data.org),
        ...detectProxy(`${data.org || ""} ${data.asn || ""}`, false),
        provider: "ipapi.co",
        tzOffsetHours: ianaTzOffsetHours(data.timezone, data.longitude),
        note: null,
      };
      geoCache.set(ip, out);
      writePersistentGeoCache(ip, out);
      return { ...out, fromCache: false };
    }
  } catch (err) {
    console.warn(`[GEO] ${ip} ipapi.co gagal:`, err.message);
  }

  // Provider 4 (fallback 3): get.geojs.io — hanya dipakai bila memiliki atribut kota valid (hindari centroid negara)
  try {
    const { ok, data } = await fetchJsonWithTimeout(`https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`);
    const lat = Number(data?.latitude);
    const lon = Number(data?.longitude);
    const city = String(data?.city || "").trim();
    if (ok && data && city && Number.isFinite(lat) && Number.isFinite(lon)) {
      const out = {
        resolved: true,
        lat, lon,
        city,
        country: data.country || "",
        isp: normalizeIsp(data.organization_name || data.organization),
        ...detectProxy(`${data.organization_name || ""} AS${data.asn || ""}`, false),
        provider: "geojs.io",
        tzOffsetHours: Math.round(lon / 15),
        note: null,
      };
      geoCache.set(ip, out);
      writePersistentGeoCache(ip, out);
      return { ...out, fromCache: false };
    }
  } catch (err) {
    console.warn(`[GEO] ${ip} geojs.io gagal:`, err.message);
  }

  return {
    resolved: false, fromCache: false,
    lat: null, lon: null, city: null, country: null, isp: null, isProxy: false,
    note: "Lookup gagal — seluruh provider geolokasi tidak merespons",
  };
}

// Daftar kata kunci organisasi/ASN penyedia hosting, cloud, dan VPN (ISP profiling berbasis aturan)
const PROXY_ASN_KEYWORDS = [
  "vpn", "proxy", "hosting", "datacenter", "data center", "colocation",
  "dedicated server", "cloud server", "virtual server", "vps",
  "amazon", "aws", "google cloud", "azure", "oracle cloud", "alibaba", "tencent cloud",
  "digitalocean", "linode", "akamai", "vultr", "choopa", "ovh", "hetzner", "m247",
  "leaseweb", "contabo", "datacamp", "cloudflare", "nordvpn", "expressvpn", "surfshark",
  "mullvad", "proton", "private internet access", "tor exit", "frantech", "packethub",
  "idcloudhost", "dewaweb", "niagahoster", "biznet gio",
];

function detectProxy(orgText, apiFlag) {
  const t = orgText.toLowerCase();
  const kw = PROXY_ASN_KEYWORDS.find(k => t.includes(k));
  return { isProxy: apiFlag || !!kw, proxyReason: apiFlag ? "API" : (kw || null) };
}

function formatCountryName(codeOrName) {
  const raw = String(codeOrName || "").trim();
  if (!raw) return "";
  if (/^[A-Za-z]{2}$/.test(raw) && typeof Intl !== "undefined" && Intl.DisplayNames) {
    try {
      return new Intl.DisplayNames(["en"], { type: "region" }).of(raw.toUpperCase()) || raw;
    } catch (_) {
      return raw;
    }
  }
  return raw;
}

function ianaTzOffsetHours(tzName, fallbackLon) {
  if (tzName && typeof Intl !== "undefined" && Intl.DateTimeFormat) {
    try {
      const parts = new Intl.DateTimeFormat("en-US", { timeZone: tzName, timeZoneName: "shortOffset" }).formatToParts(new Date());
      const offText = parts.find(p => p.type === "timeZoneName")?.value || "";
      const m = offText.match(/GMT([+-])(\d{1,2})(?::(\d{2}))?/i);
      if (m) {
        const sign = m[1] === "-" ? -1 : 1;
        return sign * (Number(m[2]) + (Number(m[3] || 0) >= 30 ? 1 : 0));
      }
      if (/^GMT$/i.test(offText)) return 0;
    } catch (_) {}
  }
  return Math.round((Number(fallbackLon) || 0) / 15);
}

const ISP_NOISE_WORDS = new Set([
  "pt", "cv", "tbk", "ltd", "llc", "inc", "corp", "co", "gmbh", "sa", "persero",
  "group", "network", "networks", "communication", "communications", "telecom",
  "service", "services", "internet", "indonesia", "malaysia", "singapore",
  "global", "media", "technology", "technologies", "digital", "teknologi", "tidak", "diketahui"
]);

function extractIspTokens(ispName) {
  return String(ispName || "")
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, " ")
    .split(/\s+/)
    .filter(w => w.length >= 5 && !ISP_NOISE_WORDS.has(w));
}

function normalizeIsp(name) {
  if (!name) return "Tidak diketahui";
  return String(name)
    .replace(/^AS\d+\s+/i, "")
    .replace(/[().,]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function haversineKm(lat1, lon1, lat2, lon2) {
  const R = 6371;
  const dLat = (lat2 - lat1) * Math.PI / 180;
  const dLon = (lon2 - lon1) * Math.PI / 180;
  const a = Math.sin(dLat / 2) ** 2 +
    Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *
    Math.sin(dLon / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

/* =========================================================================
   3. ANALYSIS — Auto-Baseline Global & 8 Parameter Risk Scoring
   ========================================================================= */

function medianNum(arr) {
  if (!arr.length) return 0;
  const s = [...arr].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

function computeAutoBaseline(sessions) {
  const browserTz = -(new Date().getTimezoneOffset() / 60);
  const devFreq = {};
  sessions.forEach(s => {
    const dt = s.device?.type || "Lainnya";
    devFreq[dt] = (devFreq[dt] || 0) + 1;
  });
  const dominantDevice = Object.entries(devFreq).sort((a, b) => b[1] - a[1])[0]?.[0] || "Tidak diketahui";

  const resolved = sessions.filter(s => s.geo.resolved);
  if (!resolved.length) {
    return {
      anchorCountry: "", anchorLat: 0, anchorLon: 0,
      anchorTzHours: Number.isFinite(browserTz) ? Math.round(browserTz) : 7,
      trustedAutoIsps: [], dominantDevice
    };
  }

  const countryFreq = {};
  resolved.forEach(s => {
    const c = (s.geo.country || "").trim();
    if (c) countryFreq[c] = (countryFreq[c] || 0) + 1;
  });
  const anchorCountry = Object.entries(countryFreq).sort((a, b) => b[1] - a[1])[0]?.[0] || "";

  const homeCluster = anchorCountry ? resolved.filter(s => s.geo.country === anchorCountry) : resolved;
  const anchorLat = medianNum(homeCluster.map(s => s.geo.lat));
  const anchorLon = medianNum(homeCluster.map(s => s.geo.lon));

  const tzFreq = {};
  homeCluster.forEach(s => {
    const tz = Number.isFinite(s.geo.tzOffsetHours) ? s.geo.tzOffsetHours : Math.round(s.geo.lon / 15);
    tzFreq[tz] = (tzFreq[tz] || 0) + 1;
  });
  const topTz = Object.entries(tzFreq).sort((a, b) => b[1] - a[1])[0]?.[0];
  const anchorTzHours = topTz !== undefined ? Number(topTz) : Math.round(anchorLon / 15);

  const ispFreq = {};
  const ispTokenFreq = {};
  homeCluster.forEach(s => {
    if (s.geo.isProxy) return;
    const isp = (s.geo.isp || "").toLowerCase().trim();
    if (!isp || isp === "tidak diketahui") return;
    ispFreq[isp] = (ispFreq[isp] || 0) + 1;
    for (const tok of new Set(extractIspTokens(isp))) {
      ispTokenFreq[tok] = (ispTokenFreq[tok] || 0) + 1;
    }
  });
  const minCount = homeCluster.length <= 1 ? 1 : 2;
  let trustedAutoIsps = Object.entries(ispFreq)
    .filter(([, count]) => count >= minCount)
    .map(([isp]) => isp);
  if (!trustedAutoIsps.length) {
    const topIsp = Object.entries(ispFreq).sort((a, b) => b[1] - a[1])[0]?.[0];
    if (topIsp) trustedAutoIsps = [topIsp];
  }
  const trustedIspTokens = Object.entries(ispTokenFreq)
    .filter(([, count]) => count >= minCount)
    .map(([tok]) => tok);

  return { anchorCountry, anchorLat, anchorLon, anchorTzHours, trustedAutoIsps, trustedIspTokens, dominantDevice };
}

function isHomeBase(geo, autoBase) {
  if (!geo?.resolved || !autoBase) return true;
  const anchorCountry = (autoBase.anchorCountry || "").trim().toLowerCase();
  const geoCountry = (geo.country || "").trim().toLowerCase();
  if (anchorCountry && geoCountry && anchorCountry === geoCountry) return true;
  const distFromAnchor = haversineKm(autoBase.anchorLat, autoBase.anchorLon, geo.lat, geo.lon);
  return distFromAnchor <= 500;
}

function isTrustedIsp(ispName, autoBase) {
  if (!ispName) return false;
  const i = ispName.toLowerCase();
  if (!autoBase || !autoBase.trustedAutoIsps.length) return true;
  if (autoBase.trustedAutoIsps.some(t => i.includes(t) || t.includes(i))) return true;
  const toks = extractIspTokens(i);
  if (autoBase.trustedIspTokens?.length && toks.some(tk => autoBase.trustedIspTokens.includes(tk))) {
    return true;
  }
  return false;
}

function scoreSessions(sessions) {
  const seenDevices = new Set();
  const seenIps = new Set();
  const autoBase = computeAutoBaseline(sessions);
  state.autoBaseline = autoBase;

  sessions.forEach((s, i) => {
    let score = 0;
    const flags = [];
    s.travelDistKm = null;
    s.travelSpeedKmh = null;
    s.travelDeltaMin = null;
    s.travelPrevPlace = null;
    s.homeDistKm = (s.geo.resolved && autoBase)
      ? haversineKm(autoBase.anchorLat, autoBase.anchorLon, s.geo.lat, s.geo.lon)
      : null;

    // --- baseline check: perangkat baru ---
    const deviceKey = s.device.type;
    const isNewDevice = !seenDevices.has(deviceKey);
    if (isNewDevice && i > 0) { // entri pertama jadi baseline, bukan "baru"
      score += RISK_WEIGHTS.newDevice;
      flags.push({ label: "Perangkat Baru", weight: RISK_WEIGHTS.newDevice, level: "med" });
    }
    seenDevices.add(deviceKey);

    // --- baseline check: IP baru ---
    const isNewIp = !seenIps.has(s.ip);
    if (isNewIp && i > 0) {
      score += RISK_WEIGHTS.newIp;
      flags.push({ label: "IP Baru", weight: RISK_WEIGHTS.newIp, level: "low" });
    }
    seenIps.add(s.ip);

    // --- proxy / VPN ---
    if (s.geo.isProxy) {
      score += RISK_WEIGHTS.proxy;
      flags.push({ label: `Proxy/VPN/Hosting (${s.geo.proxyReason})`, weight: RISK_WEIGHTS.proxy, level: "high" });
    }

    // --- jam tidak wajar 01:00-04:59 (waktu lokal sesuai zona waktu file/sesi) ---
    const tzHours = Number.isFinite(s.geo?.tzOffsetHours) ? s.geo.tzOffsetHours : (autoBase?.anchorTzHours ?? 7);
    const localHour = ((s.date.getUTCHours() + tzHours) % 24 + 24) % 24;
    if (localHour >= 1 && localHour < 5) {
      score += RISK_WEIGHTS.oddHour;
      const tzLabel = `UTC${tzHours >= 0 ? "+" : ""}${tzHours}`;
      flags.push({ label: `Login Jam ${String(localHour).padStart(2, "0")}:xx (${tzLabel})`, weight: RISK_WEIGHTS.oddHour, level: "med" });
    }

    // --- rapid login: <5 menit dari sesi sebelumnya ---
    if (i > 0) {
      const prev = sessions[i - 1];
      const deltaMin = (s.timestamp - prev.timestamp) / 60;
      if (deltaMin >= 0 && deltaMin < 5) {
        score += RISK_WEIGHTS.rapidLogin;
        flags.push({ label: "Login Cepat (<5mnt)", weight: RISK_WEIGHTS.rapidLogin, level: "med" });
      }
    }

    // --- lokasi luar home base (manual atau rumus Auto-Baseline global) ---
    if (s.geo.resolved && !isHomeBase(s.geo, autoBase)) {
      score += RISK_WEIGHTS.outsideHomeBase;
      const distLabel = s.homeDistKm !== null ? ` (${Math.round(s.homeDistKm)} km)` : "";
      flags.push({ label: `Luar Wilayah Asal${distLabel}`, weight: RISK_WEIGHTS.outsideHomeBase, level: "med" });
    }

    // --- ISP tidak terpercaya ---
    if (s.geo.resolved && !isTrustedIsp(s.geo.isp, autoBase)) {
      score += RISK_WEIGHTS.untrustedIsp;
      flags.push({ label: "ISP Tidak Terpercaya", weight: RISK_WEIGHTS.untrustedIsp, level: "med" });
    }

    // --- impossible travel: dibandingkan dengan sesi resolvable sebelumnya ---
    if (s.geo.resolved) {
      // cari sesi sebelumnya (mundur) yang juga resolved
      for (let j = i - 1; j >= 0; j--) {
        const p = sessions[j];
        if (!p.geo.resolved) continue;
        const distKm = haversineKm(p.geo.lat, p.geo.lon, s.geo.lat, s.geo.lon);
        const deltaHour = (s.timestamp - p.timestamp) / 3600;
        s.travelDistKm = distKm;
        s.travelDeltaMin = (s.timestamp - p.timestamp) / 60;
        s.travelPrevPlace = `${p.geo.city}, ${p.geo.country}`;
        if (deltaHour <= 0) break;
        const speedKmh = distKm / deltaHour;
        s.travelSpeedKmh = speedKmh;
        if (distKm > 200 && speedKmh > 800) {
          score += RISK_WEIGHTS.impossibleTravel;
          flags.push({ label: `Impossible Travel (${Math.round(distKm)}km/${Math.round(speedKmh)}km/j)`, weight: RISK_WEIGHTS.impossibleTravel, level: "high" });
        }
        break; // hanya bandingkan dengan sesi resolved terdekat sebelumnya
      }
    }

    score = Math.min(score, 100);
    let level = "LOW";
    if (score >= RISK_THRESHOLDS.HIGH) level = "HIGH";
    else if (score >= RISK_THRESHOLDS.MEDIUM) level = "MEDIUM";

    s.score = score;
    s.level = level;
    s.flags = flags;
    s.isNewDevice = isNewDevice && i > 0;
    s.isNewIp = isNewIp && i > 0;
  });

  return sessions;
}

/* =========================================================================
   PIPELINE — jalankan semua tahap berurutan
   ========================================================================= */

async function runPipeline(jsonObj, runId = state.runSeq) {
  const loader = $("loader");
  const loaderText = $("loaderText");
  const progressWrap = $("progressWrap");
  const progressFill = $("progressFill");
  const cmdTracer = $("cmdTracer");

  loader.classList.remove("hidden");
  progressWrap.classList.remove("hidden");
  if (cmdTracer) {
    cmdTracer.classList.remove("hidden");
    $("cmdOutput").innerHTML = ""; // reset
  }

  cmdLog("[Collection] Berkas dimuat ke memori peramban.", "info");
  if (state.fileHash) cmdLog(`[Collection] SHA-256 berkas: ${state.fileHash}`, "info");
  cmdLog("[Info] Mengaktifkan Auto-Baseline Global (negara dominan, koordinat median, zona waktu, & ISP berulang otomatis dari isi berkas).", "info");

  // 1. Collection
  const entries = parseLoginActivityJson(jsonObj);
  if (runId !== state.runSeq) return;
  state.rawEntries = entries;
  cmdLog(`[Examination] ${entries.length} entri login berhasil diekstrak.`, "info");

  // 2. Examination — enrich tiap entri (device, hash, geo)
  const sessions = [];
  for (let i = 0; i < entries.length; i++) {
    if (runId !== state.runSeq) return;
    const e = entries[i];
    loaderText.textContent = `Memeriksa sesi ${i + 1} dari ${entries.length}…`;
    progressFill.style.width = `${Math.round(((i) / entries.length) * 90)}%`;

    const device = parseDevice(e.userAgent);
    const hashInput = `${e.ip}|${e.timestamp}|${e.userAgent}`;
    const hash = await sha256Hex(hashInput);
    if (runId !== state.runSeq) return;

    cmdLog(`[Examination] Sesi ${i+1}/${entries.length} · IP ${e.ip} · ${device.label}`, "info");
    cmdLog(`[Examination] Hash sesi: ${hash}`, "info");

    const geo = await geolocateIp(e.ip, e.isIpv6);
    if (runId !== state.runSeq) return;
    if (geo.resolved) cmdLog(`[Analysis] Geolokasi (${geo.provider || "cache"}): ${geo.city}, ${geo.country} · ${geo.isp}`, "info");
    else cmdLog(`[Analysis] Geolokasi dilewati: ${geo.note}`, "warn");
    if (geo.isProxy) cmdLog(`[Analysis] Terindikasi proxy/VPN/hosting (${geo.proxyReason}).`, "warn");

    sessions.push({
      ...e,
      device,
      hash,
      geo,
    });

    if (!e.isIpv6 && !geo.fromCache) {
      await new Promise(r => setTimeout(r, 800));
      if (runId !== state.runSeq) return;
    }
  }

  // 3. Analysis — scoring
  if (runId !== state.runSeq) return;
  cmdLog("[Analysis] Menilai seluruh sesi terhadap 8 parameter risiko.", "info");
  loaderText.textContent = "Menghitung skor risiko…";
  progressFill.style.width = "95%";
  scoreSessions(sessions);
  if (state.autoBaseline) {
    const abCoords = Number.isFinite(state.autoBaseline.anchorLat)
      ? ` (${state.autoBaseline.anchorLat.toFixed(2)}, ${state.autoBaseline.anchorLon.toFixed(2)})`
      : "";
    cmdLog(`[Analysis] Auto-Baseline Global: ${state.autoBaseline.anchorCountry || "Global"}${abCoords}`, "info");
  }

  // urutkan tampilan: terbaru dulu & bersihkan filter sisa berkas lama
  state.sessions = [...sessions].sort((a, b) => b.timestamp - a.timestamp);
  resetFilterState();

  progressFill.style.width = "100%";
  await new Promise(r => setTimeout(r, 300));
  if (runId !== state.runSeq) return;
  loader.classList.add("hidden");
  progressWrap.classList.add("hidden");

  // 4. Reporting — render
  const nHigh = sessions.filter(s => s.level === "HIGH").length;
  cmdLog(`[Reporting] Selesai. ${sessions.length} sesi dinilai, ${nHigh} sesi berisiko tinggi.`, nHigh ? "warn" : "info");
  renderAll();
  $("results").scrollIntoView({ behavior: "smooth", block: "start" });
}

/* =========================================================================
   4. REPORTING — render ke UI
   ========================================================================= */

function fmtDateTime(date) {
  return date.toLocaleString("id-ID", {
    day: "2-digit", month: "short", year: "numeric",
    hour: "2-digit", minute: "2-digit",
  });
}

function renderAll() {
  $("results").classList.remove("hidden");
  $("landingGuide")?.classList.add("hidden");
  renderVerdict();
  renderAutoBaselineBar();
  renderStatStrip();
  renderMap();
  renderLocationGroupPanel();
  renderTable();
  renderLocationPanel();

  try {
    if (typeof Chart === "undefined") {
      throw new Error("Library Chart.js belum termuat dari CDN.");
    }
    renderCharts();
  } catch (err) {
    console.warn("Chart gagal dirender:", err.message);
    const chartsSection = document.querySelector("#chartIsp")?.closest(".section");
    if (chartsSection) {
      chartsSection.innerHTML = `
        <div class="section-head"><div><span class="eyebrow">Analysis</span><h2>Visualisasi Pola</h2></div></div>
        <div class="card" style="text-align:center; color:var(--text-faint); padding:40px;">
          Grafik tidak dapat dimuat karena pustaka Chart.js gagal diunduh. Tabel bukti, peta, dan unduhan PDF tetap dapat digunakan. Muat ulang halaman untuk mencoba kembali.
        </div>
      `;
    }
  }
}

function renderVerdict() {
  const sessions = state.sessions;
  const high = sessions.filter(s => s.level === "HIGH").length;
  const med = sessions.filter(s => s.level === "MEDIUM").length;
  const low = sessions.filter(s => s.level === "LOW").length;
  const maxScore = Math.max(...sessions.map(s => s.score), 0);

  $("countHigh").textContent = high;
  $("countMed").textContent = med;
  $("countLow").textContent = low;

  // Animasi angka skor & cincin SVG progress
  const arc = $("verdictArc");
  if (arc) {
    const circ = 276.46;
    arc.style.strokeDashoffset = circ;
    requestAnimationFrame(() => {
      arc.style.strokeDashoffset = circ - (circ * Math.min(maxScore, 100)) / 100;
    });
  }
  const scoreEl = $("verdictScore");
  let cur = 0;
  const step = Math.max(1, Math.ceil(maxScore / 22));
  clearInterval(scoreEl._animTimer);
  if (maxScore === 0) {
    scoreEl.textContent = "0";
  } else {
    scoreEl._animTimer = setInterval(() => {
      cur = Math.min(maxScore, cur + step);
      scoreEl.textContent = cur;
      if (cur >= maxScore) clearInterval(scoreEl._animTimer);
    }, 24);
  }

  const card = $("verdictCard");
  card.classList.remove("safe", "warn", "danger");

  let statusText, headline, desc, cls;
  if (high > 0) {
    cls = "danger";
    statusText = "Terindikasi Akses Tidak Sah";
    headline = `Terdapat ${high} sesi login berisiko tinggi`;
    desc = `Sesi tersebut memenuhi beberapa indikator anomali sekaligus, misalnya perangkat yang belum dikenal, lokasi di luar kota asal, atau perpindahan lokasi yang tidak mungkin ditempuh dalam selang waktunya. Pemilik akun disarankan mengganti kata sandi dan meninjau sesi aktif.`;
  } else if (med > 0) {
    cls = "warn";
    statusText = "Perlu Verifikasi";
    headline = `Terdapat ${med} sesi login yang perlu diverifikasi`;
    desc = `Sesi tersebut memenuhi satu atau dua indikator anomali, tetapi belum cukup untuk disimpulkan sebagai akses ilegal. Konfirmasikan kepada pemilik akun apakah sesi tersebut dilakukan olehnya.`;
  } else {
    cls = "safe";
    statusText = "Aman";
    headline = "Tidak ditemukan indikasi akses ilegal";
    desc = `Seluruh ${sessions.length} sesi login sesuai dengan kebiasaan akun Anda dari sisi perangkat, lokasi, dan waktu akses.`;
  }
  card.classList.add(cls);
  $("verdictStatus").querySelector("span:last-child").textContent = statusText;
  $("verdictHeadline").textContent = headline;
  $("verdictDesc").textContent = desc;
}

function renderAutoBaselineBar() {
  const bar = $("autoBaselineBar");
  if (!bar) return;
  const ab = state.autoBaseline;
  if (!ab) { bar.classList.add("hidden"); return; }

  const tz = ab.anchorTzHours ?? 7;
  const tzStr = `UTC${tz >= 0 ? "+" : ""}${tz}`;
  const regionLabel = ab.anchorCountry && Number.isFinite(ab.anchorLat)
    ? `${escHtml(ab.anchorCountry)} (${ab.anchorLat.toFixed(2)}, ${ab.anchorLon.toFixed(2)})`
    : escHtml(ab.anchorCountry || "Global");
  const ispLabel = ab.trustedAutoIsps.length ? escHtml(ab.trustedAutoIsps.slice(0, 2).join(", ")) : "Otomatis dari riwayat";

  bar.innerHTML = `
    <span class="bs-tag">Pola Kebiasaan Akun</span>
    <span>Wilayah Asal: <b>${regionLabel}</b></span>
    <span>Zona Waktu: <b>${tzStr}</b></span>
    <span>Jaringan Utama: <b>${ispLabel}</b></span>
    <span>Perangkat Utama: <b>${escHtml(ab.dominantDevice || "—")}</b></span>
  `;
  bar.classList.remove("hidden");
}

function renderStatStrip() {
  const sessions = state.sessions;
  const totalSessions = sessions.length;
  const uniqueIps = new Set(sessions.map(s => s.ip)).size;
  const uniqueDevices = new Set(sessions.map(s => s.device.type)).size;
  const unresolvedCount = sessions.filter(s => !s.geo.resolved).length;

  const stats = [
    { label: "Total sesi login", value: totalSessions, sub: `${fmtDateTime(sessions[sessions.length-1].date).split(",")[0]} s.d. ${fmtDateTime(sessions[0].date).split(",")[0]}` },
    { label: "Alamat IP unik", value: uniqueIps, sub: `dari ${totalSessions} sesi` },
    { label: "Jenis perangkat", value: uniqueDevices, sub: "dari catatan perangkat" },
    { label: "Lokasi belum diketahui", value: unresolvedCount, sub: "umumnya alamat IPv6" },
  ];

  $("statStrip").innerHTML = stats.map((s, idx) => `
    <div class="card stat-card">
      <div class="stat-label">${s.label}</div>
      <div class="stat-value" id="statVal${idx}" data-target="${s.value}">0</div>
      <div class="stat-sub">${s.sub}</div>
    </div>
  `).join("");

  stats.forEach((s, idx) => {
    const el = $(`statVal${idx}`);
    if (!el) return;
    let cur = 0;
    const step = Math.max(1, Math.ceil(s.value / 16));
    if (s.value === 0) { el.textContent = "0"; return; }
    const timer = setInterval(() => {
      cur = Math.min(s.value, cur + step);
      el.textContent = cur;
      if (cur >= s.value) clearInterval(timer);
    }, 26);
  });
}

function riskColor(level) {
  if (level === "HIGH") return "#ef4444";
  if (level === "MEDIUM") return "#f59e0b";
  return "#10b981";
}

function renderLocationGroupPanel() {
  const groups = {}; // key -> { label, country, sessions: [] }
  const UNRESOLVED_KEY = "__unresolved__";

  state.sessions.forEach(s => {
    let key, label, country;
    if (s.geo.resolved) {
      key = `${s.geo.city}|${s.geo.country}`;
      label = s.geo.city;
      country = s.geo.country;
    } else {
      key = UNRESOLVED_KEY;
      label = "Lokasi Belum Diketahui";
      country = "Menggunakan alamat IPv6";
    }
    if (!groups[key]) groups[key] = { label, country, sessions: [], isUnresolved: key === UNRESOLVED_KEY };
    groups[key].sessions.push(s);
  });

  // urutkan: lokasi resolved dulu (descending jumlah login), unresolved selalu di akhir
  const sortedGroups = Object.values(groups).sort((a, b) => {
    if (a.isUnresolved) return 1;
    if (b.isUnresolved) return -1;
    return b.sessions.length - a.sessions.length;
  });

  const cardsHtml = sortedGroups.map(g => {
    // urutkan dot: HIGH dulu, lalu MEDIUM, lalu LOW (paling mencolok duluan)
    const order = { HIGH: 0, MEDIUM: 1, LOW: 2 };
    const sortedSessions = [...g.sessions].sort((a, b) => order[a.level] - order[b.level]);
    const dotsHtml = sortedSessions.map(s => `<span class="dot ${s.level}" title="${fmtDateTime(s.date)} · ${s.level} · skor ${s.score}"></span>`).join("");

    const high = g.sessions.filter(s => s.level === "HIGH").length;
    const med = g.sessions.filter(s => s.level === "MEDIUM").length;
    const low = g.sessions.filter(s => s.level === "LOW").length;

    const firstGeo = g.sessions.find(s => s.geo.resolved);
    const latAttr = firstGeo ? `data-lat="${firstGeo.geo.lat}" data-lon="${firstGeo.geo.lon}"` : "";
    const cityFilterAttr = g.isUnresolved ? "" : escHtml(g.label);

    return `
      <div class="loc-group-card ${g.isUnresolved ? "is-unresolved" : ""}" data-city="${cityFilterAttr}" ${latAttr} title="Klik untuk memfokuskan peta &amp; menyaring tabel">
        <div class="lgc-top">
          <div class="lgc-place">${escHtml(g.label)}<span class="country">${escHtml(g.country)}</span></div>
          <div class="lgc-count"><b>${g.sessions.length}</b>login</div>
        </div>
        <div class="lgc-dots">${dotsHtml}</div>
        <div class="lgc-breakdown">
          <span><b>${low}</b> low</span>
          <span><b>${med}</b> medium</span>
          <span><b>${high}</b> high</span>
        </div>
      </div>
    `;
  }).join("");

  $("locationGroupPanel").innerHTML = cardsHtml;
  document.querySelectorAll(".loc-group-card").forEach(card => {
    card.addEventListener("click", () => {
      const city = card.dataset.city || "";
      const lat = Number(card.dataset.lat);
      const lon = Number(card.dataset.lon);
      document.querySelectorAll(".loc-group-card").forEach(c => c.classList.remove("active-city"));
      if (state.search.toLowerCase() === city.toLowerCase() && city) {
        state.search = "";
        if ($("tableSearch")) $("tableSearch").value = "";
        renderTable();
        showToast("Filter kota dihapus.");
        return;
      }
      card.classList.add("active-city");
      if (city && $("tableSearch")) {
        state.search = city;
        $("tableSearch").value = city;
        state.filter = "ALL";
        document.querySelectorAll("#tableFilters .filter-pill").forEach(p => {
          p.classList.toggle("active", p.dataset.filter === "ALL");
        });
        renderTable();
        showToast(`Menyaring sesi pada wilayah ${city}`);
      } else if (!city) {
        state.filter = "IPV6";
        state.search = "";
        if ($("tableSearch")) $("tableSearch").value = "";
        document.querySelectorAll("#tableFilters .filter-pill").forEach(p => {
          p.classList.toggle("active", p.dataset.filter === "IPV6");
        });
        renderTable();
        showToast("Menampilkan sesi dengan alamat IPv6 (lokasi belum dapat dipetakan).");
      }
      if (state.map && Number.isFinite(lat) && Number.isFinite(lon)) {
        state.map.flyTo([lat, lon], 9, { duration: 0.9 });
      }
    });
  });
}

function renderLocationPanel() {
  const cards = state.sessions.map(s => {
    const placeHtml = s.geo.resolved
      ? `<div class="loc-place">${escHtml(s.geo.city)}, ${escHtml(s.geo.country)}</div>`
      : `<div class="loc-place unresolved">${escHtml(s.geo.note || "Lokasi tidak teresolusi")}</div>`;
    const ispLine = s.geo.resolved ? escHtml(s.geo.isp) : (s.isIpv6 ? "IPv6 — ISP tidak dapat dipastikan" : "ISP tidak dapat dipastikan");

    return `
      <div class="loc-card ${s.level}" onclick="openSessionModal(${s.idx})" title="Klik untuk melihat detail sesi">
        <div class="loc-score">${s.level} · ${s.score}</div>
        <div class="loc-top">
          <span class="loc-dot"></span>
          <span class="loc-time">${escHtml(fmtDateTime(s.date))}</span>
        </div>
        ${placeHtml}
        <div class="loc-meta">${ispLine}</div>
        <div class="loc-meta" style="margin-top:3px;">${escHtml(s.device.label)} · ${escHtml(s.ip)}</div>
      </div>
    `;
  }).join("");
  $("locationPanel").innerHTML = cards;
}

function renderMap() {
  if (state.map) {
    state.map.remove();
    state.map = null;
  }
  if (typeof L === "undefined") {
    const mapEl = $("map");
    if (mapEl) {
      mapEl.innerHTML = `<div style="display:flex;align-items:center;justify-content:center;height:100%;padding:24px;text-align:center;color:var(--text-faint);font-size:13px;">Peta interaktif (Leaflet.js) gagal dimuat dari CDN. Tabel sesi, grafik, dan unduhan PDF tetap berfungsi normal.</div>`;
    }
    return;
  }
  state.map = L.map("map", { scrollWheelZoom: false }).setView([20, 0], 2);

  const primaryTiles = L.tileLayer("https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}", {
    attribution: 'Tiles &copy; Esri &mdash; Esri, HERE, Garmin, OpenStreetMap contributors',
    maxZoom: 18,
  }).addTo(state.map);
  let tileFallbackUsed = false;
  primaryTiles.on("tileerror", () => {
    if (tileFallbackUsed || !state.map) return;
    tileFallbackUsed = true;
    L.tileLayer("https://server.arcgisonline.com/ArcGIS/rest/services/World_Topo_Map/MapServer/tile/{z}/{y}/{x}", {
      attribution: 'Tiles &copy; Esri',
      maxZoom: 18,
    }).addTo(state.map);
  });

  const resolved = state.sessions.filter(s => s.geo.resolved);
  // Urutkan eksplisit secara kronologis (sesi terlama #1 -> sesi terbaru #N)
  const chronoResolved = [...resolved].sort((a, b) => a.timestamp - b.timestamp);
  const bounds = [];
  const routePoints = [];

  chronoResolved.forEach((s, idx) => {
    const color = riskColor(s.level);
    const marker = L.circleMarker([s.geo.lat, s.geo.lon], {
      radius: 9,
      fillColor: color,
      color: "#0a0a0a",
      weight: 2,
      fillOpacity: 0.85,
    }).addTo(state.map);

    const havLine = s.travelDistKm !== null
      ? `Haversine: ${s.travelDistKm.toFixed(1)} km${s.travelSpeedKmh !== null ? ` (${s.travelSpeedKmh.toFixed(1)} km/jam)` : ""}<br>`
      : "";
    marker.bindPopup(`
      <b>${escHtml(fmtDateTime(s.date))}</b><br>
      <small style="color:#ff6ba1">Urutan Rute: #${idx + 1} dari ${chronoResolved.length} (Terlama &rarr; Terbaru)</small><br>
      ${escHtml(s.geo.city)}, ${escHtml(s.geo.country)} <small style="color:#a1a1aa">(${escHtml(s.geo.provider || "API")})</small><br>
      ISP: ${escHtml(s.geo.isp)}<br>
      IP: ${escHtml(s.ip)}<br>
      ${havLine}
      Perangkat: ${escHtml(s.device.label)}<br>
      <small style="color:#71717a">*Kota berdasar alokasi IP ISP, bukan GPS.</small><br>
      <span class="popup-risk" style="background:${color}22; color:${color};">${s.level} · ${s.score}</span>
    `);
    const pt = [s.geo.lat, s.geo.lon];
    bounds.push(pt);
    const prevPt = routePoints[routePoints.length - 1];
    if (!prevPt || prevPt[0] !== pt[0] || prevPt[1] !== pt[1]) {
      routePoints.push(pt);
    }
  });

  // DRAW VISUAL ROUTE (POLYLINE KRONOLOGIS: TERLAMA -> TERBARU)
  if (routePoints.length > 1) {
    const routeLine = L.polyline(routePoints, {
      color: '#ff2d78',
      weight: 2.5,
      opacity: 0.85,
      dashArray: '8, 10',
      lineCap: 'round',
      className: 'visual-route-line'
    }).addTo(state.map);
    
    // Setup Switch Logic
    const toggleRoute = $("toggleRoute");
    if(toggleRoute) {
      // initial state
      if(!toggleRoute.checked) state.map.removeLayer(routeLine);
      
      toggleRoute.onchange = (e) => {
        if(e.target.checked) {
          routeLine.addTo(state.map);
        } else {
          state.map.removeLayer(routeLine);
        }
      };
    }
  }

  if (bounds.length > 0) {
    state.map.fitBounds(bounds, { padding: [40, 40], maxZoom: 9 });
  }
  setTimeout(() => { if (state.map) state.map.invalidateSize(); }, 90);

  // catatan IPv6 unresolved sebagai info, bukan marker (tidak punya koordinat)
}

function renderTable() {
  const q = state.search.trim().toLowerCase();
  const filtered = state.sessions.filter(s => {
    if (state.filter === "HIGH" && s.level !== "HIGH") return false;
    if (state.filter === "MEDIUM" && s.level !== "MEDIUM") return false;
    if (state.filter === "LOW" && s.level !== "LOW") return false;
    if (state.filter === "IPV6" && !s.isIpv6) return false;
    if (q) {
      const hay = `${s.ip} ${s.geo.city || ""} ${s.geo.country || ""} ${s.geo.isp || ""} ${s.device.label} ${s.flags.map(f => f.label).join(" ")}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    $("tableBody").innerHTML = `<tr><td colspan="8" style="text-align:center; padding:24px; color:var(--text-faint);">Tidak ada sesi yang cocok dengan filter saat ini.</td></tr>`;
    return;
  }

  const rows = filtered.map(s => {
    const locLabel = s.geo.resolved
      ? `${escHtml(s.geo.city)}, ${escHtml(s.geo.country)}`
      : `<span class="ip-unresolved">${escHtml(s.geo.note || "Tidak teresolusi")}</span>`;
    const ispLabel = s.geo.resolved ? escHtml(s.geo.isp) : `<span class="ip-unresolved">—</span>`;

    const flagsHtml = s.flags.length
      ? s.flags.map(f => `<span class="flag-badge ${f.level}">${escHtml(f.label)}</span>`).join("")
      : `<span class="flag-badge low">Normal</span>`;

    return `
      <tr onclick="openSessionModal(${s.idx})" title="Klik untuk melihat detail artefak & hash lengkap">
        <td class="strong">${escHtml(fmtDateTime(s.date))}</td>
        <td class="mono">${escHtml(s.ip)}</td>
        <td>${ispLabel}</td>
        <td>${locLabel}</td>
        <td>${escHtml(s.device.label)}</td>
        <td>${flagsHtml}</td>
        <td><span class="risk-pill ${s.level}">${s.level} · ${s.score}</span></td>
        <td class="mono">${s.hash.slice(0, 8)}</td>
      </tr>
    `;
  }).join("");
  $("tableBody").innerHTML = rows;
}

function destroyChart(key) {
  if (state.charts[key]) {
    state.charts[key].destroy();
    delete state.charts[key];
  }
}

function renderCharts() {
  const sessions = state.sessions;
  const palette = ["#ff2d78", "#f59e0b", "#10b981", "#60a5fa", "#a78bfa", "#71717a"];

  // --- ISP distribution ---
  const ispCounts = {};
  sessions.forEach(s => {
    const key = s.geo.resolved ? s.geo.isp : "Tidak teresolusi (IPv6)";
    ispCounts[key] = (ispCounts[key] || 0) + 1;
  });
  destroyChart("isp");
  state.charts.isp = new Chart($("chartIsp"), {
    type: "bar",
    data: {
      labels: Object.keys(ispCounts),
      datasets: [{ data: Object.values(ispCounts), backgroundColor: "#ff2d78", borderRadius: 6 }],
    },
    options: chartOptions(false),
  });

  // --- Device distribution ---
  const deviceCounts = {};
  sessions.forEach(s => { deviceCounts[s.device.type] = (deviceCounts[s.device.type] || 0) + 1; });
  destroyChart("device");
  state.charts.device = new Chart($("chartDevice"), {
    type: "doughnut",
    data: {
      labels: Object.keys(deviceCounts),
      datasets: [{ data: Object.values(deviceCounts), backgroundColor: palette, borderWidth: 0 }],
    },
    options: chartOptions(true),
  });

  // --- Hour distribution (menyesuaikan zona waktu file/sesi) ---
  const hourCounts = new Array(24).fill(0);
  sessions.forEach(s => {
    const tzHours = Number.isFinite(s.geo?.tzOffsetHours) ? s.geo.tzOffsetHours : (state.autoBaseline?.anchorTzHours ?? 7);
    const h = ((s.date.getUTCHours() + tzHours) % 24 + 24) % 24;
    hourCounts[h]++;
  });
  destroyChart("hour");
  state.charts.hour = new Chart($("chartHour"), {
    type: "bar",
    data: {
      labels: hourCounts.map((_, h) => `${String(h).padStart(2,"0")}:00`),
      datasets: [{ data: hourCounts, backgroundColor: hourCounts.map((_, h) => (h>=1 && h<5) ? "#ef4444" : "rgba(255, 45, 120, 0.65)"), borderRadius: 4 }],
    },
    options: chartOptions(false),
  });

  // --- Risk distribution ---
  const riskCounts = {
    HIGH: sessions.filter(s => s.level === "HIGH").length,
    MEDIUM: sessions.filter(s => s.level === "MEDIUM").length,
    LOW: sessions.filter(s => s.level === "LOW").length,
  };
  destroyChart("risk");
  state.charts.risk = new Chart($("chartRisk"), {
    type: "doughnut",
    data: {
      labels: ["High", "Medium", "Low"],
      datasets: [{ data: [riskCounts.HIGH, riskCounts.MEDIUM, riskCounts.LOW], backgroundColor: ["#ef4444", "#f59e0b", "#10b981"], borderWidth: 0 }],
    },
    options: chartOptions(true),
  });
}

function chartOptions(isDoughnut) {
  Chart.defaults.font.family = "IBM Plex Sans";
  return {
    responsive: true,
    maintainAspectRatio: true,
    plugins: {
      legend: {
        display: isDoughnut,
        position: "bottom",
        labels: { color: "#a1a1aa", font: { family: "IBM Plex Sans", size: 11 }, padding: 12 },
      },
    },
    scales: isDoughnut ? {} : {
      x: { ticks: { color: "#71717a", font: { size: 10 } }, grid: { display: false } },
      y: { ticks: { color: "#71717a", font: { size: 10 }, precision: 0 }, grid: { color: "#1f1f27" } },
    },
  };
}

/* =========================================================================
   EVENT HANDLERS
   ========================================================================= */

const dropzone = $("dropzone");
const fileInput = $("fileInput");

dropzone.addEventListener("click", (e) => { if (!e.target.closest("#cmdTracer")) fileInput.click(); });

dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("drag"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("drag");
  if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
});

fileInput.addEventListener("change", (e) => {
  if (e.target.files.length) handleFile(e.target.files[0]);
});

function showToast(msg, durationMs = 3800) {
  const el = $("toastBox");
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add("hidden"), durationMs);
}

function handleFile(file) {
  const fname = (file.name || "").toLowerCase();
  const ftype = (file.type || "").toLowerCase();
  if (!fname.endsWith(".json") || (ftype && !ftype.includes("json") && ftype !== "text/plain")) {
    showToast("File ditolak: sistem hanya menerima berkas .json (format lain seperti .html tidak dapat diproses).");
    fileInput.value = "";
    return;
  }
  if (file.size === 0) {
    showToast("File ditolak: berkas JSON kosong dan tidak memuat riwayat login.");
    fileInput.value = "";
    return;
  }
  const reader = new FileReader();
  reader.onload = (ev) => processText(file.name, ev.target.result);
  reader.onerror = () => showToast("Gagal membaca berkas dari perangkat. Pastikan izin baca file tersedia.");
  reader.readAsText(file);
  fileInput.value = "";
}

async function processText(name, text) {
  const trimmed = String(text || "").trim();
  if (!trimmed || trimmed.startsWith("<")) {
    showToast("File ditolak: isi berkas bukan JSON valid (terdeteksi HTML/teks lain).");
    return;
  }

  let parsedJson;
  try {
    parsedJson = JSON.parse(trimmed);
  } catch {
    showToast("File ditolak: hanya berkas JSON Instagram yang valid yang dapat diproses.");
    return;
  }

  const myRunId = ++state.runSeq;
  state.fileName = name;
  state.fileHash = await sha256Hex(text);
  if (myRunId !== state.runSeq) return;

  $("fileChipWrap").innerHTML = `
    <div class="file-chip">
      <span>${escHtml(name)}</span>
      <span class="x" id="clearFile">✕</span>
    </div>
    <div class="file-hash">SHA-256 berkas: <b>${state.fileHash}</b></div>
  `;
  $("clearFile").addEventListener("click", (ev) => {
    ev.stopPropagation();
    state.runSeq++;
    state.sessions = []; state.rawEntries = []; state.autoBaseline = null; state.fileName = ""; state.fileHash = "";
    resetFilterState();
    if (state.map) { state.map.remove(); state.map = null; }
    $("fileChipWrap").innerHTML = "";
    $("results").classList.add("hidden");
    $("landingGuide")?.classList.remove("hidden");
    $("loader").classList.add("hidden");
    $("progressWrap").classList.add("hidden");
    fileInput.value = "";
  });

  try {
    await runPipeline(parsedJson, myRunId);
  } catch (err) {
    if (myRunId !== state.runSeq) return;
    state.sessions = []; state.rawEntries = []; state.autoBaseline = null;
    $("fileChipWrap").innerHTML = "";
    $("results").classList.add("hidden");
    $("landingGuide")?.classList.remove("hidden");
    cmdLog(`[Error] Proses dihentikan: ${err.message}`, "warn");
    showToast("Berkas ditolak: " + err.message, 4600);
    $("loader").classList.add("hidden");
    $("progressWrap").classList.add("hidden");
  }
}

/* ---------------------- INTERAKSI TAMBAHAN (FILTER, RESCORE, MODAL, PRESET) ---------------------- */
function escHtml(v) {
  return String(v ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function openSessionModal(idx) {
  const s = state.sessions.find(item => item.idx === idx);
  if (!s || !$("sessionModal")) return;
  const flagsDetail = s.flags.length
    ? s.flags.map(f => `<span class="flag-badge ${f.level}">${escHtml(f.label)} (+${f.weight})</span>`).join(" ")
    : `<span class="flag-badge low">Normal (0 poin)</span>`;
  const locFull = s.geo.resolved
    ? `${escHtml(s.geo.city)}, ${escHtml(s.geo.country)} (${s.geo.lat}, ${s.geo.lon}) — via ${escHtml(s.geo.provider || "API")}`
    : escHtml(s.geo.note || "Tidak teresolusi");
  const havInfo = s.travelDistKm !== null
    ? `${s.travelDistKm.toFixed(2)} km dari ${escHtml(s.travelPrevPlace)}${s.travelSpeedKmh !== null ? ` (${s.travelSpeedKmh.toFixed(2)} km/jam dalam ${Math.round(s.travelDeltaMin)} mnt)` : ""}`
    : (s.geo.resolved ? "Sesi acuan awal (atau belum ada pembanding IPv4 sebelumnya)" : "Tidak dihitung (IPv6)");

  $("modalTitle").textContent = `Sesi #${s.idx + 1} · ${fmtDateTime(s.date)}`;
  $("modalBody").innerHTML = `
    <div class="modal-row"><span>Status &amp; Skor</span><span><span class="risk-pill ${s.level}">${s.level} · Skor ${s.score}/100</span></span></div>
    <div class="modal-row"><span>Waktu (UTC)</span><span class="mono">${s.date.toISOString()} (Epoch: ${s.timestamp})</span></div>
    <div class="modal-row"><span>Alamat IP</span><span class="mono">${escHtml(s.ip)} (${s.isIpv6 ? "IPv6" : "IPv4"})</span></div>
    <div class="modal-row"><span>Perkiraan Lokasi</span><span>${locFull}<br><small style="color:var(--text-faint);">Catatan: titik kota berasal dari perkiraan jaringan internet (bukan GPS HP), sehingga dapat bergeser ke kota terdekat.</small></span></div>
    <div class="modal-row"><span>Jarak &amp; Kecepatan</span><span>${havInfo}</span></div>
    <div class="modal-row"><span>Jaringan Internet (ISP)</span><span>${s.geo.resolved ? escHtml(s.geo.isp) : "Tidak dapat dipastikan"}</span></div>
    <div class="modal-row"><span>Perangkat</span><span>${escHtml(s.device.label)} (${escHtml(s.device.os)})</span></div>
    <div class="modal-row"><span>Info Aplikasi / Browser</span><span class="mono" style="color:var(--text-dim);font-size:11.5px;">${escHtml(s.userAgent || "—")}</span></div>
    <div class="modal-row"><span>Indikator Risiko</span><span>${flagsDetail}</span></div>
    <div class="modal-row">
      <span>SHA-256 Sesi</span>
      <div>
        <div class="mono" style="margin-bottom:6px;">${s.hash}</div>
        <button type="button" class="mini-btn" id="btnCopySessionHash">Salin Hash Sesi</button>
      </div>
    </div>
  `;
  $("btnCopySessionHash").onclick = () => {
    navigator.clipboard?.writeText(s.hash)
      .then(() => {
        if ($("btnCopySessionHash")) $("btnCopySessionHash").textContent = "Hash Tersalin!";
        setTimeout(() => { if ($("btnCopySessionHash")) $("btnCopySessionHash").textContent = "Salin Hash Sesi"; }, 1500);
      })
      .catch(() => showToast("Gagal menyalin otomatis, silakan salin teks secara manual."));
  };
  $("sessionModal").classList.remove("hidden");
}

if ($("modalClose")) {
  $("modalClose").addEventListener("click", () => $("sessionModal").classList.add("hidden"));
}
if ($("sessionModal")) {
  $("sessionModal").addEventListener("click", (e) => {
    if (e.target === $("sessionModal")) $("sessionModal").classList.add("hidden");
  });
}
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && $("sessionModal")) $("sessionModal").classList.add("hidden");
});

if ($("btnCopyLog")) {
  $("btnCopyLog").addEventListener("click", (ev) => {
    ev.stopPropagation();
    const text = $("cmdOutput")?.innerText || "";
    navigator.clipboard?.writeText(text)
      .then(() => {
        $("btnCopyLog").textContent = "Tersalin";
        showToast("Log CMD Tracer disalin ke clipboard.");
        setTimeout(() => { if ($("btnCopyLog")) $("btnCopyLog").textContent = "Salin Log"; }, 1500);
      })
      .catch(() => showToast("Gagal menyalin otomatis, silakan salin log secara manual."));
  });
}

if ($("tableFilters")) {
  $("tableFilters").addEventListener("click", (e) => {
    const pill = e.target.closest(".filter-pill");
    if (!pill) return;
    document.querySelectorAll("#tableFilters .filter-pill").forEach(p => p.classList.remove("active"));
    pill.classList.add("active");
    state.filter = pill.dataset.filter || "ALL";
    renderTable();
  });
}

if ($("tableSearch")) {
  $("tableSearch").addEventListener("input", (e) => {
    state.search = e.target.value || "";
    renderTable();
  });
}

/* ---------------------- PANDUAN INTERAKTIF HALAMAN AWAL ---------------------- */
const GUIDE_PREP_ITEMS = [
  {
    badge: "Langkah 01",
    title: "Buka Pengaturan Akun Instagram",
    text: "Masuk ke aplikasi Instagram di HP atau lewat browser, buka Pengaturan, pilih Pusat Akun, lalu buka menu Informasi dan izin Anda."
  },
  {
    badge: "Langkah 02",
    title: "Unduh Aktivitas Login Format JSON",
    text: "Pilih Unduh informasi Anda, centang bagian Log Aktivitas Login, lalu ubah format berkas menjadi JSON (bukan HTML) sebelum meminta unduhan."
  },
  {
    badge: "Langkah 03",
    title: "Buka File & Unggah ke Kotak di Atas",
    text: "Buka file ZIP kiriman Instagram, temukan berkas bernama login_activity.json (minimal lebih dari 20 riwayat login), lalu pilih atau seret ke kotak di atas untuk melihat hasilnya."
  }
];

const GUIDE_CHECK_ITEMS = [
  {
    badge: "Lokasi & Rute",
    title: "Cek Perpindahan Lokasi yang Tidak Wajar",
    text: "Sistem memetakan kota asal dari setiap login lalu menandai jika akun tiba-tiba dibuka dari tempat yang sangat jauh dalam selang waktu yang mustahil ditempuh perjalanan biasa."
  },
  {
    badge: "Perangkat & Jaringan",
    title: "Deteksi HP Asing, VPN, & Jam Malam",
    text: "Setiap sesi diperiksa apakah memakai HP atau browser baru yang belum pernah dipakai sebelumnya, memakai jaringan VPN atau server luar, serta login tengah malam yang tidak wajar."
  },
  {
    badge: "Privasi & Laporan",
    title: "Diproses di Perangkat Anda & Jadi File PDF",
    text: "Semua riwayat hanya dibaca langsung di HP atau laptop Anda tanpa pernah dikirim ke pihak lain. Setelah selesai, seluruh temuan dapat diunduh sebagai satu file PDF yang rapi."
  }
];

function bindGuideDrawer({ attr, items, detailId, badgeId, titleId, textId, openCue, closeCue }) {
  const buttons = document.querySelectorAll(`.guide-btn[${attr}]`);
  const drawer = $(detailId);
  if (!buttons.length || !drawer) return;

  buttons.forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.getAttribute(attr));
      const item = items[idx];
      if (!item) return;

      const wasOpen = btn.classList.contains("is-open") && !drawer.classList.contains("hidden");
      buttons.forEach(b => {
        b.classList.remove("is-open");
        b.setAttribute("aria-expanded", "false");
        const cue = b.querySelector(".gc-cue");
        if (cue) cue.textContent = openCue;
      });

      if (wasOpen) {
        drawer.classList.add("hidden");
        return;
      }

      btn.classList.add("is-open");
      btn.setAttribute("aria-expanded", "true");
      const cue = btn.querySelector(".gc-cue");
      if (cue) cue.textContent = closeCue;

      $(badgeId).textContent = item.badge;
      $(titleId).textContent = item.title;
      $(textId).textContent = item.text;
      drawer.classList.remove("hidden");
    });
  });
}

bindGuideDrawer({
  attr: "data-prep",
  items: GUIDE_PREP_ITEMS,
  detailId: "prepDetail",
  badgeId: "prepBadge",
  titleId: "prepTitle",
  textId: "prepText",
  openCue: "Lihat cara ▾",
  closeCue: "Tutup ▲",
});

bindGuideDrawer({
  attr: "data-check",
  items: GUIDE_CHECK_ITEMS,
  detailId: "checkDetail",
  badgeId: "checkBadge",
  titleId: "checkTitle",
  textId: "checkText",
  openCue: "Lihat detail ▾",
  closeCue: "Tutup ▲",
});
