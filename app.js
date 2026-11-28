/* =========================================================================
   InstaForensic — Analisis Artefak Bukti Digital Login Instagram
   Framework: NIST SP 800-86 (Collection → Examination → Analysis → Reporting)
   ========================================================================= */

/* ---------------------- KONFIGURASI ---------------------- */

function getDynamicConfig() {
  const hbInput = $("configHomeBase") ? $("configHomeBase").value : "";
  const ispInput = $("configTrustedIsp") ? $("configTrustedIsp").value : "";
  
  return {
    HOME_BASE_KEYWORDS: hbInput.split(",").map(s => s.trim().toLowerCase()).filter(s => s),
    TRUSTED_ISP_KEYWORDS: ispInput.split(",").map(s => s.trim().toLowerCase()).filter(s => s)
  };
}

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

const GEO_API_DELAY_MS = 2500; // jaga rate limit ipapi.co (free tier sangat ketat, ~1 req/detik aman)

/* ---------------------- CMD TRACER ---------------------- */
function cmdLog(msg, type="info") {
  const out = document.getElementById("cmdOutput");
  if(!out) return;
  const color = type === "error" ? "#ff4d6a" : type === "warn" ? "#ffa53d" : "#36d399";
  const time = new Date().toLocaleTimeString("id-ID", {hour12:false});
  out.innerHTML += `<div style="color:${color};"><span style="color:#5e5b58;">[${time}]</span> > ${msg}</div>`;
  out.parentElement.scrollTop = out.parentElement.scrollHeight;
}

/* ---------------------- STATE ---------------------- */

let state = {
  rawEntries: [],   // hasil parsing langsung dari JSON
  sessions: [],      // hasil enrichment lengkap (geolokasi + flags + score)
  charts: {},
  map: null,
  markers: [],
};

/* ---------------------- DOM SHORTCUTS ---------------------- */

const $ = (id) => document.getElementById(id);

/* =========================================================================
   1. COLLECTION — Parsing file JSON Instagram
   ========================================================================= */

function parseLoginActivityJson(jsonObj) {
  const history = jsonObj?.account_history_login_history;
  if (!Array.isArray(history)) {
    throw new Error("Struktur JSON tidak sesuai — kunci 'account_history_login_history' tidak ditemukan.");
  }

  const entries = history.map((entry, idx) => {
    const smap = entry.string_map_data || {};
    const ipRaw = smap["Alamat IP"]?.value || "";
    const uaRaw = smap["Agen Pengguna"]?.value || "";
    const waktuTimestamp = smap["Waktu"]?.timestamp || 0;
    const titleTimestamp = entry.title ? Date.parse(entry.title) / 1000 : 0;

    // pakai timestamp Waktu jika ada (epoch unix), fallback ke title (ISO string)
    const epoch = waktuTimestamp > 0 ? waktuTimestamp : titleTimestamp;

    return {
      idx,
      timestamp: epoch,
      date: new Date(epoch * 1000),
      ip: ipRaw.trim(),
      isIpv6: ipRaw.includes(":"),
      userAgent: uaRaw,
      port: smap["Port"]?.value || "",
      langCode: smap["Kode Bahasa"]?.value || "",
    };
  }).filter(e => e.timestamp > 0 && e.ip);

  // sort kronologis ASCENDING (penting untuk impossible travel & rapid login)
  entries.sort((a, b) => a.timestamp - b.timestamp);
  entries.forEach((e, i) => { e.idx = i; });

  return entries;
}

/* =========================================================================
   2. EXAMINATION — User-Agent parsing, SHA-256, Geolokasi
   ========================================================================= */

function parseDevice(ua) {
  if (!ua) return { type: "Tidak diketahui", os: "—", label: "Tidak diketahui" };

  if (ua.includes("Instagram") && ua.includes("iPhone")) {
    const iosMatch = ua.match(/iOS\s([\d_]+)/);
    return { type: "iPhone (App)", os: iosMatch ? `iOS ${iosMatch[1].replace(/_/g, ".")}` : "iOS", label: `iPhone — Instagram App` };
  }
  if (ua.includes("Instagram") && ua.includes("Android")) {
    const modelMatch = ua.match(/;\s*([A-Za-z0-9\-]+);\s*[A-Z0-9]+;\s*\w+;/);
    return { type: "Android (App)", os: "Android", label: `Android — Instagram App` };
  }
  if (ua.includes("Windows")) {
    const isEdge = ua.includes("Edg/");
    return { type: isEdge ? "Windows (Edge)" : "Windows (Chrome)", os: "Windows", label: isEdge ? "Windows — Microsoft Edge" : "Windows — Google Chrome" };
  }
  if (ua.includes("Macintosh")) {
    return { type: "Mac (Browser)", os: "macOS", label: "Mac — Browser" };
  }
  return { type: "Lainnya", os: "—", label: "Perangkat lain" };
}

async function sha256Hex(text) {
  const enc = new TextEncoder().encode(text);
  const hashBuffer = await crypto.subtle.digest("SHA-256", enc);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
}

async function geolocateIp(ip, isIpv6) {
  if (isIpv6) {
    console.log(`[GEO] ${ip} → dilewati (IPv6, tidak didukung API gratis)`);
    return {
      resolved: false,
      lat: null, lon: null,
      city: null, country: null,
      isp: null,
      isProxy: false,
      note: "IPv6 — tidak dapat diresolusi via API gratis",
    };
  }

  // Provider 1: ipapi.co (HTTPS, tanpa API key, field jelas)
  try {
    const res = await fetch(`https://ipapi.co/${ip}/json/`);
    const data = await res.json().catch(() => null);
    console.log(`[GEO] ${ip} → ipapi.co status=${res.status}`, data);
    if (res.ok && data && !data.error && data.latitude && data.longitude) {
      console.log(`[GEO] ${ip} → BERHASIL via ipapi.co: ${data.city}, ${data.country_name}`);
      return {
        resolved: true,
        lat: data.latitude, lon: data.longitude,
        city: data.city || "Tidak diketahui",
        country: data.country_name || "",
        isp: data.org || "Tidak diketahui",
        isProxy: false, // ipapi.co free tier tidak menyediakan info proxy/hosting
        note: null,
      };
    }
    if (!res.ok) console.warn(`[GEO] ${ip} → ipapi.co GAGAL, HTTP ${res.status} (kemungkinan rate limit jika 429)`);
  } catch (err) {
    console.warn(`[GEO] ${ip} → ipapi.co ERROR JARINGAN:`, err.message);
  }

  // Provider 2 (fallback): ipwho.is (HTTPS, tanpa API key)
  try {
    const res = await fetch(`https://ipwho.is/${ip}`);
    const data = await res.json().catch(() => null);
    console.log(`[GEO] ${ip} → ipwho.is status=${res.status}`, data);
    if (res.ok && data && data.success !== false && data.latitude && data.longitude) {
      console.log(`[GEO] ${ip} → BERHASIL via ipwho.is: ${data.city}, ${data.country}`);
      return {
        resolved: true,
        lat: data.latitude, lon: data.longitude,
        city: data.city || "Tidak diketahui",
        country: data.country || "",
        isp: data.connection?.isp || data.connection?.org || "Tidak diketahui",
        isProxy: !!(data.security?.proxy || data.security?.vpn),
        note: null,
      };
    }
    if (!res.ok) console.warn(`[GEO] ${ip} → ipwho.is GAGAL, HTTP ${res.status}`);
  } catch (err) {
    console.warn(`[GEO] ${ip} → ipwho.is ERROR JARINGAN:`, err.message);
  }

  console.error(`[GEO] ${ip} → TIDAK TERESOLUSI sama sekali (kedua provider gagal)`);
  return {
    resolved: false, lat: null, lon: null, city: null, country: null, isp: null, isProxy: false,
    note: "Lookup gagal — semua provider geolokasi tidak merespons",
  };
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
   3. ANALYSIS — 8 parameter risk scoring
   ========================================================================= */

function isHomeBase(cityName) {
  if (!cityName) return false;
  const c = cityName.toLowerCase();
  const { HOME_BASE_KEYWORDS } = getDynamicConfig();
  return HOME_BASE_KEYWORDS.some(kw => c.includes(kw));
}

function isTrustedIsp(ispName) {
  if (!ispName) return false;
  const i = ispName.toLowerCase();
  const { TRUSTED_ISP_KEYWORDS } = getDynamicConfig();
  return TRUSTED_ISP_KEYWORDS.some(kw => i.includes(kw));
}

function scoreSessions(sessions) {
  const seenDevices = new Set();
  const seenIps = new Set();

  sessions.forEach((s, i) => {
    let score = 0;
    const flags = [];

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
      flags.push({ label: "Proxy/VPN Terdeteksi", weight: RISK_WEIGHTS.proxy, level: "high" });
    }

    // --- jam tidak wajar 01:00-04:59 (waktu lokal WIB diasumsikan UTC+7) ---
    const localHour = (s.date.getUTCHours() + 7) % 24;
    if (localHour >= 1 && localHour < 5) {
      score += RISK_WEIGHTS.oddHour;
      flags.push({ label: `Login Jam ${String(localHour).padStart(2, "0")}:xx`, weight: RISK_WEIGHTS.oddHour, level: "med" });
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

    // --- lokasi luar home base ---
    if (s.geo.resolved && !isHomeBase(s.geo.city)) {
      score += RISK_WEIGHTS.outsideHomeBase;
      flags.push({ label: "Luar Home Base", weight: RISK_WEIGHTS.outsideHomeBase, level: "med" });
    }

    // --- ISP tidak terpercaya ---
    if (s.geo.resolved && !isTrustedIsp(s.geo.isp)) {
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
        if (deltaHour <= 0) break;
        const speedKmh = distKm / deltaHour;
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

async function runPipeline(jsonObj) {
  const loader = $("loader");
  const loaderText = $("loaderText");
  const progressWrap = $("progressWrap");
  const progressFill = $("progressFill");
  const cmdTracer = $("cmdTracer");
  
  loader.classList.remove("hidden");
  progressWrap.classList.remove("hidden");
  if(cmdTracer) {
    cmdTracer.classList.remove("hidden");
    $("cmdOutput").innerHTML = ""; // reset
  }

  cmdLog("Memulai proses Collection...", "info");
  cmdLog("Membaca file login_activity.json...", "info");


  // 1. Collection
  const entries = parseLoginActivityJson(jsonObj);
  state.rawEntries = entries;

  // 2. Examination — enrich tiap entri (device, hash, geo)
  const sessions = [];
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    loaderText.textContent = `Memeriksa sesi ${i + 1} dari ${entries.length}…`;
    progressFill.style.width = `${Math.round(((i) / entries.length) * 90)}%`;

    const device = parseDevice(e.userAgent);
    const hashInput = `${e.ip}|${e.timestamp}|${e.userAgent}`;
    const hash = await sha256Hex(hashInput);
    
    cmdLog(`[Sesi ${i+1}/${entries.length}] Memproses IP: ${e.ip}`, "info");
    cmdLog(`SHA-256 Hash generated: ${hash}`, "info");
    
    const geo = await geolocateIp(e.ip, e.isIpv6);

    sessions.push({
      ...e,
      device,
      hash,
      geo,
    });

    if (!e.isIpv6) {
      await new Promise(r => setTimeout(r, GEO_API_DELAY_MS));
    }
  }

  // 3. Analysis — scoring
  cmdLog("Tahap Examination selesai.", "info");
  cmdLog("Memulai tahap Analysis (8 Parameter NIST)...", "warn");
  loaderText.textContent = "Menghitung risk score…";
  progressFill.style.width = "95%";
  scoreSessions(sessions);

  // urutkan tampilan: terbaru dulu
  state.sessions = [...sessions].sort((a, b) => b.timestamp - a.timestamp);

  progressFill.style.width = "100%";
  await new Promise(r => setTimeout(r, 300));
  loader.classList.add("hidden");
  progressWrap.classList.add("hidden");

  // 4. Reporting — render
  renderAll();
}

/* =========================================================================
   4. REPORTING — render ke UI
   ========================================================================= */

function fmtDateTime(date) {
  return date.toLocaleString("id-ID", {
    timeZone: "Asia/Jakarta",
    day: "2-digit", month: "short", year: "numeric",
    hour: "2-digit", minute: "2-digit",
  }) + " WIB";
}

function renderAll() {
  $("results").classList.remove("hidden");
  renderVerdict();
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
          Grafik gagal dimuat (koneksi ke CDN Chart.js lambat/terblokir). Tabel bukti, peta, dan export Excel tetap berfungsi normal — coba refresh halaman untuk memuat ulang grafik.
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
  $("verdictScore").textContent = maxScore;

  const card = $("verdictCard");
  card.classList.remove("safe", "warn", "danger");

  let statusText, headline, desc, cls;
  if (high > 0) {
    cls = "danger";
    statusText = "Terindikasi Diserang";
    headline = `Ditemukan ${high} sesi login berisiko tinggi`;
    desc = `Akun ini menunjukkan pola akses yang mencurigakan — kombinasi dari perangkat tak dikenal, lokasi di luar home base, atau kecepatan perpindahan yang tidak masuk akal secara fisik. Disarankan segera mengganti password dan memeriksa sesi aktif secara manual.`;
  } else if (med > 0) {
    cls = "warn";
    statusText = "Perlu Verifikasi";
    headline = `Ditemukan ${med} sesi login perlu diverifikasi`;
    desc = `Beberapa sesi login menunjukkan satu atau dua indikator anomali, namun belum cukup kuat untuk dikategorikan sebagai akses ilegal. Periksa apakah sesi-sesi ini memang dilakukan oleh pemilik akun.`;
  } else {
    cls = "safe";
    statusText = "Aman";
    headline = "Tidak ditemukan indikasi akses ilegal";
    desc = `Seluruh ${sessions.length} sesi login konsisten dengan pola penggunaan wajar — perangkat, lokasi, dan waktu akses berada dalam baseline yang diharapkan.`;
  }
  card.classList.add(cls);
  $("verdictStatus").querySelector("span:last-child").textContent = statusText;
  $("verdictHeadline").textContent = headline;
  $("verdictDesc").textContent = desc;
}

function renderStatStrip() {
  const sessions = state.sessions;
  const totalSessions = sessions.length;
  const uniqueIps = new Set(sessions.map(s => s.ip)).size;
  const uniqueDevices = new Set(sessions.map(s => s.device.type)).size;
  const unresolvedCount = sessions.filter(s => !s.geo.resolved).length;

  const stats = [
    { label: "Total Sesi Login", value: totalSessions, sub: `Rentang ${fmtDateTime(sessions[sessions.length-1].date).split(",")[0]} – ${fmtDateTime(sessions[0].date).split(",")[0]}` },
    { label: "IP Unik", value: uniqueIps, sub: `dari ${totalSessions} total sesi` },
    { label: "Perangkat Unik", value: uniqueDevices, sub: "terdeteksi dari User-Agent" },
    { label: "Lokasi Tak Teresolusi", value: unresolvedCount, sub: "IPv6 — keterbatasan API gratis" },
  ];

  $("statStrip").innerHTML = stats.map(s => `
    <div class="card stat-card">
      <div class="stat-label">${s.label}</div>
      <div class="stat-value">${s.value}</div>
      <div class="stat-sub">${s.sub}</div>
    </div>
  `).join("");
}

function riskColor(level) {
  if (level === "HIGH") return "#ff4d6a";
  if (level === "MEDIUM") return "#ffa53d";
  return "#36d399";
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
      label = "Lokasi Tidak Teresolusi";
      country = "IPv6 — keterbatasan API gratis";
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

    return `
      <div class="loc-group-card ${g.isUnresolved ? "is-unresolved" : ""}">
        <div class="lgc-top">
          <div class="lgc-place">${g.label}<span class="country">${g.country}</span></div>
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
}

function renderLocationPanel() {
  const cards = state.sessions.map(s => {
    const placeHtml = s.geo.resolved
      ? `<div class="loc-place">${s.geo.city}, ${s.geo.country}</div>`
      : `<div class="loc-place unresolved">${s.geo.note || "Lokasi tidak teresolusi"}</div>`;
    const ispLine = s.geo.resolved ? s.geo.isp : (s.isIpv6 ? "IPv6 — ISP tidak dapat dipastikan" : "ISP tidak dapat dipastikan");

    return `
      <div class="loc-card ${s.level}">
        <div class="loc-score">${s.level} · ${s.score}</div>
        <div class="loc-top">
          <span class="loc-dot"></span>
          <span class="loc-time">${fmtDateTime(s.date)}</span>
        </div>
        ${placeHtml}
        <div class="loc-meta">${ispLine}</div>
        <div class="loc-meta" style="margin-top:3px;">${s.device.label} · ${s.ip}</div>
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
  state.map = L.map("map", { scrollWheelZoom: false }).setView([-2.5, 118], 5);

  // CartoDB Positron — dipilih karena tidak diblokir di lingkungan seperti Colab/sandbox
  L.tileLayer("https://{s}.basemaps.cartocdn.com/light_all/{z}/{x}/{y}{r}.png", {
    attribution: '&copy; OpenStreetMap &copy; CARTO',
    subdomains: "abcd",
    maxZoom: 19,
  }).addTo(state.map);

  const resolved = state.sessions.filter(s => s.geo.resolved);
  const bounds = [];

  resolved.forEach(s => {
    const color = riskColor(s.level);
    const marker = L.circleMarker([s.geo.lat, s.geo.lon], {
      radius: 9,
      fillColor: color,
      color: "#0a0a0a",
      weight: 2,
      fillOpacity: 0.85,
    }).addTo(state.map);

    marker.bindPopup(`
      <b>${fmtDateTime(s.date)}</b><br>
      ${s.geo.city}, ${s.geo.country}<br>
      ISP: ${s.geo.isp}<br>
      IP: ${s.ip}<br>
      Perangkat: ${s.device.label}<br>
      <span class="popup-risk" style="background:${color}22; color:${color};">${s.level} · ${s.score}</span>
    `);
    bounds.push([s.geo.lat, s.geo.lon]);
  });

  // DRAW VISUAL ROUTE (POLYLINE)
  if (bounds.length > 1) {
    // reverse bounds to draw chronologically from oldest to newest
    const chronoBounds = [...bounds].reverse();
    const routeLine = L.polyline(chronoBounds, {
      color: '#ff2d78',
      weight: 2,
      opacity: 0.6,
      dashArray: '5, 10',
      lineCap: 'round'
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

  // catatan IPv6 unresolved sebagai info, bukan marker (tidak punya koordinat)
}

function renderTable() {
  const rows = state.sessions.map(s => {
    const locLabel = s.geo.resolved
      ? `${s.geo.city}, ${s.geo.country}`
      : `<span class="ip-unresolved">${s.geo.note || "Tidak teresolusi"}</span>`;
    const ispLabel = s.geo.resolved ? s.geo.isp : `<span class="ip-unresolved">—</span>`;

    const flagsHtml = s.flags.length
      ? s.flags.map(f => `<span class="flag-badge ${f.level}">${f.label}</span>`).join("")
      : `<span class="flag-badge low">Normal</span>`;

    return `
      <tr>
        <td class="strong">${fmtDateTime(s.date)}</td>
        <td class="mono">${s.ip}</td>
        <td>${ispLabel}</td>
        <td>${locLabel}</td>
        <td>${s.device.label}</td>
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
  const palette = ["#ff2d78", "#ffa53d", "#36d399", "#5e9eff", "#c084fc", "#5e5b58"];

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

  // --- Hour distribution ---
  const hourCounts = new Array(24).fill(0);
  sessions.forEach(s => {
    const h = (s.date.getUTCHours() + 7) % 24;
    hourCounts[h]++;
  });
  destroyChart("hour");
  state.charts.hour = new Chart($("chartHour"), {
    type: "bar",
    data: {
      labels: hourCounts.map((_, h) => `${String(h).padStart(2,"0")}:00`),
      datasets: [{ data: hourCounts, backgroundColor: hourCounts.map((_, h) => (h>=1 && h<5) ? "#ff4d6a" : "#272727"), borderRadius: 4 }],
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
      datasets: [{ data: [riskCounts.HIGH, riskCounts.MEDIUM, riskCounts.LOW], backgroundColor: ["#ff4d6a", "#ffa53d", "#36d399"], borderWidth: 0 }],
    },
    options: chartOptions(true),
  });
}

function chartOptions(isDoughnut) {
  return {
    responsive: true,
    maintainAspectRatio: true,
    plugins: {
      legend: {
        display: isDoughnut,
        position: "bottom",
        labels: { color: "#9a9692", font: { family: "DM Sans", size: 11 }, padding: 12 },
      },
    },
    scales: isDoughnut ? {} : {
      x: { ticks: { color: "#5e5b58", font: { size: 10 } }, grid: { display: false } },
      y: { ticks: { color: "#5e5b58", font: { size: 10 }, precision: 0 }, grid: { color: "#1f1f1f" } },
    },
  };
}

/* =========================================================================
   EXPORT EXCEL — SheetJS, 3 sheet
   ========================================================================= */

function buildExcelWorkbook() {
  const sessions = state.sessions;
  const wb = XLSX.utils.book_new();

  /* ---- Sheet 1: Summary ---- */
  const high = sessions.filter(s => s.level === "HIGH").length;
  const med = sessions.filter(s => s.level === "MEDIUM").length;
  const low = sessions.filter(s => s.level === "LOW").length;
  const uniqueIps = new Set(sessions.map(s => s.ip)).size;
  const uniqueDevices = new Set(sessions.map(s => s.device.type)).size;
  const unresolvedCount = sessions.filter(s => !s.geo.resolved).length;
  const maxScore = Math.max(...sessions.map(s => s.score), 0);

  let kesimpulanRingkas = "AMAN — tidak ditemukan indikasi akses ilegal";
  if (high > 0) kesimpulanRingkas = "TERINDIKASI DISERANG — ditemukan sesi risiko tinggi";
  else if (med > 0) kesimpulanRingkas = "PERLU VERIFIKASI — ditemukan sesi risiko sedang";

  const summaryData = [
    ["LAPORAN ANALISIS ARTEFAK BUKTI DIGITAL — LOG AKTIVITAS INSTAGRAM"],
    ["Framework: NIST SP 800-86 (Collection, Examination, Analysis, Reporting)"],
    [],
    ["Dibuat oleh", "InstaForensic"],
    ["Tanggal Generate", new Date().toLocaleString("id-ID", { timeZone: "Asia/Jakarta" }) + " WIB"],
    [],
    [],
    ["RINGKASAN HASIL ANALISIS"],
    [],
    ["Kesimpulan Akhir", kesimpulanRingkas],
    [],
    ["Metrik", "Nilai"],
    ["Total Sesi Login", sessions.length],
    ["IP Address Unik", uniqueIps],
    ["Perangkat Unik", uniqueDevices],
    ["Sesi Risiko Tinggi (HIGH)", high],
    ["Sesi Risiko Sedang (MEDIUM)", med],
    ["Sesi Risiko Rendah (LOW)", low],
    ["Skor Risiko Maksimum", maxScore],
    ["Lokasi Tidak Teresolusi (IPv6)", unresolvedCount],
    ["Rentang Waktu Data Awal", fmtDateTime(sessions[sessions.length-1].date)],
    ["Rentang Waktu Data Akhir", fmtDateTime(sessions[0].date)],
    [],
    [],
    ["THRESHOLD KLASIFIKASI RISIKO"],
    [],
    ["Kategori", "Rentang Skor"],
    ["HIGH", "Skor ≥ 75"],
    ["MEDIUM", "Skor 40 – 74"],
    ["LOW", "Skor < 40"],
  ];
  const wsSummary = XLSX.utils.aoa_to_sheet(summaryData);
  wsSummary["!cols"] = [{ wch: 30 }, { wch: 48 } ];
  wsSummary["!rows"] = [{ hpt: 22 }, { hpt: 16 }];
  XLSX.utils.book_append_sheet(wb, wsSummary, "Summary");

  /* ---- Sheet 2: Detail Log ---- */
  const detailHeader = [
    "Waktu Login (WIB)", "Timestamp Unix", "IP Address", "Tipe IP",
    "ISP", "Kota", "Negara", "Proxy/VPN",
    "Perangkat", "Tipe Perangkat", "User-Agent",
    "Indikator Risiko", "Risk Score", "Klasifikasi", "SHA-256 Hash"
  ];
  const detailRows = sessions.map(s => [
    fmtDateTime(s.date),
    s.timestamp,
    s.ip,
    s.isIpv6 ? "IPv6" : "IPv4",
    s.geo.resolved ? s.geo.isp : "Tidak teresolusi",
    s.geo.resolved ? s.geo.city : "Tidak teresolusi",
    s.geo.resolved ? s.geo.country : "—",
    s.geo.resolved ? (s.geo.isProxy ? "Ya" : "Tidak") : "Tidak dapat ditentukan",
    s.device.label,
    s.device.type,
    s.userAgent,
    s.flags.length ? s.flags.map(f => `${f.label} (+${f.weight})`).join("; ") : "Normal",
    s.score,
    s.level,
    s.hash,
  ]);
  const wsDetail = XLSX.utils.aoa_to_sheet([detailHeader, ...detailRows]);
  wsDetail["!cols"] = [
    { wch: 22 }, { wch: 14 }, { wch: 26 }, { wch: 8 },
    { wch: 18 }, { wch: 14 }, { wch: 10 }, { wch: 14 },
    { wch: 22 }, { wch: 16 }, { wch: 45 },
    { wch: 40 }, { wch: 10 }, { wch: 12 }, { wch: 18 },
  ];
  wsDetail["!rows"] = [{ hpt: 24 }];
  wsDetail["!freeze"] = { xSplit: 0, ySplit: 1 };
  wsDetail["!autofilter"] = { ref: `A1:O${detailRows.length + 1}` };
  XLSX.utils.book_append_sheet(wb, wsDetail, "Detail Log");

  /* ---- Sheet 3: Kesimpulan Forensik & Metodologi ---- */
  const narasiParagraphs = buildForensicNarrative(sessions, { high, med, low, maxScore });
  const methodData = [
    ["KESIMPULAN FORENSIK"],
    [],
    ...narasiParagraphs.map(p => [p]),
    [],
    [],
    ["METODOLOGI RISK SCORING — 8 PARAMETER"],
    [],
    ["Parameter", "Bobot", "Referensi Ilmiah"],
    ["Impossible Travel (>200km, >800km/jam)", "+60", "Kent et al. (2006), NIST SP 800-86 §5.3"],
    ["Perangkat Baru (tidak ada di baseline)", "+40", "OWASP Session Management Cheat Sheet"],
    ["Proxy/VPN terdeteksi", "+50", "NIST SP 800-207 Zero Trust §4.2"],
    ["Login jam 01:00–04:59", "+25", "Verizon DBIR 2024"],
    ["Login <5 menit dari sesi sebelumnya", "+20", "OWASP Credential Stuffing"],
    ["Lokasi di luar Home Base", "+35", "Ping Identity (2024)"],
    ["ISP tidak terpercaya", "+25", "IPinfo Threat Intelligence"],
    ["IP baru (tidak ada di baseline)", "+15", "Kent et al. (2006)"],
    [],
    [],
    ["KONFIGURASI BASELINE"],
    [],
    ["Home Base", getDynamicConfig().HOME_BASE_KEYWORDS.join(", ")],
    ["Trusted ISP", getDynamicConfig().TRUSTED_ISP_KEYWORDS.join(", ")],
    [],
    [],
    ["KETERBATASAN PENELITIAN"],
    [],
    ["Geolokasi IPv6 publik tidak dapat diresolusi secara akurat melalui API gratis (ipapi.co / ipwho.is)."],
    ["Sesi dengan IPv6 tetap dianalisis untuk seluruh parameter non-geolokasi (device, waktu, kecepatan login, IP baru)."],
    ["Kolom lokasi dan ISP untuk sesi IPv6 ditandai 'Tidak teresolusi' sebagai batasan teknis penelitian, bukan kegagalan sistem."],
  ];
  const wsMethod = XLSX.utils.aoa_to_sheet(methodData);
  wsMethod["!cols"] = [{ wch: 52 }, { wch: 42 }, { wch: 45 }];
  wsMethod["!rows"] = [{ hpt: 22 }];
  XLSX.utils.book_append_sheet(wb, wsMethod, "Kesimpulan Forensik");

  return wb;
}

function buildForensicNarrative(sessions, { high, med, low, maxScore }) {
  const total = sessions.length;
  const highSessions = sessions.filter(s => s.level === "HIGH");

  let paragraphs = [];
  paragraphs.push(`Berdasarkan analisis terhadap ${total} sesi login yang tercatat dalam riwayat aktivitas Instagram, menggunakan framework NIST SP 800-86 (tahap Collection, Examination, Analysis, dan Reporting), ditemukan distribusi tingkat risiko sebagai berikut: ${high} sesi berkategori HIGH, ${med} sesi berkategori MEDIUM, dan ${low} sesi berkategori LOW, dengan skor risiko maksimum sebesar ${maxScore} dari skala 100.`);

  if (high > 0) {
    const contoh = highSessions[0];
    const indikator = contoh.flags.map(f => f.label).join(", ");
    paragraphs.push(`Sesi dengan risiko tertinggi terjadi pada ${fmtDateTime(contoh.date)} dari IP ${contoh.ip}, dengan indikator: ${indikator}. Kombinasi indikator ini secara kumulatif melebihi threshold HIGH (≥75), sehingga sesi tersebut direkomendasikan untuk diverifikasi langsung kepada pemilik akun sebagai dugaan akses ilegal.`);
    paragraphs.push(`KESIMPULAN: Akun terindikasi mengalami akses yang tidak sah. Direkomendasikan tindakan: (1) mengganti password segera, (2) mengaktifkan autentikasi dua faktor, (3) meninjau dan menghapus sesi aktif yang tidak dikenali, (4) memeriksa perangkat yang tertaut ke akun.`);
  } else if (med > 0) {
    paragraphs.push(`Tidak ditemukan sesi dengan risiko tinggi, namun terdapat ${med} sesi yang menunjukkan satu atau lebih indikator anomali ringan hingga sedang (skor 40–74). Sesi-sesi ini perlu diverifikasi secara manual oleh pemilik akun untuk memastikan keabsahannya.`);
    paragraphs.push(`KESIMPULAN: Tidak ada bukti kuat akses ilegal, namun disarankan kewaspadaan dan verifikasi manual terhadap sesi yang ditandai.`);
  } else {
    paragraphs.push(`Seluruh sesi login berada dalam kategori risiko rendah (skor <40), menunjukkan pola akses yang konsisten dengan perilaku pengguna yang sah — baik dari sisi perangkat, lokasi, maupun waktu akses.`);
    paragraphs.push(`KESIMPULAN: Tidak ditemukan indikasi akses ilegal pada akun ini selama periode data yang dianalisis.`);
  }

  const ipv6Count = sessions.filter(s => s.isIpv6).length;
  if (ipv6Count > 0) {
    paragraphs.push(`Catatan: ${ipv6Count} dari ${total} sesi menggunakan alamat IPv6 yang tidak dapat diresolusi lokasinya melalui API geolokasi gratis. Hal ini merupakan keterbatasan teknis penelitian dan telah didokumentasikan secara eksplisit, tidak memengaruhi validitas analisis parameter risiko lainnya pada sesi tersebut.`);
  }

  return paragraphs;
}

function exportToExcel() {
  const wb = buildExcelWorkbook();
  const filename = `Laporan_Forensik_Instagram_${new Date().toISOString().slice(0, 10)}.xlsx`;
  XLSX.writeFile(wb, filename);
}

/* =========================================================================
   EVENT HANDLERS
   ========================================================================= */

const dropzone = $("dropzone");
const fileInput = $("fileInput");

dropzone.addEventListener("click", () => fileInput.click());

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

function handleFile(file) {
  if (!file.name.endsWith(".json")) {
    alert("File harus berformat .json (login_activity.json dari Instagram).");
    return;
  }

  $("fileChipWrap").innerHTML = `
    <div class="file-chip">
      <span>${file.name}</span>
      <span class="x" id="clearFile">✕</span>
    </div>
  `;
  $("clearFile").addEventListener("click", (ev) => {
    ev.stopPropagation();
    $("fileChipWrap").innerHTML = "";
    $("results").classList.add("hidden");
    fileInput.value = "";
  });

  const reader = new FileReader();
  reader.onload = async (ev) => {
    try {
      const json = JSON.parse(ev.target.result);
      await runPipeline(json);
    } catch (err) {
      alert("Gagal membaca file: " + err.message);
      $("loader").classList.add("hidden");
      $("progressWrap").classList.add("hidden");
    }
  };
  reader.readAsText(file);
}

$("btnExportExcel").addEventListener("click", () => {
  if (!state.sessions.length) return;
  exportToExcel();
});