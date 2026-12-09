/* Modul Pelaporan PDF A4 — Analisis Artefak Login Instagram */

function esc(v) {
  return String(v ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function buildReportHtml() {
  const sessions = state.sessions;
  const high = sessions.filter(s => s.level === "HIGH").length;
  const med = sessions.filter(s => s.level === "MEDIUM").length;
  const low = sessions.filter(s => s.level === "LOW").length;
  const maxScore = Math.max(...sessions.map(s => s.score), 0);
  const ab = state.autoBaseline;
  const status = high ? "TERINDIKASI AKSES TIDAK SAH" : med ? "PERLU VERIFIKASI" : "AMAN";
  const narrative = buildForensicNarrative(sessions, { high, med, low, maxScore });
  const now = fmtDateTime(new Date());

  const rows = sessions.map((s, i) => `
    <tr>
      <td>${i + 1}</td>
      <td>${esc(fmtDateTime(s.date))}</td>
      <td class="m">${esc(s.ip)}</td>
      <td>${s.geo.resolved ? esc(`${s.geo.city}, ${s.geo.country}`) : "Tidak teresolusi"}</td>
      <td>${s.geo.resolved ? esc(s.geo.isp) : "-"}</td>
      <td>${esc(s.device.label)}</td>
      <td>${s.flags.length ? s.flags.map(f => esc(`${f.label} (+${f.weight})`)).join("<br>") : "Normal"}</td>
      <td class="c"><b>${s.score}</b><br>${s.level}</td>
      <td class="m h">${esc(s.hash)}</td>
    </tr>`).join("");

  const params = PARAMS.map(p => `<tr><td>${esc(p.name)}</td><td>${esc(p.desc)}</td><td class="c">+${RISK_WEIGHTS[p.key]}</td></tr>`).join("");

  return `<!DOCTYPE html><html lang="id"><head><meta charset="UTF-8"><title>Laporan Forensik ${esc(state.fileName || "")}</title>
<style>
  @page{ size:A4 landscape; margin:14mm; }
  body{ font-family:"Times New Roman", serif; color:#111; font-size:11pt; line-height:1.45; }
  h1{ font-size:16pt; margin:0 0 2px; } h2{ font-size:12.5pt; margin:18px 0 6px; border-bottom:1px solid #999; padding-bottom:3px; }
  .sub{ color:#555; font-size:10pt; margin-bottom:12px; }
  table{ width:100%; border-collapse:collapse; font-size:9pt; } th,td{ border:1px solid #888; padding:4px 6px; vertical-align:top; text-align:left; }
  th{ background:#eee; } .m{ font-family:"Courier New", monospace; } .h{ font-size:7.5pt; word-break:break-all; width:20%; } .c{ text-align:center; }
  .meta td:first-child{ width:24%; font-weight:bold; background:#f6f6f6; }
  .status{ display:inline-block; padding:3px 10px; border:1.5px solid #111; font-weight:bold; letter-spacing:.05em; }
  p{ margin:4px 0 8px; text-align:justify; } tr{ page-break-inside:avoid; }
  .print-bar{ display:flex; align-items:center; justify-content:space-between; gap:12px; padding:10px 14px; margin-bottom:14px; background:#f4f4f7; border:1px solid #d4d4d8; border-radius:6px; font-family:Arial,sans-serif; font-size:10pt; }
  .print-btn{ background:#b91c5c; color:#fff; border:0; padding:7px 14px; border-radius:5px; font-weight:bold; cursor:pointer; font-size:9.5pt; }
  .close-btn{ background:#fff; color:#222; border:1px solid #bbb; padding:7px 12px; border-radius:5px; cursor:pointer; font-size:9.5pt; margin-left:6px; }
  @media print{ .no-print{ display:none !important; } }
</style></head><body>
  <div class="print-bar no-print">
    <div><b>Pratinjau Laporan PDF</b> &middot; Jika dialog cetak belum muncul otomatis, klik tombol di kanan lalu pilih <b>Save as PDF / Simpan sebagai PDF</b>.</div>
    <div>
      <button type="button" class="print-btn" onclick="window.print()">Cetak / Simpan PDF</button>
      <button type="button" class="close-btn" onclick="window.close()">Tutup</button>
    </div>
  </div>
  <h1>Laporan Analisis Artefak Bukti Digital pada Log Login Instagram</h1>
  <div class="sub">Kerangka kerja NIST SP 800-86 (Collection, Examination, Analysis, Reporting) · Pemrosesan Client-Side</div>

  <h2>1. Identitas Barang Bukti</h2>
  <table class="meta">
    <tr><td>Nama berkas</td><td>${esc(state.fileName || "-")}</td></tr>
    <tr><td>SHA-256 berkas</td><td class="m">${esc(state.fileHash || "-")}</td></tr>
    <tr><td>Tanggal laporan</td><td>${esc(now)}</td></tr>
    <tr><td>Rentang data</td><td>${esc(fmtDateTime(sessions[sessions.length - 1].date))} s.d. ${esc(fmtDateTime(sessions[0].date))}</td></tr>
    <tr><td>Baseline wilayah/negara asal</td><td>${esc(ab?.anchorCountry ? `Auto-Baseline (${ab.anchorCountry})` : "Auto-Baseline (Global)")}</td></tr>
    <tr><td>Baseline ISP terpercaya</td><td>${esc(ab?.trustedAutoIsps?.length ? `Auto-Baseline (${ab.trustedAutoIsps.join(", ")})` : "Auto-Baseline")}</td></tr>
  </table>

  <h2>2. Ringkasan Hasil</h2>
  <p>Status akun: <span class="status">${status}</span></p>
  <table>
    <tr><th>Total sesi</th><th>HIGH</th><th>MEDIUM</th><th>LOW</th><th>Skor sesi tertinggi</th><th>Alamat IP unik</th><th>Tidak teresolusi</th></tr>
    <tr class="c"><td class="c">${sessions.length}</td><td class="c">${high}</td><td class="c">${med}</td><td class="c">${low}</td><td class="c">${maxScore}</td>
      <td class="c">${new Set(sessions.map(s => s.ip)).size}</td><td class="c">${sessions.filter(s => !s.geo.resolved).length}</td></tr>
  </table>

  <h2>3. Kesimpulan Forensik</h2>
  ${narrative.map(p => `<p>${esc(p)}</p>`).join("")}

  <h2>4. Detail Sesi Login</h2>
  <table>
    <tr><th>No</th><th>Waktu Lokal</th><th>Alamat IP</th><th>Lokasi</th><th>ISP</th><th>Perangkat</th><th>Indikator</th><th>Skor</th><th>SHA-256 sesi</th></tr>
    ${rows}
  </table>

  <h2>5. Parameter Penilaian Risiko</h2>
  <table><tr><th>Parameter</th><th>Kriteria</th><th>Bobot</th></tr>${params}</table>
  <p>Klasifikasi: HIGH apabila skor ≥ 75, MEDIUM apabila 40–74, LOW apabila &lt; 40. Skor dibatasi maksimum 100.</p>

  <h2>6. Keterbatasan</h2>
  <p>Lokasi merupakan estimasi berdasarkan alokasi IPv4 publik melalui layanan failover ipinfo.io, ipwho.is, ipapi.co, dan get.geojs.io, bukan posisi GPS perangkat (pada jaringan seluler CGNAT, lokasi kota dapat merujuk ke simpul routing nasional penyedia jaringan). Alamat IPv6 tidak diresolusi lokasinya, namun tetap dinilai pada parameter yang tidak bergantung pada geolokasi. Deteksi proxy/VPN dilakukan dengan mencocokkan nama organisasi dan ASN terhadap daftar penyedia hosting, cloud, dan VPN. Penilaian jam tidak wajar (01.00–04.59) menyesuaikan zona waktu lokal pada sesi/berkas secara dinamis. Hasil analisis bersifat indikatif dan perlu dikonfirmasi kepada pemilik akun.</p>
</body></html>`;
}

function triggerFramePrint(html) {
  const old = document.getElementById("reportFrame");
  if (old) old.remove();
  const frame = document.createElement("iframe");
  frame.id = "reportFrame";
  frame.style.cssText = "position:fixed;right:0;bottom:0;width:1px;height:1px;opacity:0.01;border:0;pointer-events:none;";
  document.body.appendChild(frame);
  const doc = frame.contentDocument || frame.contentWindow.document;
  doc.open();
  doc.write(html);
  doc.close();
  frame.contentWindow.focus();
  frame.contentWindow.print();
}

function printReport() {
  if (!state.sessions.length) return;
  const html = buildReportHtml();
  const win = window.open("", "_blank");
  if (win) {
    win.document.open();
    win.document.write(html);
    win.document.close();
    win.focus();
    try { win.print(); } catch (_) { /* tombol Cetak/Simpan PDF tetap tersedia di pratinjau */ }
    return;
  }
  triggerFramePrint(html);
}

$("btnExportPdf").addEventListener("click", printReport);
