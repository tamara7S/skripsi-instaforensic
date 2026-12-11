/* Modul Pelaporan PDF A4 Landscape — Analisis Artefak Login Instagram
   Memakai jsPDF + AutoTable sehingga berkas benar-benar terunduh
   dalam orientasi mendatar (landscape), tanpa dialog cetak. */

function esc(v) {
  return String(v ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function buildForensicNarrative(sessions, { high, med, low, maxScore }) {
  const total = sessions.length;
  const highSessions = sessions.filter(s => s.level === "HIGH");

  let paragraphs = [];
  paragraphs.push(`Berdasarkan analisis terhadap ${total} sesi login yang tercatat dalam riwayat aktivitas Instagram, menggunakan framework NIST SP 800-86 (tahap Collection, Examination, Analysis, dan Reporting), ditemukan distribusi tingkat risiko sebagai berikut: ${high} sesi berkategori HIGH, ${med} sesi berkategori MEDIUM, dan ${low} sesi berkategori LOW, dengan skor risiko maksimum sebesar ${maxScore} dari skala 100.`);

  if (high > 0) {
    const contoh = highSessions[0];
    const indikator = contoh.flags.map(f => f.label).join(", ");
    paragraphs.push(`Salah satu sesi berisiko tinggi tercatat pada ${fmtDateTime(contoh.date)} dari IP ${contoh.ip} dengan indikator: ${indikator}. Akumulasi bobot indikator tersebut mencapai ambang HIGH (>= 75), sehingga sesi ini perlu dikonfirmasi kepada pemilik akun sebagai dugaan akses ilegal.`);
    paragraphs.push(`KESIMPULAN: Akun terindikasi diakses oleh pihak yang tidak berwenang. Tindakan yang disarankan: (1) mengganti kata sandi, (2) mengaktifkan autentikasi dua faktor, (3) meninjau dan mengakhiri sesi aktif yang tidak dikenali, (4) memeriksa perangkat yang tertaut ke akun.`);
  } else if (med > 0) {
    paragraphs.push(`Tidak ditemukan sesi dengan risiko tinggi, namun terdapat ${med} sesi yang menunjukkan satu atau lebih indikator anomali ringan hingga sedang (skor 40 s.d. 74). Sesi-sesi ini perlu diverifikasi secara manual oleh pemilik akun untuk memastikan keabsahannya.`);
    paragraphs.push(`KESIMPULAN: Tidak ada bukti kuat akses ilegal, namun disarankan kewaspadaan dan verifikasi manual terhadap sesi yang ditandai.`);
  } else {
    paragraphs.push(`Seluruh sesi login berada pada kategori risiko rendah (skor < 40). Perangkat, lokasi, dan waktu akses sesuai dengan baseline pemilik akun.`);
    paragraphs.push(`KESIMPULAN: Tidak ditemukan indikasi akses ilegal pada akun ini selama periode data yang dianalisis.`);
  }

  const ipv6Count = sessions.filter(s => s.isIpv6).length;
  if (ipv6Count > 0) {
    paragraphs.push(`Catatan: ${ipv6Count} dari ${total} sesi menggunakan alamat IPv6 yang tidak dapat diresolusi lokasinya melalui API geolokasi gratis. Kondisi ini merupakan keterbatasan teknis penelitian. Sesi tersebut tetap dinilai pada parameter yang tidak bergantung pada geolokasi.`);
  }

  return paragraphs;
}

function buildPdfReport() {
  const JsPDF = window.jspdf && window.jspdf.jsPDF;
  if (!JsPDF || !JsPDF.API || typeof JsPDF.API.autoTable !== "function") {
    showToast("Pembuat PDF gagal dimuat dari internet. Sambungkan internet, muat ulang halaman, lalu coba lagi.");
    return;
  }
  const sessions = state.sessions;
  if (!sessions.length) return;

  const chrono = [...sessions].sort((a, b) => a.timestamp - b.timestamp);
  const high = sessions.filter(s => s.level === "HIGH").length;
  const med = sessions.filter(s => s.level === "MEDIUM").length;
  const low = sessions.filter(s => s.level === "LOW").length;
  const maxScore = Math.max(...sessions.map(s => s.score), 0);
  const ab = state.autoBaseline;
  const status = high ? "TERINDIKASI AKSES TIDAK SAH" : med ? "PERLU VERIFIKASI" : "AMAN";
  const narrative = buildForensicNarrative(sessions, { high, med, low, maxScore });

  const doc = new JsPDF({ orientation: "landscape", unit: "mm", format: "a4" });
  const PAGE_W = doc.internal.pageSize.getWidth();
  const PAGE_H = doc.internal.pageSize.getHeight();
  const M = 14;
  const CONTENT_W = PAGE_W - M * 2;
  let y = M;

  const ensure = (need) => {
    if (y + need > PAGE_H - 18) { doc.addPage(); y = M; }
  };

  function heading(text) {
    ensure(18);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(12);
    doc.setTextColor(20);
    doc.text(text, M, y);
    y += 2.2;
    doc.setDrawColor(150);
    doc.setLineWidth(0.3);
    doc.line(M, y, PAGE_W - M, y);
    y += 6;
  }

  function paragraph(text, size = 9.5, gap = 3.5) {
    doc.setFont("helvetica", "normal");
    doc.setFontSize(size);
    doc.setTextColor(30);
    const lines = doc.splitTextToSize(String(text), CONTENT_W);
    const lh = size * 0.42 + 1.1;
    lines.forEach(line => {
      ensure(lh);
      doc.text(line, M, y);
      y += lh;
    });
    y += gap;
  }

  function table(opts) {
    ensure(24);
    doc.autoTable(Object.assign({
      startY: y,
      margin: { left: M, right: M, top: M, bottom: 16 },
      theme: "grid",
      styles: { fontSize: 7.5, cellPadding: 1.6, lineColor: [150, 150, 158], lineWidth: 0.15, textColor: 25, overflow: "linebreak" },
      headStyles: { fillColor: [232, 232, 238], textColor: 20, fontStyle: "bold" },
      alternateRowStyles: { fillColor: [248, 248, 251] },
    }, opts));
    y = doc.lastAutoTable.finalY + 9;
  }

  /* ---- Judul ---- */
  doc.setFont("helvetica", "bold");
  doc.setFontSize(15);
  doc.setTextColor(15);
  doc.text("Laporan Analisis Artefak Bukti Digital pada Log Login Instagram", M, y);
  y += 6.5;
  doc.setFont("helvetica", "normal");
  doc.setFontSize(9);
  doc.setTextColor(90);
  doc.text("Kerangka NIST SP 800-86 (Collection, Examination, Analysis, Reporting) | Seluruh data diproses di perangkat pengguna", M, y);
  y += 11;
  doc.setTextColor(30);

  /* ---- 1. Identitas barang bukti ---- */
  heading("1. Identitas Barang Bukti");
  const tz = ab?.anchorTzHours ?? 7;
  table({
    body: [
      ["Nama berkas", state.fileName || "-"],
      ["SHA-256 berkas", state.fileHash || "-"],
      ["Tanggal laporan", fmtDateTime(new Date())],
      ["Rentang data", `${fmtDateTime(chrono[0].date)} s.d. ${fmtDateTime(chrono[chrono.length - 1].date)}`],
      ["Wilayah asal (otomatis)", ab?.anchorCountry && Number.isFinite(ab.anchorLat) ? `${ab.anchorCountry} (${ab.anchorLat.toFixed(2)}, ${ab.anchorLon.toFixed(2)})` : (ab?.anchorCountry || "Global")],
      ["Zona waktu acuan", `UTC${tz >= 0 ? "+" : ""}${tz}`],
      ["ISP mayoritas", ab?.trustedAutoIsps?.length ? ab.trustedAutoIsps.slice(0, 3).join(", ") : "-"],
      ["Perangkat dominan", ab?.dominantDevice || "-"],
    ],
    columnStyles: {
      0: { cellWidth: 55, fontStyle: "bold", fillColor: [246, 246, 249] },
    },
  });

  /* ---- 2. Ringkasan hasil ---- */
  heading("2. Ringkasan Hasil");
  doc.setFont("helvetica", "bold");
  doc.setFontSize(10.5);
  doc.setTextColor(...(high ? [190, 18, 60] : med ? [176, 116, 10] : [16, 130, 90]));
  doc.text(`Status akun: ${status}`, M, y);
  y += 7;
  doc.setTextColor(30);
  table({
    head: [["Total sesi", "HIGH", "MEDIUM", "LOW", "Skor tertinggi", "IP unik", "Tidak teresolusi"]],
    body: [[sessions.length, high, med, low, maxScore, new Set(sessions.map(s => s.ip)).size, sessions.filter(s => !s.geo.resolved).length]],
    styles: { halign: "center", fontSize: 9 },
  });

  /* ---- 3. Kesimpulan forensik ---- */
  heading("3. Kesimpulan Forensik");
  narrative.forEach(p => paragraph(p));

  /* ---- 4. Detail sesi login ---- */
  heading("4. Detail Sesi Login (urut dari login terlama)");
  table({
    head: [["No", "Waktu Login", "Alamat IP", "Lokasi", "ISP", "Perangkat", "Indikator Risiko", "Skor"]],
    body: chrono.map((s, i) => [
      i + 1,
      fmtDateTime(s.date),
      s.ip,
      s.geo.resolved ? `${s.geo.city}, ${s.geo.country}` : "Tidak teresolusi",
      s.geo.resolved ? s.geo.isp : "-",
      s.device.label,
      s.flags.length ? s.flags.map(f => `${f.label} (+${f.weight})`).join("; ") : "Normal",
      `${s.score} / ${s.level}`,
    ]),
    styles: { fontSize: 7, cellPadding: 1.4 },
    columnStyles: {
      0: { cellWidth: 8, halign: "center" },
      1: { cellWidth: 28 },
      2: { cellWidth: 28 },
      3: { cellWidth: 33 },
      4: { cellWidth: 34 },
      5: { cellWidth: 32 },
      6: { cellWidth: 78 },
      7: { cellWidth: 28, halign: "center" },
    },
  });

  /* ---- 5. Segel SHA-256 per sesi ---- */
  heading("5. Segel Integritas SHA-256 per Sesi");
  paragraph("Kode berikut dihitung dari gabungan IP, waktu, dan User-Agent tiap sesi. Kode ini dipakai sebagai bukti bahwa data sesi tidak diubah.", 9);
  table({
    head: [["No", "Waktu Login", "SHA-256 sesi"]],
    body: chrono.map((s, i) => [i + 1, fmtDateTime(s.date), s.hash]),
    styles: { fontSize: 6.8, cellPadding: 1.2 },
    columnStyles: {
      0: { cellWidth: 8, halign: "center" },
      1: { cellWidth: 32 },
      2: { font: "courier" },
    },
  });

  /* ---- 6. Parameter penilaian ---- */
  heading("6. Parameter Penilaian Risiko");
  table({
    head: [["Parameter", "Kriteria", "Bobot"]],
    body: PARAMS.map(p => [p.name, p.desc, `+${RISK_WEIGHTS[p.key]}`]),
    columnStyles: {
      0: { cellWidth: 62 },
      2: { cellWidth: 20, halign: "center" },
    },
  });
  paragraph("Klasifikasi: HIGH apabila skor >= 75, MEDIUM apabila 40 s.d. 74, LOW apabila < 40. Skor dibatasi maksimum 100.", 9);

  /* ---- 7. Keterbatasan ---- */
  heading("7. Keterbatasan");
  paragraph("Lokasi merupakan estimasi berdasarkan alokasi IPv4 publik melalui layanan failover ipinfo.io, ipwho.is, ipapi.co, dan get.geojs.io, bukan posisi GPS perangkat (pada jaringan seluler CGNAT, lokasi kota dapat merujuk ke simpul routing nasional penyedia jaringan). Alamat IPv6 tidak diresolusi lokasinya, namun tetap dinilai pada parameter yang tidak bergantung pada geolokasi. Deteksi proxy/VPN dilakukan dengan mencocokkan nama organisasi dan ASN terhadap daftar penyedia hosting, cloud, dan VPN. Penilaian jam tidak wajar (01.00 - 04.59) menyesuaikan zona waktu lokal pada sesi/berkas secara dinamis. Hasil analisis bersifat indikatif dan perlu dikonfirmasi kepada pemilik akun.");

  /* ---- Kaki halaman ---- */
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(115);
    doc.text("Laporan Analisis Artefak Login Instagram | NIST SP 800-86", M, PAGE_H - 8);
    doc.text(`Halaman ${p} dari ${totalPages}`, PAGE_W - M, PAGE_H - 8, { align: "right" });
  }

  const stamp = new Date().toISOString().slice(0, 10);
  doc.save(`Laporan_Forensik_Instagram_${stamp}.pdf`);
  showToast("Laporan PDF (A4 landscape) sudah diunduh.");
}

const btnExportPdfEl = $("btnExportPdf");
if (btnExportPdfEl) btnExportPdfEl.addEventListener("click", buildPdfReport);
