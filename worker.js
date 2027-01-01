// API untuk halaman /admin. File lain dilayani langsung sebagai aset statis.
// Rahasia ADMIN_PASSWORD (minimal 12 karakter) disetel di dashboard Cloudflare, bukan di repo.
const KUNCI = /^([a-z-]+_\d{1,3}|nomor_wa|foto_tentang_transparan|link_instagram)$/;
const UMUR = 60 * 60 * 12; // detik
const FOTO = /^(https:\/\/[^\s"'<>]{1,500}|\/foto\/[a-f0-9]{32})$/;
const MAKS_FOTO = 1_900_000; // batas satu baris D1 sekitar 2 MB
let siap = false;

const json = (data, status = 200, header = {}) => new Response(JSON.stringify(data), {
  status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...header }
});
const sidik = async teks => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(teks)))]
  .map(b => b.toString(16).padStart(2, '0')).join('');
const kukis = (isi, umur) => `__Host-sesi=${isi}; Path=/; Max-Age=${umur}; HttpOnly; Secure; SameSite=Strict`;

async function siapkan(db) {
  if (siap) return;
  await db.batch([
    'CREATE TABLE IF NOT EXISTS isi (kunci TEXT PRIMARY KEY, nilai TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS riwayat (id INTEGER PRIMARY KEY, kunci TEXT, lama TEXT, baru TEXT, waktu TEXT DEFAULT CURRENT_TIMESTAMP)',
    'CREATE TABLE IF NOT EXISTS sesi (token TEXT PRIMARY KEY, sandi TEXT, habis INTEGER)',
    'CREATE TABLE IF NOT EXISTS gagal (ip TEXT, waktu INTEGER)',
    'CREATE TABLE IF NOT EXISTS akun (no INTEGER PRIMARY KEY, nama TEXT, garam TEXT, hash TEXT, rahasia TEXT)',
    'CREATE TABLE IF NOT EXISTS foto (id TEXT PRIMARY KEY, tipe TEXT, data BLOB, waktu INTEGER)',
    'CREATE TABLE IF NOT EXISTS galeri (nama TEXT PRIMARY KEY, data TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS kunjungan (hari TEXT PRIMARY KEY, jumlah INTEGER NOT NULL)'
  ].map(q => db.prepare(q)));
  siap = true;
}

const acak = n => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2, '0')).join('');
// Password di database disimpan sebagai HMAC berkunci rahasia ADMIN_PASSWORD: isi database saja tidak cukup untuk menebaknya.
async function kunciSandi(env, garam, sandi) {
  const t = new TextEncoder();
  const k = await crypto.subtle.importKey('raw', t.encode(env.ADMIN_PASSWORD), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return [...new Uint8Array(await crypto.subtle.sign('HMAC', k, t.encode(garam + sandi)))].map(b => b.toString(16).padStart(2, '0')).join('');
}
// Akun buatan admin berlaku selama rahasia ADMIN_PASSWORD tidak diganti.
// Lupa ID atau password: ganti rahasia itu di Cloudflare, akun kembali ke awal.
async function akun(env) {
  const a = await env.DB.prepare('SELECT * FROM akun WHERE no=1').first();
  return a && a.rahasia === await sidik(env.ADMIN_PASSWORD) ? a : null;
}
const tanda = async (env, a) => a ? a.hash : sidik(env.ADMIN_PASSWORD);
async function cocok(env, a, id, sandi) {
  if (!a) return await sidik(sandi) === await sidik(env.ADMIN_PASSWORD);
  const benar = await kunciSandi(env, a.garam, sandi) === a.hash;
  return id.trim().toLowerCase() === a.nama && benar;
}

async function sudahMasuk(req, env) {
  const token = /(?:^|;\s*)__Host-sesi=([a-f0-9]+)/.exec(req.headers.get('Cookie') || '')?.[1];
  if (!token || !env.ADMIN_PASSWORD) return false;
  return !!await env.DB.prepare('SELECT 1 FROM sesi WHERE token=? AND sandi=? AND habis>?')
    .bind(await sidik(token), await tanda(env, await akun(env)), Date.now()).first();
}

async function sesiBaru(env) {
  const token = acak(32);
  await env.DB.prepare('INSERT INTO sesi VALUES (?,?,?)').bind(await sidik(token), await tanda(env, await akun(env)), Date.now() + UMUR * 1000).run();
  return json({ ok: true }, 200, { 'Set-Cookie': kukis(token, UMUR) });
}

// Periksa ID + password dengan batas percobaan. Mengembalikan null kalau benar.
async function tolak(req, env, id, sandi) {
  if (!env.ADMIN_PASSWORD || env.ADMIN_PASSWORD.length < 12)
    return json({ pesan: 'Password admin belum disetel di Cloudflare (minimal 12 karakter).' }, 503);
  const ip = req.headers.get('CF-Connecting-IP') || '-';
  const sejak = Date.now() - 15 * 60 * 1000;
  const n = await env.DB.prepare('SELECT COUNT(*) semua, COALESCE(SUM(ip=?),0) ini FROM gagal WHERE waktu>?').bind(ip, sejak).first();
  if (n.ini >= 5 || n.semua >= 100) return json({ pesan: 'Terlalu banyak percobaan. Coba lagi 15 menit lagi.' }, 429);
  if (await cocok(env, await akun(env), id, sandi)) return null;
  await env.DB.prepare('INSERT INTO gagal VALUES (?,?)').bind(ip, Date.now()).run();
  return json({ pesan: 'ID atau password salah.' }, 401);
}

async function masuk(req, env, badan) {
  const salah = await tolak(req, env, String(badan.id || ''), String(badan.password || ''));
  if (salah) return salah;
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sesi WHERE habis<?').bind(Date.now()),
    env.DB.prepare('DELETE FROM gagal WHERE waktu<?').bind(Date.now() - 15 * 60 * 1000)
  ]);
  return sesiBaru(env);
}

async function gantiAkun(req, env, badan) {
  const nama = String(badan.idBaru || '').trim().toLowerCase(), sandi = String(badan.sandiBaru || '');
  if (!/^[a-z0-9._-]{3,40}$/.test(nama)) return json({ pesan: 'ID 3-40 karakter: huruf, angka, titik, strip.' }, 400);
  if (sandi.length < 12 || sandi.length > 200) return json({ pesan: 'Password baru minimal 12 karakter.' }, 400);
  const salah = await tolak(req, env, String(badan.idLama || ''), String(badan.sandiLama || ''));
  // 400, bukan 401, supaya halaman admin tidak menganggap sesi habis
  if (salah) return salah.status === 401 ? json({ pesan: 'ID atau password lama salah.' }, 400) : salah;
  const garam = acak(16);
  await env.DB.batch([
    env.DB.prepare('INSERT OR REPLACE INTO akun VALUES (1,?,?,?,?)').bind(nama, garam, await kunciSandi(env, garam, sandi), await sidik(env.ADMIN_PASSWORD)),
    env.DB.prepare('DELETE FROM sesi') // perangkat lain harus masuk lagi
  ]);
  return sesiBaru(env);
}

// Mengembalikan [nilai bersih, pesan salah]. Nilai kosong = hapus, web kembali ke nilai cadangan.
function periksa(kunci, nilai) {
  if (!KUNCI.test(kunci) || typeof nilai !== 'string' || nilai.length > 1000) return [null, 'Isian tidak dikenal: ' + kunci];
  let v = nilai.trim();
  if (!v) return [''];
  if (kunci === 'nomor_wa') {
    v = v.replace(/\D/g, '').replace(/^(?:0|(?=8))/, '62');
    if (!/^628\d{7,11}$/.test(v)) return [null, 'Nomor WA tidak wajar.'];
  }
  if (kunci === 'foto_tentang_transparan' && !FOTO.test(v)) return [null, 'Foto Tentang tidak valid.'];
  if (kunci === 'link_instagram' && !/^https:\/\/(www\.)?instagram\.com\//.test(v)) return [null, 'Link Instagram harus diawali https://instagram.com/'];
  return [v];
}

async function simpan(env, badan) {
  const ubah = [];
  for (const [kunci, nilai] of Object.entries(badan.isi || {})) {
    const [v, salah] = periksa(kunci, nilai);
    if (salah) return json({ pesan: salah }, 400);
    ubah.push([kunci, v]);
  }
  if (!ubah.length || ubah.length > 300) return json({ pesan: 'Tidak ada yang disimpan.' }, 400);
  await env.DB.batch(ubah.flatMap(([k, v]) => [
    env.DB.prepare('INSERT INTO riwayat (kunci,lama,baru) VALUES (?1,(SELECT nilai FROM isi WHERE kunci=?1),?2)').bind(k, v),
    v ? env.DB.prepare('INSERT INTO isi VALUES (?1,?2) ON CONFLICT(kunci) DO UPDATE SET nilai=?2').bind(k, v)
      : env.DB.prepare('DELETE FROM isi WHERE kunci=?').bind(k)
  ]));
  return json({ ok: true });
}

async function bacaGaleri(db) {
  const { results } = await db.prepare('SELECT nama,data FROM galeri').all();
  return { slideshow: null, portofolio: null, video: null, ...Object.fromEntries(results.map(r => [r.nama, JSON.parse(r.data)])) };
}

const urlSah = daftar => Array.isArray(daftar) && daftar.length <= 100 && daftar.every(u => typeof u === 'string' && FOTO.test(u));
const teksSah = (t, maks) => typeof t === 'string' && t.length <= maks;
const YOUTUBE = /^https:\/\/(www\.|m\.)?(youtube\.com|youtu\.be)\/\S{0,200}(shorts\/|youtu\.be\/|[?&]v=)[\w-]{11}|^https:\/\/youtu\.be\/[\w-]{11}/;

async function simpanGaleri(env, { nama, data }) {
  const sah = nama === 'slideshow' ? urlSah(data)
    : nama === 'video' ? Array.isArray(data) && data.length <= 30 &&
      data.every(v => v && teksSah(v.link, 250) && YOUTUBE.test(v.link) && teksSah(v.judul, 100))
    : nama === 'portofolio' && Array.isArray(data) && data.length <= 30 &&
      data.every(k => k && teksSah(k.judul, 100) && k.judul.trim() && teksSah(k.deskripsi, 500) && urlSah(k.foto));
  if (!sah) return json({ pesan: nama === 'video' ? 'Link harus dari YouTube.' : 'Data foto tidak valid. Tiap kartu wajib punya judul.' }, 400);
  await env.DB.prepare('INSERT INTO galeri VALUES (?1,?2) ON CONFLICT(nama) DO UPDATE SET data=?2').bind(nama, JSON.stringify(data)).run();
  // Buang foto unggahan yang sudah tidak dipakai. Yang baru (kurang dari sehari) dibiarkan.
  await env.DB.prepare(`DELETE FROM foto WHERE waktu<?
    AND NOT EXISTS (SELECT 1 FROM galeri WHERE instr(data, foto.id))
    AND NOT EXISTS (SELECT 1 FROM isi WHERE instr(nilai, foto.id))`).bind(Date.now() - 86400000).run();
  return json({ ok: true });
}

async function unggah(req, env) {
  const tipe = req.headers.get('Content-Type');
  if (!['image/jpeg', 'image/webp', 'image/png'].includes(tipe)) return json({ pesan: 'File harus foto.' }, 400);
  if (Number(req.headers.get('Content-Length')) > MAKS_FOTO) return json({ pesan: 'Foto terlalu besar.' }, 413);
  const data = await req.arrayBuffer();
  if (!data.byteLength || data.byteLength > MAKS_FOTO) return json({ pesan: 'Foto terlalu besar.' }, 413);
  const id = crypto.randomUUID().replaceAll('-', '');
  await env.DB.prepare('INSERT INTO foto VALUES (?,?,?,?)').bind(id, tipe, data, Date.now()).run();
  return json({ url: '/foto/' + id });
}

// Leads dan ulasan tetap di Sheet. Diakses lewat Apps Script memakai rahasia LEADS_KUNCI, tidak disimpan di database.
async function sheet(env, param) {
  if (!env.LEADS_KUNCI || env.LEADS_KUNCI.length < 20 || !env.SHEET_URL)
    return json({ pesan: 'Rahasia LEADS_KUNCI belum disetel di Cloudflare (minimal 20 karakter).' }, 503);
  const r = await fetch(env.SHEET_URL + '?' + new URLSearchParams({ ...param, kunci: env.LEADS_KUNCI })).catch(() => null);
  const d = r && await r.json().catch(() => null);
  if (!d?.ok) return json({ pesan: 'Sheet menolak. Cek kode Apps Script (Terapkan versi baru) dan kunci ADMIN_KUNCI.' }, 502);
  return json(d);
}

// Tanggal menurut WIB
const hariIni = (mundur = 0) => new Date(Date.now() + 7 * 3600000 - mundur * 86400000).toISOString().slice(0, 10);

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const idFoto = /^\/foto\/([a-f0-9]{32})$/.exec(url.pathname)?.[1];
    if (!idFoto && !url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    try {
      await siapkan(env.DB);
      const rute = req.method + ' ' + url.pathname;
      if (idFoto) {
        const f = await env.DB.prepare('SELECT tipe,data FROM foto WHERE id=?').bind(idFoto).first();
        if (!f) return new Response('Tidak ada', { status: 404 });
        return new Response(new Uint8Array(f.data), { headers: {
          'Content-Type': f.tipe, 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' } });
      }
      // Versi publik: kartu yang disembunyikan tidak ikut terkirim
      if (rute === 'GET /api/galeri') {
        const g = await bacaGaleri(env.DB);
        if (g.portofolio) g.portofolio = g.portofolio.filter(k => !k.sembunyi);
        if (g.video) g.video = g.video.filter(v => !v.sembunyi);
        return json(g);
      }
      if (rute === 'GET /api/galeri-admin') {
        if (!await sudahMasuk(req, env)) return json({ pesan: 'Belum masuk.' }, 401);
        return json(await bacaGaleri(env.DB));
      }
      if (rute === 'GET /api/teks') {
        const { results } = await env.DB.prepare('SELECT kunci,nilai FROM isi').all();
        return json(Object.fromEntries(results.map(r => [r.kunci, r.nilai])));
      }
      if (rute === 'GET /api/riwayat') {
        if (!await sudahMasuk(req, env)) return json({ pesan: 'Belum masuk.' }, 401);
        const { results } = await env.DB.prepare("SELECT lama,baru,waktu FROM riwayat WHERE kunci='nomor_wa' ORDER BY id DESC LIMIT 10").all();
        return json(results);
      }
      if (rute === 'GET /api/leads') {
        if (!await sudahMasuk(req, env)) return json({ pesan: 'Belum masuk.' }, 401);
        return await sheet(env, { jenis: 'leads' });
      }
      if (rute === 'GET /api/ulasan') {
        if (!await sudahMasuk(req, env)) return json({ pesan: 'Belum masuk.' }, 401);
        return await sheet(env, { jenis: 'ulasan' });
      }
      if (rute === 'GET /api/statistik') {
        if (!await sudahMasuk(req, env)) return json({ pesan: 'Belum masuk.' }, 401);
        const { results } = await env.DB.prepare('SELECT hari,jumlah FROM kunjungan WHERE hari>=? ORDER BY hari').bind(hariIni(29)).all();
        const peta = Object.fromEntries(results.map(r => [r.hari, r.jumlah]));
        return json(Array.from({ length: 30 }, (_, i) => ({ hari: hariIni(29 - i), jumlah: peta[hariIni(29 - i)] || 0 })));
      }
      if (req.method !== 'POST') return json({ pesan: 'Tidak ada.' }, 404);
      if (req.headers.get('Origin') !== url.origin) return json({ pesan: 'Ditolak.' }, 403);
      if (rute === 'POST /api/foto') {
        if (!await sudahMasuk(req, env)) return json({ pesan: 'Belum masuk.' }, 401);
        return await unggah(req, env);
      }
      const badan = await req.json().catch(() => null);
      if (!badan) return json({ pesan: 'Isian rusak.' }, 400);
      if (rute === 'POST /api/kunjungan') {
        if (!env.PREVIEW) await env.DB.prepare('INSERT INTO kunjungan VALUES (?,1) ON CONFLICT(hari) DO UPDATE SET jumlah=jumlah+1').bind(hariIni()).run();
        return json({ ok: true });
      }
      if (rute === 'POST /api/login') return await masuk(req, env, badan);
      if (!await sudahMasuk(req, env)) return json({ pesan: 'Belum masuk.' }, 401);
      if (rute === 'POST /api/akun') return await gantiAkun(req, env, badan);
      if (rute === 'POST /api/simpan') return await simpan(env, badan);
      if (rute === 'POST /api/galeri') return await simpanGaleri(env, badan);
      if (rute === 'POST /api/ulasan') {
        if (!Number.isInteger(badan.baris) || badan.baris < 2 || !teksSah(badan.waktu, 50)) return json({ pesan: 'Isian tidak dikenal.' }, 400);
        return await sheet(env, { jenis: 'ulasan_set', baris: badan.baris, waktu: badan.waktu, tayang: badan.tayang ? '1' : '0' });
      }
      if (rute === 'POST /api/logout') {
        await env.DB.prepare('DELETE FROM sesi').run(); // keluar dari semua perangkat
        return json({ ok: true }, 200, { 'Set-Cookie': kukis('', 0) });
      }
      return json({ pesan: 'Tidak ada.' }, 404);
    } catch (err) {
      console.error(err);
      return json({ pesan: 'Database sedang bermasalah.' }, 500);
    }
  }
};
