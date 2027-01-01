// API untuk halaman /admin. File lain dilayani langsung sebagai aset statis.
// Rahasia ADMIN_PASSWORD (minimal 12 karakter) disetel di dashboard Cloudflare, bukan di repo.
const KUNCI = /^([a-z-]+_\d{1,3}|nomor_wa|foto_tentang_transparan|link_instagram)$/;
const UMUR = 60 * 60 * 12; // detik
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
    'CREATE TABLE IF NOT EXISTS gagal (ip TEXT, waktu INTEGER)'
  ].map(q => db.prepare(q)));
  siap = true;
}

async function sudahMasuk(req, env) {
  const token = /(?:^|;\s*)__Host-sesi=([a-f0-9]+)/.exec(req.headers.get('Cookie') || '')?.[1];
  if (!token || !env.ADMIN_PASSWORD) return false;
  return !!await env.DB.prepare('SELECT 1 FROM sesi WHERE token=? AND sandi=? AND habis>?')
    .bind(await sidik(token), await sidik(env.ADMIN_PASSWORD), Date.now()).first();
}

async function masuk(req, env, badan) {
  if (!env.ADMIN_PASSWORD || env.ADMIN_PASSWORD.length < 12)
    return json({ pesan: 'Password admin belum disetel di Cloudflare (minimal 12 karakter).' }, 503);
  const ip = req.headers.get('CF-Connecting-IP') || '-';
  const sejak = Date.now() - 15 * 60 * 1000;
  const n = await env.DB.prepare('SELECT COUNT(*) semua, COALESCE(SUM(ip=?),0) ini FROM gagal WHERE waktu>?').bind(ip, sejak).first();
  if (n.ini >= 5 || n.semua >= 100) return json({ pesan: 'Terlalu banyak percobaan. Coba lagi 15 menit lagi.' }, 429);
  if (await sidik(String(badan.password || '')) !== await sidik(env.ADMIN_PASSWORD)) {
    await env.DB.prepare('INSERT INTO gagal VALUES (?,?)').bind(ip, Date.now()).run();
    return json({ pesan: 'Password salah.' }, 401);
  }
  const token = [...crypto.getRandomValues(new Uint8Array(32))].map(b => b.toString(16).padStart(2, '0')).join('');
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sesi WHERE habis<?').bind(Date.now()),
    env.DB.prepare('DELETE FROM gagal WHERE waktu<?').bind(sejak),
    env.DB.prepare('INSERT INTO sesi VALUES (?,?,?)').bind(await sidik(token), await sidik(env.ADMIN_PASSWORD), Date.now() + UMUR * 1000)
  ]);
  return json({ ok: true }, 200, { 'Set-Cookie': kukis(token, UMUR) });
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
  if (kunci === 'foto_tentang_transparan' && !v.startsWith('https://')) return [null, 'Link foto harus diawali https://'];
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

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    try {
      await siapkan(env.DB);
      const rute = req.method + ' ' + url.pathname;
      if (rute === 'GET /api/teks') {
        const { results } = await env.DB.prepare('SELECT kunci,nilai FROM isi').all();
        return json(Object.fromEntries(results.map(r => [r.kunci, r.nilai])));
      }
      if (rute === 'GET /api/riwayat') {
        if (!await sudahMasuk(req, env)) return json({ pesan: 'Belum masuk.' }, 401);
        const { results } = await env.DB.prepare("SELECT lama,baru,waktu FROM riwayat WHERE kunci='nomor_wa' ORDER BY id DESC LIMIT 10").all();
        return json(results);
      }
      if (req.method !== 'POST') return json({ pesan: 'Tidak ada.' }, 404);
      if (req.headers.get('Origin') !== url.origin) return json({ pesan: 'Ditolak.' }, 403);
      const badan = await req.json().catch(() => null);
      if (!badan) return json({ pesan: 'Isian rusak.' }, 400);
      if (rute === 'POST /api/login') return await masuk(req, env, badan);
      if (!await sudahMasuk(req, env)) return json({ pesan: 'Belum masuk.' }, 401);
      if (rute === 'POST /api/simpan') return await simpan(env, badan);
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
