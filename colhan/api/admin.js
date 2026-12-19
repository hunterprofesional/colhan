const L = require('./_lib'), crypto = require('crypto');
const OWNER = (process.env.ADMIN_USER || 'muaz').toLowerCase(), OPASS = process.env.ADMIN_PASS || '25200';
const eq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const PERM = { ust: ['view', 'ban', 'mute', 'res', 'addadmin'], orta: ['view', 'ban', 'mute'], alt: ['view', 'mute'] };

module.exports = async (q, s) => {
  const a = L.body(q), ip = L.ip(q), bad = (c, e) => s.status(c).json({ err: e });
  try {
    if (a.do === 'login') {
      if (process.env.ADMIN_IPS && !process.env.ADMIN_IPS.split(',').includes(ip)) return bad(403, 'Bu ağdan yönetim girişi yapılamaz.');
      const lk = (await L.get('lock:' + ip)) || { n: 0, until: 0 };
      if (lk.until > Date.now()) return bad(429, 'Çok fazla hatalı deneme. Kalan süre: ' + Math.ceil((lk.until - Date.now()) / 60000) + ' dk');
      const n = String(a.name || '').toLowerCase(); let rank = null;
      if (eq(n, OWNER) && eq(a.pass, OPASS)) rank = 'ust';
      else { const d = await L.get('a:' + n); if (d && eq(d.h, L.hash(a.pass, d.salt))) rank = d.rank; }
      if (!rank) {
        lk.n++; let m = 'Hatalı giriş. Kalan hak: ' + (3 - lk.n);
        if (lk.n >= 3) { lk.until = Date.now() + 108e5; lk.n = 0; m = '3 hatalı deneme. 3 saat boyunca giriş yapamazsın.'; }
        await L.set('lock:' + ip, lk); return bad(401, m);
      }
      await L.set('lock:' + ip, { n: 0, until: 0 });
      return s.json({ token: L.sign({ a: n }), rank });
    }
    const t = L.verify(a.token); if (!t || !t.a) return bad(401, 'oturum');
    const owner = eq(t.a, OWNER); let rank = 'ust';
    if (!owner) { const d = await L.get('a:' + t.a); if (!d) return bad(401, 'oturum'); rank = d.rank; }
    const can = p => PERM[rank].includes(p), nm = String(a.name || '').toLowerCase();
    if (a.do === 'users') {
      const us = [];
      for (const n of (await L.r('SMEMBERS', 'users')).slice(0, 200)) { const u = await L.get('u:' + n); if (u) us.push({ n: u.name, res: u.res, ban: u.ban, mute: u.mute, seen: u.seen }); }
      let ads = null;
      if (can('addadmin')) { ads = []; for (const n of await L.r('SMEMBERS', 'admins')) { const x = await L.get('a:' + n); if (x) ads.push({ n, rank: x.rank }); } }
      return s.json({ users: us, admins: ads, rank });
    }
    if (['ban', 'unban', 'mute', 'res'].includes(a.do)) {
      if (!can(a.do === 'unban' ? 'ban' : a.do)) return bad(403, 'Bu işlem için yetkin yok.');
      const u = await L.get('u:' + nm); if (!u) return bad(404, 'Oyuncu yok.');
      if (a.do === 'ban') u.ban = String(a.reason || 'kural ihlali').slice(0, 80);
      if (a.do === 'unban') u.ban = false;
      if (a.do === 'mute') u.mute = !u.mute;
      if (a.do === 'res') for (const k of ['gold', 'oil', 'water']) if (a[k] != null && a[k] !== '') u.res[k] = Math.max(0, +a[k] || 0);
      await L.set('u:' + nm, u); return s.json({ ok: 1 });
    }
    if (a.do === 'addadmin') {
      if (!can('addadmin')) return bad(403, 'Bu işlem için yetkin yok.');
      if (!/^[a-z0-9_]{3,16}$/.test(nm) || nm === OWNER || !PERM[a.rank] || String(a.pass || '').length < 4) return bad(400, 'Bilgiler geçersiz.');
      if (a.rank === 'ust' && !owner) return bad(403, 'Üst yönetimi sadece sunucu sahibi ekleyebilir.');
      const salt = crypto.randomBytes(8).toString('hex');
      await L.set('a:' + nm, { salt, h: L.hash(a.pass, salt), rank: a.rank }); await L.r('SADD', 'admins', nm);
      return s.json({ ok: 1 });
    }
    if (a.do === 'deladmin') {
      if (!can('addadmin')) return bad(403, 'Bu işlem için yetkin yok.');
      await L.r('DEL', 'a:' + nm); await L.r('SREM', 'admins', nm); return s.json({ ok: 1 });
    }
    if (a.do === 'chat') {
      if (a.text) { await L.r('LPUSH', 'chat:admin', JSON.stringify({ n: t.a, r: rank, m: String(a.text).slice(0, 200) })); await L.r('LTRIM', 'chat:admin', 0, 49); }
      return s.json({ chat: (await L.r('LRANGE', 'chat:admin', 0, 29)).map(JSON.parse).reverse() });
    }
    bad(400, 'Bilinmeyen işlem.');
  } catch (e) { bad(500, 'Sunucu hatası. Redis bağlı mı?'); }
};
