const L = require('./_lib'), crypto = require('crypto');
const COST = { mine: { gold: 100 }, pump: { gold: 150 }, well: { gold: 100 }, barracks: { gold: 200, water: 50 } };
const RATE = { hall: { gold: 1 }, mine: { gold: 2 }, pump: { oil: 1 }, well: { water: 1.5 } };
const UNIT = { soldier: { gold: 50, oil: 20, water: 10 }, worker: { gold: 30, water: 10 } };
const tick = u => { const dt = Math.min((Date.now() - u.last) / 1000, 86400); u.last = Date.now(); for (const b of u.b) for (const k in RATE[b.t]) u.res[k] = Math.min(1e4, u.res[k] + RATE[b.t][k] * dt * (1 + .1 * u.units.worker)); };
const pay = (u, c) => Object.keys(c).every(k => u.res[k] >= c[k]) && (Object.keys(c).forEach(k => u.res[k] -= c[k]), true);
const save = async (u, lan) => { u.lan = lan; u.seen = Date.now(); await L.set('u:' + u.name, u); await L.r('SADD', 'users', u.name); await L.r('SADD', 'lan:' + lan, u.name); };

module.exports = async (q, s) => {
  const a = L.body(q), lan = crypto.createHash('md5').update(L.ip(q)).digest('hex').slice(0, 10);
  const bad = (c, e) => s.status(c).json({ err: e });
  try {
    if (a.do === 'register' || a.do === 'login') {
      const n = String(a.name || '').toLowerCase(), p = String(a.pass || '');
      if (!/^[a-z0-9_]{3,16}$/.test(n) || p.length < 4) return bad(400, 'Kullanıcı adı 3-16 harf/rakam/_ olmalı, şifre en az 4 karakter.');
      let u = await L.get('u:' + n);
      if (a.do === 'register') {
        if (u) return bad(400, 'Bu kullanıcı adı alınmış.');
        const salt = crypto.randomBytes(8).toString('hex');
        u = { name: n, salt, h: L.hash(p, salt), res: { gold: 300, oil: 50, water: 100 }, b: [{ t: 'hall', x: 4, y: 4 }], units: { soldier: 0, worker: 0 }, last: Date.now(), av: { e: '🧙', c: '#e0b84c' }, ban: false, mute: false, rc: 0 };
      } else if (!u || u.h !== L.hash(p, u.salt)) return bad(401, 'Kullanıcı adı veya şifre hatalı.');
      if (u.ban) return bad(403, 'Hesabın banlı: ' + u.ban);
      await save(u, lan);
      return s.json({ token: L.sign({ n }) });
    }
    const t = L.verify(a.token); if (!t || !t.n) return bad(401, 'oturum');
    const u = await L.get('u:' + t.n); if (!u) return bad(401, 'oturum');
    if (u.ban) return bad(403, 'Hesabın banlı: ' + u.ban);
    tick(u); let note = null;
    if (a.do === 'build') {
      const x = +a.x, y = +a.y;
      if (!COST[a.t] || !(x >= 0 && x < 10 && y >= 0 && y < 10) || u.b.some(b => b.x === x && b.y === y)) return bad(400, 'Buraya inşa edilemez.');
      if (!pay(u, COST[a.t])) return bad(400, 'Kaynak yetersiz.');
      u.b.push({ t: a.t, x, y });
    } else if (a.do === 'train') {
      if (!UNIT[a.t] || !u.b.some(b => b.t === 'barracks')) return bad(400, 'Önce kışla inşa et.');
      if (!pay(u, UNIT[a.t])) return bad(400, 'Kaynak yetersiz.');
      u.units[a.t]++;
    } else if (a.do === 'avatar') {
      const e = Array.from(String(a.e || '')); if (e.length === 1) u.av.e = e[0];
      if (/^#[0-9a-f]{6}$/i.test(a.c)) u.av.c = a.c;
    } else if (a.do === 'raid') {
      const v = await L.get('u:' + String(a.target).toLowerCase());
      if (!v || v.name === u.name || v.lan !== lan) return bad(400, 'Hedef aynı ağda değil.');
      if (u.rc > Date.now()) return bad(400, 'Yeni saldırı için biraz bekle.');
      tick(v); const r = Math.min(.3, .05 + .03 * u.units.soldier), g = {};
      for (const k in v.res) { g[k] = Math.floor(v.res[k] * r); v.res[k] -= g[k]; u.res[k] += g[k]; }
      u.rc = Date.now() + 6e4; await L.set('u:' + v.name, v);
      note = `Yağma: +${g.gold} altın, +${g.oil} petrol, +${g.water} su`;
    } else if (a.do === 'chat' && a.text) {
      if (u.mute) return bad(403, 'Susturuldun.');
      await L.r('LPUSH', 'chat:' + lan, JSON.stringify({ n: u.name, e: u.av.e, m: String(a.text).slice(0, 200) }));
      await L.r('LTRIM', 'chat:' + lan, 0, 49);
    }
    await save(u, lan);
    const nb = [];
    for (const n of await L.r('SMEMBERS', 'lan:' + lan)) { if (n === u.name) continue; const v = await L.get('u:' + n); if (v && !v.ban) nb.push({ n, e: v.av.e }); }
    const chat = (await L.r('LRANGE', 'chat:' + lan, 0, 29)).map(JSON.parse).reverse();
    s.json({ me: { name: u.name, res: u.res, b: u.b, units: u.units, av: u.av }, nb: nb.slice(0, 15), chat, note });
  } catch (e) { bad(500, 'Sunucu hatası. Redis bağlı mı?'); }
};
