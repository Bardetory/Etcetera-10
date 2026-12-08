// Etcetera /10 : comptes et classement (Cloudflare Pages Functions + D1)
// Liaison D1 attendue : DB
const ITER = 20000;          // itérations PBKDF2 (le plan gratuit limite le temps de calcul)
const CAP_DAY = 3000;        // XP maximale créditée au classement par jour
const FIRST_MAX = 30000;     // XP initiale acceptée à la première synchronisation
const TOP = 50;              // taille du classement affiché
const SESSION_DAYS = 90;

const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const now = () => Math.floor(Date.now() / 1000);
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const safeEq = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
async function pbk(pw, salt, iter) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: iter }, key, 256));
}
async function mkHash(pw) { const salt = rnd(16); return { salt, hash: 'pbkdf2$' + ITER + '$' + await pbk(pw, salt, ITER) }; }
async function check(pw, salt, stored) { const p = String(stored).split('$'); return safeEq(await pbk(pw, salt, +p[1] || ITER), p[2] || ''); }
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
const err = (m, s = 400) => json({ error: m }, s);
const parisDay = () => new Intl.DateTimeFormat('fr-CA', { timeZone: 'Europe/Paris' }).format(new Date());
const weekKey = () => { const d = new Date(parisDay() + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() - (d.getUTCDay() + 6) % 7); return d.toISOString().slice(0, 10); };
const lvlOf = xp => Math.floor((1 + Math.sqrt(1 + xp / 12.5)) / 2);
const NAME_RE = /^[\p{L}\p{N}_.\-]{3,16}$/u;
const normRec = s => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
function newRecovery() {
  const al = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789', b = crypto.getRandomValues(new Uint8Array(12));
  const c = [...b].map(x => al[x % al.length]).join('');
  return c.slice(0, 4) + '-' + c.slice(4, 8) + '-' + c.slice(8, 12);
}
async function limited(db, key, max, win) {
  const r = await db.prepare('SELECT n, t FROM attempts WHERE key = ?').bind(key).first();
  return !!r && now() - r.t < win && r.n >= max;
}
async function bump(db, key, win) {
  const t = now();
  await db.prepare('INSERT INTO attempts (key, n, t) VALUES (?, 1, ?) ON CONFLICT(key) DO UPDATE SET n = CASE WHEN ? - t >= ? THEN 1 ELSE n + 1 END, t = CASE WHEN ? - t >= ? THEN ? ELSE t END')
    .bind(key, t, t, win, t, win, t).run();
}
const clear = (db, key) => db.prepare('DELETE FROM attempts WHERE key = ?').bind(key).run();
async function newSession(db, uid) {
  const tok = rnd(32), t = now();
  await db.prepare('INSERT INTO sessions (token_hash, user_id, created) VALUES (?, ?, ?)').bind(await sha(tok), uid, t).run();
  if (Math.random() < .1) await db.prepare('DELETE FROM sessions WHERE created < ?').bind(t - SESSION_DAYS * 86400).run();
  return tok;
}
function tokenOf(req) { const h = req.headers.get('authorization') || ''; return h.startsWith('Bearer ') ? h.slice(7) : ''; }
async function auth(db, req) {
  const t = tokenOf(req); if (t.length < 20) return null;
  const s = await db.prepare('SELECT user_id, created FROM sessions WHERE token_hash = ?').bind(await sha(t)).first();
  if (!s || now() - s.created > SESSION_DAYS * 86400) return null;
  return db.prepare('SELECT * FROM users WHERE id = ?').bind(s.user_id).first();
}
const RIDS = ['w', 'na', 'ca', 'sa', 'af', 'eu', 'ac', 'mo', 'as', 'oc'];
const clamp01 = x => Math.max(0, Math.min(1, +x || 0));
// Score de maîtrise (0 à 1000) : éléments acquis × précision × régularité
const mastery = (m, p, g) => Math.round(1000 * clamp01(m) * (0.5 + 0.5 * clamp01(p)) * (0.8 + 0.2 * clamp01(g)));
let tableReady = false;
async function ensureTables(db) {
  if (tableReady) return;
  await db.prepare('CREATE TABLE IF NOT EXISTS scores (user_id INTEGER NOT NULL, region TEXT NOT NULL, score INTEGER NOT NULL DEFAULT 0, m REAL NOT NULL DEFAULT 0, p REAL NOT NULL DEFAULT 0, g REAL NOT NULL DEFAULT 0, a INTEGER NOT NULL DEFAULT 0, t INTEGER NOT NULL DEFAULT 0, upd INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (user_id, region))').run();
  await db.prepare('CREATE INDEX IF NOT EXISTS idx_scores_rank ON scores(region, score DESC)').run();
  await db.prepare('CREATE TABLE IF NOT EXISTS defi (user_id INTEGER NOT NULL, day TEXT NOT NULL, acc INTEGER NOT NULL, secs INTEGER NOT NULL DEFAULT 0, upd INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (user_id, day))').run();
  await db.prepare('CREATE INDEX IF NOT EXISTS idx_defi_day ON defi(day, acc DESC)').run();
  try { await db.prepare('ALTER TABLE users ADD COLUMN avatar TEXT').run(); } catch (e) { } // déjà présente : normal
  tableReady = true;
}
const pub = u => ({ username: u.display, xp: u.xp, level: u.level, show: !!u.show_rank, av: u.avatar || '' });
const AV_RE = /^(data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+\/=]+|flag:[a-z]{2})$/;
const ipOf = req => req.headers.get('cf-connecting-ip') || 'x';

async function scoreOf(db, u, region, sea) {
  const wk = weekKey();
  const mine = await db.prepare('SELECT score, ws, wk, a FROM scores WHERE user_id = ? AND region = ?').bind(u.id, region).first();
  const score = mine ? (sea ? (mine.wk === wk ? mine.ws : 0) : mine.score) : 0;
  if (!u.show_rank) return { name: u.display, score, rank: null, hidden: true };
  if (!score && !sea) return { name: u.display, score: 0, rank: null, hidden: false };
  const r = sea
    ? await db.prepare('SELECT COUNT(*) AS c FROM scores s JOIN users x ON x.id = s.user_id WHERE x.show_rank = 1 AND s.region = ? AND s.wk = ? AND s.ws > ?').bind(region, wk, score).first()
    : await db.prepare('SELECT COUNT(*) AS c FROM scores s JOIN users x ON x.id = s.user_id WHERE x.show_rank = 1 AND s.region = ? AND (s.score > ? OR (s.score = ? AND s.a > ?))').bind(region, score, score, mine.a).first();
  return { name: u.display, score, rank: r.c + 1, hidden: false };
}

async function onRequest({ request, env, params }) {
  const db = env.DB;
  if (!db) return err('Base de données non reliée (liaison D1 « DB » manquante).', 500);
  try { await ensureTables(db); } catch (e) { return err('Base de données indisponible.', 500); }
  const route = [].concat(params.route || []).join('/');
  const url = new URL(request.url), method = request.method;
  let body = {};
  if (method === 'POST') {
    const txt = await request.text();
    if (txt.length > 400000) return err('Requête trop volumineuse.', 413);
    try { body = JSON.parse(txt || '{}'); } catch (e) { return err('Requête invalide.'); }
  }
  try {
    if (route === 'register' && method === 'POST') {
      const username = String(body.username || '').trim(), pw = String(body.password || '');
      if (!NAME_RE.test(username)) return err('Identifiant : 3 à 16 caractères (lettres, chiffres, _ - .).');
      if (pw.length < 6 || pw.length > 100) return err('Mot de passe : au moins 6 caractères.');
      const ipk = 'reg:' + ipOf(request);
      if (await limited(db, ipk, 8, 3600)) return err('Trop de créations de compte depuis cet appareil, réessaie plus tard.', 429);
      if (await db.prepare('SELECT id FROM users WHERE username = ?').bind(username).first()) return err('Cet identifiant est déjà pris.', 409);
      const p = await mkHash(pw), rec = newRecovery(), r = await mkHash(normRec(rec));
      const res = await db.prepare('INSERT INTO users (username, display, salt, hash, rsalt, rhash, created) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .bind(username, username, p.salt, p.hash, r.salt, r.hash, now()).run();
      await bump(db, ipk, 3600);
      const u = await db.prepare('SELECT * FROM users WHERE username = ?').bind(username).first();
      return json({ token: await newSession(db, u.id), user: pub(u), recovery: rec });
    }
    if (route === 'login' && method === 'POST') {
      const username = String(body.username || '').trim(), pw = String(body.password || '');
      const k1 = 'login:' + username.toLowerCase(), k2 = 'ip:' + ipOf(request);
      if (await limited(db, k1, 8, 600) || await limited(db, k2, 40, 600)) return err('Trop d’essais, réessaie dans quelques minutes.', 429);
      const u = username ? await db.prepare('SELECT * FROM users WHERE username = ?').bind(username).first() : null;
      const ok = u ? await check(pw, u.salt, u.hash) : (await pbk(pw, 'x', ITER), false);
      if (!ok) { await bump(db, k1, 600); await bump(db, k2, 600); return err('Identifiant ou mot de passe incorrect.', 401); }
      await clear(db, k1);
      return json({ token: await newSession(db, u.id), user: pub(u), data: u.data || null });
    }
    if (route === 'recover' && method === 'POST') {
      const username = String(body.username || '').trim(), pw = String(body.password || '');
      if (pw.length < 6 || pw.length > 100) return err('Nouveau mot de passe : au moins 6 caractères.');
      const k = 'rec:' + username.toLowerCase();
      if (await limited(db, k, 5, 3600)) return err('Trop d’essais, réessaie plus tard.', 429);
      const u = username ? await db.prepare('SELECT * FROM users WHERE username = ?').bind(username).first() : null;
      const ok = u ? await check(normRec(body.recovery), u.rsalt, u.rhash) : (await pbk('x', 'x', ITER), false);
      if (!ok) { await bump(db, k, 3600); return err('Identifiant ou code de récupération incorrect.', 401); }
      const p = await mkHash(pw), rec = newRecovery(), r = await mkHash(normRec(rec));
      await db.prepare('UPDATE users SET salt = ?, hash = ?, rsalt = ?, rhash = ? WHERE id = ?').bind(p.salt, p.hash, r.salt, r.hash, u.id).run();
      await db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(u.id).run();
      await clear(db, k);
      return json({ token: await newSession(db, u.id), user: pub(u), data: u.data || null, recovery: rec });
    }
    if (route === 'leaderboard' && method === 'GET') {
      let region = url.searchParams.get('scope') || 'w'; if (!RIDS.includes(region)) region = 'w';
      const sea = url.searchParams.get('kind') !== 'm', wk = weekKey();
      const u = await auth(db, request);
      const SC = 'CASE WHEN s.wk = ? THEN s.ws ELSE 0 END';
      const rs = sea
        ? await db.prepare('SELECT x.display AS display, x.avatar AS av, x.level AS level, ' + SC + ' AS score, s.score AS mast, CASE WHEN s.wk = ? THEN s.wp ELSE 0 END AS p, CASE WHEN s.wk = ? THEN s.wn ELSE 0 END AS wn, CASE WHEN s.wk = ? THEN s.wd ELSE 0 END AS wd FROM users x LEFT JOIN scores s ON s.user_id = x.id AND s.region = ? WHERE x.show_rank = 1 ORDER BY score DESC, mast DESC, x.id ASC LIMIT ?').bind(wk, wk, wk, wk, region, TOP).all()
        : await db.prepare('SELECT x.display AS display, x.avatar AS av, x.level AS level, s.score AS score, s.p AS p, s.g AS g, s.a AS a, s.t AS t FROM scores s JOIN users x ON x.id = s.user_id WHERE x.show_rank = 1 AND s.region = ? AND s.score > 0 ORDER BY s.score DESC, s.a DESC, x.id ASC LIMIT ?').bind(region, TOP).all();
      const rows = (rs.results || []).map((r, i) => ({ rank: i + 1, name: r.display, av: r.av || '', level: r.level, score: r.score || 0, mast: r.mast || 0, p: r.p || 0, g: r.g, a: r.a, t: r.t, wn: r.wn || 0, wd: r.wd || 0 }));
      const tot = sea
        ? await db.prepare('SELECT COUNT(*) AS c FROM users WHERE show_rank = 1').first()
        : await db.prepare('SELECT COUNT(*) AS c FROM scores s JOIN users x ON x.id = s.user_id WHERE x.show_rank = 1 AND s.region = ? AND s.score > 0').bind(region).first();
      return json({ rows, total: tot.c, region, week: wk, me: u ? await scoreOf(db, u, region, sea) : null });
    }
    if (route === 'masters' && method === 'GET') { // titre de Maître de chaque zone pour la semaine
      const rs = await db.prepare('SELECT region, display, ws FROM (SELECT s.region AS region, x.display AS display, s.ws AS ws, ROW_NUMBER() OVER (PARTITION BY s.region ORDER BY s.ws DESC, s.wn DESC, x.id ASC) AS n FROM scores s JOIN users x ON x.id = s.user_id WHERE x.show_rank = 1 AND s.wk = ? AND s.ws > 0) WHERE n = 1').bind(weekKey()).all();
      return json({ week: weekKey(), masters: rs.results || [] });
    }
    // routes qui demandent d'être connecté
    const u = await auth(db, request);
    if (!u) return err('Session expirée, reconnecte-toi.', 401);
    if (route === 'sync' && method === 'POST') {
      const xp = Math.max(0, Math.min(1e6, Math.floor(+body.xp || 0)));
      const today = parisDay(), wk = weekKey();
      let day = u.day_key === today ? u.day_xp : 0, week = u.week_key === wk ? u.week_xp : 0, total = u.xp, synced = u.synced;
      if (!u.synced) { total = Math.min(xp, FIRST_MAX); synced = 1; }
      else if (xp > total) { const add = Math.min(xp - total, Math.max(0, CAP_DAY - day)); total += add; day += add; week += add; }
      const data = typeof body.data === 'string' && body.data.length < 300000 ? body.data : u.data;
      const show = body.show === undefined ? u.show_rank : (body.show ? 1 : 0);
      await db.prepare('UPDATE users SET xp = ?, level = ?, day_key = ?, day_xp = ?, week_key = ?, week_xp = ?, synced = ?, show_rank = ?, data = ? WHERE id = ?')
        .bind(total, lvlOf(total), today, day, wk, week, synced, show, data, u.id).run();
      if (body.rk && typeof body.rk === 'object') {
        const st = [];
        for (const id of RIDS) {
          const r = body.rk[id]; if (!r || typeof r !== 'object') continue;
          const t = Math.max(0, Math.min(2000, Math.floor(+r.t || 0))), a = Math.max(0, Math.min(t, Math.floor(+r.a || 0)));
          const m = clamp01(r.m), p = clamp01(r.p), g = clamp01(r.g);
          const wc = clamp01(r.wc), wp = clamp01(r.wp), wa = clamp01(r.wa), wn = Math.max(0, Math.min(2000, Math.floor(+r.wn || 0))), wd = Math.max(0, Math.min(7, Math.floor(+r.wd || 0)));
          const okWk = r.wk === wk; /* seule la semaine en cours compte, calculée par le serveur */
          st.push(db.prepare('INSERT INTO scores (user_id, region, score, m, p, g, a, t, upd, wk, ws, wp, wn, wd) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(user_id, region) DO UPDATE SET wk = excluded.wk, ws = excluded.ws, wp = excluded.wp, wn = excluded.wn, wd = excluded.wd, score = excluded.score, m = excluded.m, p = excluded.p, g = excluded.g, a = excluded.a, t = excluded.t, upd = excluded.upd')
            .bind(u.id, id, mastery(m, p, g), m, p, g, a, t, now(), wk, okWk ? Math.round(1000 * wc * (.5 + .5 * wp) * (.8 + .2 * wa)) : 0, okWk ? wp : 0, okWk ? wn : 0, okWk ? wd : 0));
        }
        if (st.length) await db.batch(st);
      }
      const nu = await db.prepare('SELECT * FROM users WHERE id = ?').bind(u.id).first();
      return json({ user: pub(nu), week_xp: week });
    }
    if (route === 'logout' && method === 'POST') {
      await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha(tokenOf(request))).run();
      return json({ ok: true });
    }
    if (route === 'delete' && method === 'POST') {
      if (!(await check(String(body.password || ''), u.salt, u.hash))) return err('Mot de passe incorrect.', 401);
      await db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(u.id).run();
      await db.prepare('DELETE FROM scores WHERE user_id = ?').bind(u.id).run();
      await db.prepare('DELETE FROM users WHERE id = ?').bind(u.id).run();
      return json({ ok: true });
    }
    if (route === 'profile' && method === 'POST') {
      if (body.username !== undefined) {
        const nu = String(body.username || '').trim();
        if (!NAME_RE.test(nu)) return err('Pseudo : 3 à 16 caractères (lettres, chiffres, _ - .).');
        const k = 'ren:' + u.id; if (await limited(db, k, 6, 3600)) return err('Trop de changements, réessaie plus tard.', 429);
        const other = await db.prepare('SELECT id FROM users WHERE username = ? AND id <> ?').bind(nu, u.id).first();
        if (other) return err('Ce pseudo est déjà pris.', 409);
        await db.prepare('UPDATE users SET username = ?, display = ? WHERE id = ?').bind(nu, nu, u.id).run();
        await bump(db, k, 3600);
      }
      if (body.avatar !== undefined) {
        const av = String(body.avatar || '');
        if (av && (av.length > 12000 || !AV_RE.test(av))) return err('Photo invalide ou trop lourde.');
        await db.prepare('UPDATE users SET avatar = ? WHERE id = ?').bind(av || null, u.id).run();
      }
      return json({ user: pub(await db.prepare('SELECT * FROM users WHERE id = ?').bind(u.id).first()) });
    }
    if (route === 'password' && method === 'POST') {
      const k = 'pw:' + u.id; if (await limited(db, k, 6, 600)) return err('Trop d’essais, réessaie dans quelques minutes.', 429);
      const np = String(body.password || '');
      if (np.length < 6 || np.length > 100) return err('Nouveau mot de passe : au moins 6 caractères.');
      if (!(await check(String(body.old || ''), u.salt, u.hash))) { await bump(db, k, 600); return err('Mot de passe actuel incorrect.', 401); }
      const h = await mkHash(np), keep = await sha(tokenOf(request));
      await db.prepare('UPDATE users SET salt = ?, hash = ? WHERE id = ?').bind(h.salt, h.hash, u.id).run();
      await db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?').bind(u.id, keep).run(); // les autres appareils doivent se reconnecter
      await clear(db, k);
      return json({ ok: true });
    }
    if (route === 'defi/submit' && method === 'POST') { // un seul essai par jour ; le résultat est définitif
      const today = parisDay(); if (String(body.day) !== today) return err('Ce n’est pas le défi du jour.');
      const acc = Math.max(0, Math.min(1000, Math.round(+body.acc))), secs = Math.max(0, Math.min(86400, Math.round(+body.secs || 0)));
      if (!Number.isFinite(acc)) return err('Résultat invalide.');
      await db.prepare('INSERT INTO defi (user_id, day, acc, secs, upd) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, day) DO NOTHING').bind(u.id, today, acc, secs, now()).run();
      const mine = await db.prepare('SELECT acc, secs FROM defi WHERE user_id = ? AND day = ?').bind(u.id, today).first();
      return json({ done: true, acc: mine.acc, secs: mine.secs });
    }
    if (route === 'defi/board' && method === 'GET') {
      const today = parisDay(), scope = url.searchParams.get('scope') === 'all' ? 'all' : 'day';
      const mine = await db.prepare('SELECT acc, secs FROM defi WHERE user_id = ? AND day = ?').bind(u.id, today).first();
      if (!mine) return json({ done: false, rows: [] }); // le classement s'ouvre une fois le défi terminé
      let rows = [], me = null;
      if (scope === 'day') {
        const rs = await db.prepare('SELECT x.id AS uid, x.display AS name, x.avatar AS av, d.acc AS acc, d.secs AS secs FROM defi d JOIN users x ON x.id = d.user_id WHERE d.day = ? AND x.show_rank = 1 ORDER BY d.acc DESC, d.secs ASC, x.id ASC LIMIT ?').bind(today, TOP).all();
        rows = (rs.results || []).map((r, i) => ({ rank: i + 1, name: r.name, av: r.av || '', acc: r.acc, secs: r.secs, me: r.uid === u.id }));
        const c = await db.prepare('SELECT COUNT(*) AS c FROM defi d JOIN users x ON x.id = d.user_id WHERE d.day = ? AND x.show_rank = 1 AND (d.acc > ? OR (d.acc = ? AND d.secs < ?))').bind(today, mine.acc, mine.acc, mine.secs).first();
        me = { rank: u.show_rank ? c.c + 1 : null, acc: mine.acc, secs: mine.secs };
      } else { // moyenne de précision sur tous les défis joués ; absent du classement après 3 jours sans jouer
        const lim = new Date(today + 'T00:00:00Z'); lim.setUTCDate(lim.getUTCDate() - 3); const minDay = lim.toISOString().slice(0, 10);
        const rs = await db.prepare('SELECT x.id AS uid, x.display AS name, x.avatar AS av, AVG(d.acc) AS acc, COUNT(*) AS n, MAX(d.day) AS last FROM defi d JOIN users x ON x.id = d.user_id WHERE x.show_rank = 1 GROUP BY d.user_id HAVING MAX(d.day) >= ? ORDER BY AVG(d.acc) DESC, COUNT(*) DESC, x.id ASC LIMIT ?').bind(minDay, TOP).all();
        rows = (rs.results || []).map((r, i) => ({ rank: i + 1, name: r.name, av: r.av || '', acc: Math.round(r.acc), n: r.n, me: r.uid === u.id }));
        const av = await db.prepare('SELECT AVG(acc) AS a, COUNT(*) AS n FROM defi WHERE user_id = ?').bind(u.id).first();
        me = { rank: (rows.find(r => r.me) || {}).rank || null, acc: Math.round(av.a || 0), n: av.n };
      }
      return json({ done: true, scope, rows, me });
    }
    if (route === 'defi/status' && method === 'GET') {
      const mine = await db.prepare('SELECT acc, secs FROM defi WHERE user_id = ? AND day = ?').bind(u.id, parisDay()).first();
      return json({ done: !!mine, acc: mine ? mine.acc : 0, secs: mine ? mine.secs : 0 });
    }
    if (route === 'me' && method === 'GET') return json({ user: pub(u), data: u.data || '' });
    return err('Route inconnue.', 404);
  } catch (e) {
    return err('Erreur serveur.', 500);
  }
}

// Point d'entrée du Worker : /api/* -> comptes et classement, le reste -> le site (fichiers statiques)
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      return onRequest({ request, env, params: { route: url.pathname.slice(5).split('/').filter(Boolean) } });
    }
    return env.ASSETS.fetch(request);
  }
};
