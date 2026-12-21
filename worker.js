/* ==========================================================
   STREET FADE — Cloudflare Worker (sitio + API + panel admin)
   Pegá este archivo COMPLETO en el editor de tu Worker.
   Necesita: una base D1 conectada con el nombre DB y dos
   secretos: ADMIN_PASSWORD y SESSION_SECRET (ver LEEME.md).
   ========================================================== */

const TZ = 'America/Argentina/San_Juan';
const DEFAULTS = {
  open_time: '10:00', close_time: '21:00', slot_step: '45', min_advance_hours: '24', window_days: '21',
  closed_weekdays: '0', loyalty_discount_at: '5', loyalty_discount_pct: '15', loyalty_free_at: '10',
  msg_confirm: 'Hola {nombre}! Te confirmamos tu turno en STREET FADE: {servicio}, {dia} a las {hora} h. ¡Te esperamos! 💈',
  msg_reject: 'Hola {nombre}! No pudimos confirmar tu turno de {servicio} del {dia} a las {hora} h. Escribinos y buscamos otro horario.'
};
const STATUSES = ['pendiente', 'confirmado', 'rechazado', 'cancelado', 'realizado'];
const SEC = { 'x-content-type-options': 'nosniff', 'referrer-policy': 'same-origin', 'x-frame-options': 'DENY' };
const enc = new TextEncoder();

class Err extends Error { constructor(m, s = 400) { super(m); this.status = s; } }
const json = (d, s = 200, h = {}) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...SEC, ...h } });
const page = (html, h = {}) => new Response(html, { headers: { 'content-type': 'text/html; charset=utf-8', ...SEC, ...h } });

/* ---------- Seguridad ---------- */
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function hmac(secret, data) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64(await crypto.subtle.sign('HMAC', k, enc.encode(data)));
}
const same = (a, b) => { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };
async function isAdmin(req, env) {
  const m = (req.headers.get('cookie') || '').match(/(?:^|; )sf_admin=([^;]+)/);
  if (!m || !env.SESSION_SECRET) return false;
  const [exp, sig] = m[1].split('.');
  if (!exp || !sig || +exp < Date.now()) return false;
  return same(sig, await hmac(env.SESSION_SECRET, 'admin.' + exp));
}
// La IP solo se usa (hasheada) para frenar abusos. No se guarda para identificar a nadie.
const ipKey = async (req, env) => (await hmac(env.SESSION_SECRET || 'x', req.headers.get('cf-connecting-ip') || '')).slice(0, 16);
async function rate(env, key, max, windowSec) {
  const now = Math.floor(Date.now() / 1000);
  const r = await env.DB.prepare('SELECT n, reset_at FROM rate_limits WHERE key=?').bind(key).first();
  if (!r || r.reset_at <= now) {
    await env.DB.prepare('INSERT OR REPLACE INTO rate_limits(key,n,reset_at) VALUES(?,?,?)').bind(key, 1, now + windowSec).run();
    return true;
  }
  if (r.n >= max) return false;
  await env.DB.prepare('UPDATE rate_limits SET n=n+1 WHERE key=?').bind(key).run();
  return true;
}

/* ---------- Utilidades ---------- */
function nowSJ() {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date()).map(x => [x.type, x.value]));
  return { y: +p.year, m: +p.month, d: +p.day, h: +p.hour, min: +p.minute };
}
const ymd = dt => dt.toISOString().slice(0, 10);
const toMin = s => { const [h, m] = s.split(':').map(Number); return h * 60 + m; };
const hhmm = t => String(Math.floor(t / 60)).padStart(2, '0') + ':' + String(t % 60).padStart(2, '0');
const nk = s => String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim().split(/\s+/)[0];
const slug = s => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

// Devuelve 549 + 10 dígitos (formato de WhatsApp) o null.
function normPhone(raw) {
  let d = String(raw || '').replace(/\D/g, '').replace(/^00/, '');
  if (d.startsWith('54')) d = d.slice(2);
  d = d.replace(/^0/, '');
  if (d.length === 11 && d[0] === '9') d = d.slice(1);
  if (d.length === 12) for (const k of [3, 2, 4]) if (d.slice(k, k + 2) === '15') { d = d.slice(0, k) + d.slice(k + 2); break; }
  return d.length === 10 ? '549' + d : null;
}

async function settings(env) {
  const { results } = await env.DB.prepare('SELECT key,value FROM settings').all();
  const o = { ...DEFAULTS };
  for (const r of results) o[r.key] = r.value;
  return o;
}

/* ---------- Disponibilidad ---------- */
function daySlots(S, svc, date, busy, nowMs) {
  const [y, m, d] = date.split('-').map(Number);
  if (S.closed_weekdays.split(',').includes(String(new Date(Date.UTC(y, m - 1, d)).getUTCDay()))) return [];
  const open = toMin(S.open_time), close = toMin(S.close_time), step = Math.max(5, +S.slot_step), dur = svc.duration_min, out = [];
  for (let t = open; t + dur <= close; t += step) {
    const ok = !busy.some(b => b.start_min < t + dur && b.end_min > t) &&
      Date.UTC(y, m - 1, d, Math.floor(t / 60), t % 60) - nowMs >= (+S.min_advance_hours) * 36e5;
    out.push({ t: hhmm(t), ok });
  }
  return out;
}
async function availability(env, svc) {
  const S = await settings(env), n = nowSJ(), nowMs = Date.UTC(n.y, n.m - 1, n.d, n.h, n.min), start = Date.UTC(n.y, n.m - 1, n.d);
  const dates = [];
  for (let i = 0; i <= +S.window_days; i++) dates.push(ymd(new Date(start + i * 864e5)));
  const { results } = await env.DB.prepare("SELECT date,start_min,end_min FROM bookings WHERE date BETWEEN ? AND ? AND status IN ('pendiente','confirmado')").bind(dates[0], dates[dates.length - 1]).all();
  const days = [];
  for (const date of dates) {
    const slots = daySlots(S, svc, date, results.filter(r => r.date === date), nowMs);
    if (slots.some(s => s.ok)) days.push({ date, slots });
  }
  return days;
}

/* ---------- API pública ---------- */
async function book(req, env) {
  const b = await req.json().catch(() => ({}));
  if (b.website) return { ok: true }; // trampa para bots
  if (!(await rate(env, 'book:' + await ipKey(req, env), 10, 3600))) throw new Err('Demasiados intentos. Probá más tarde.', 429);
  const svc = await env.DB.prepare('SELECT * FROM services WHERE id=? AND active=1').bind(String(b.service || '')).first();
  if (!svc) throw new Err('Servicio no disponible.');
  const name = String(b.name || '').trim().slice(0, 80), note = String(b.note || '').trim().slice(0, 300), phone = normPhone(b.phone);
  if (name.length < 2) throw new Err('Ingresá tu nombre y apellido.');
  if (!phone) throw new Err('Ingresá tu teléfono con código de área, sin 0 ni 15 (ej: 264 555 1234).');
  if (svc.need_note && !note) throw new Err('Contanos qué necesitás.');
  const date = String(b.date || ''), time = String(b.time || '');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !/^\d{2}:\d{2}$/.test(time)) throw new Err('Elegí día y hora.');
  const S = await settings(env), n = nowSJ(), nowMs = Date.UTC(n.y, n.m - 1, n.d, n.h, n.min), today = ymd(new Date(Date.UTC(n.y, n.m - 1, n.d)));
  const { results } = await env.DB.prepare("SELECT start_min,end_min FROM bookings WHERE date=? AND status IN ('pendiente','confirmado')").bind(date).all();
  const slot = daySlots(S, svc, date, results, nowMs).find(s => s.t === time);
  if (!slot || !slot.ok) throw new Err('Ese horario ya no está disponible. Elegí otro.', 409);
  const open = await env.DB.prepare("SELECT COUNT(*) c FROM bookings WHERE phone=? AND status IN ('pendiente','confirmado') AND date>=?").bind(phone, today).first();
  if (open.c >= 3) throw new Err('Ya tenés varios turnos pendientes. Esperá a que se confirmen.', 429);
  const iso = new Date().toISOString();
  await env.DB.prepare('INSERT INTO customers(phone,name,created_at) VALUES(?,?,?) ON CONFLICT(phone) DO NOTHING').bind(phone, name, iso).run();
  const cust = await env.DB.prepare('SELECT id FROM customers WHERE phone=?').bind(phone).first();
  const st = toMin(time), en = st + svc.duration_min;
  const r = await env.DB.prepare("INSERT INTO bookings(customer_id,name,phone,service_id,service_name,price_text,date,start_min,end_min,note,created_at) SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM bookings WHERE date=? AND status IN ('pendiente','confirmado') AND start_min<? AND end_min>?)")
    .bind(cust.id, name, phone, svc.id, svc.name, svc.price_text, date, st, en, note, iso, date, en, st).run();
  if (!r.meta.changes) throw new Err('Ese horario ya fue tomado. Elegí otro.', 409);
  return { ok: true };
}

async function card(req, env) {
  const b = await req.json().catch(() => ({}));
  if (!(await rate(env, 'card:' + await ipKey(req, env), 20, 3600))) throw new Err('Demasiados intentos. Probá más tarde.', 429);
  const phone = normPhone(b.phone);
  const c = phone && await env.DB.prepare('SELECT * FROM customers WHERE phone=?').bind(phone).first();
  if (!c || nk(c.name) !== nk(b.name)) throw new Err('No encontramos una tarjeta con esos datos. Usá el mismo nombre y teléfono con los que reservaste.', 404);
  const S = await settings(env);
  const d = await env.DB.prepare("SELECT COUNT(*) c FROM bookings WHERE customer_id=? AND status='realizado'").bind(c.id).first();
  return { name: c.name.split(' ')[0], cuts: Math.max(0, d.c + c.adjust), discount_at: +S.loyalty_discount_at, discount_pct: +S.loyalty_discount_pct, free_at: +S.loyalty_free_at };
}

/* ---------- API del panel ---------- */
async function admin(req, env, url, p, m) {
  const body = m === 'GET' ? {} : await req.json().catch(() => ({}));
  const q = p.slice(11);
  let mm;
  if (q === 'me') return { ok: true };

  if (q === 'bookings' && m === 'GET') {
    const g = url.searchParams.get('g') || 'pendiente';
    const where = { pendiente: "status='pendiente'", agenda: "status='confirmado'", realizado: "status='realizado'", otros: "status IN ('cancelado','rechazado')" }[g];
    if (!where) throw new Err('Filtro inválido');
    const o = g === 'pendiente' || g === 'agenda' ? 'ASC' : 'DESC';
    const { results } = await env.DB.prepare('SELECT * FROM bookings WHERE ' + where + ' ORDER BY date ' + o + ', start_min ' + o + ' LIMIT 200').all();
    const pc = await env.DB.prepare("SELECT COUNT(*) c FROM bookings WHERE status='pendiente'").first();
    return { items: results, pending: pc.c };
  }
  if ((mm = q.match(/^bookings\/(\d+)$/)) && m === 'POST') {
    if (!STATUSES.includes(body.status)) throw new Err('Estado inválido');
    const r = await env.DB.prepare('UPDATE bookings SET status=? WHERE id=?').bind(body.status, +mm[1]).run();
    if (!r.meta.changes) throw new Err('No existe', 404);
    return { ok: true };
  }

  if (q === 'customers' && m === 'GET') {
    const like = '%' + (url.searchParams.get('q') || '') + '%';
    const { results } = await env.DB.prepare("SELECT c.id,c.name,c.phone,c.adjust,(SELECT COUNT(*) FROM bookings b WHERE b.customer_id=c.id AND b.status='realizado') AS done FROM customers c WHERE c.name LIKE ? OR c.phone LIKE ? ORDER BY c.name LIMIT 100").bind(like, like).all();
    return { items: results.map(c => ({ id: c.id, name: c.name, phone: c.phone, cuts: Math.max(0, c.done + c.adjust) })) };
  }
  if ((mm = q.match(/^customers\/(\d+)$/)) && m === 'POST') {
    const id = +mm[1];
    if (body.name) await env.DB.prepare('UPDATE customers SET name=? WHERE id=?').bind(String(body.name).trim().slice(0, 80), id).run();
    if (body.delta) await env.DB.prepare('UPDATE customers SET adjust=adjust+? WHERE id=?').bind(body.delta > 0 ? 1 : -1, id).run();
    if (body.reset) await env.DB.prepare("UPDATE customers SET adjust=-(SELECT COUNT(*) FROM bookings WHERE customer_id=? AND status='realizado') WHERE id=?").bind(id, id).run();
    return { ok: true };
  }

  if (q === 'services' && m === 'GET') {
    const { results } = await env.DB.prepare('SELECT * FROM services ORDER BY sort,name').all();
    return { items: results };
  }
  if (q === 'services' && m === 'POST') {
    const name = String(body.name || '').trim().slice(0, 80);
    if (!name) throw new Err('Poné un nombre.');
    const v = [String(body.price_text || '').slice(0, 60), Math.min(480, Math.max(5, parseInt(body.duration_min) || 45)), String(body.note || '').slice(0, 400), String(body.cta || 'Reservar').slice(0, 20), body.need_note ? 1 : 0, body.active ? 1 : 0, parseInt(body.sort) || 0];
    if (body.id) {
      await env.DB.prepare('UPDATE services SET name=?,price_text=?,duration_min=?,note=?,cta=?,need_note=?,active=?,sort=? WHERE id=?').bind(name, ...v, body.id).run();
    } else {
      const base = slug(name) || 'servicio'; let id = base, i = 1;
      while (await env.DB.prepare('SELECT 1 FROM services WHERE id=?').bind(id).first()) id = base + '-' + (++i);
      await env.DB.prepare('INSERT INTO services(id,name,price_text,duration_min,note,cta,need_note,active,sort) VALUES(?,?,?,?,?,?,?,?,?)').bind(id, name, ...v).run();
    }
    return { ok: true };
  }

  if (q === 'settings' && m === 'GET') return await settings(env);
  if (q === 'settings' && m === 'POST') {
    const num = (k, lo, hi) => { const n = parseInt(body[k]); if (!(n >= lo && n <= hi)) throw new Err('Revisá el valor de ' + k); return String(n); };
    const time = k => { if (!/^\d{2}:\d{2}$/.test(body[k] || '')) throw new Err('Revisá la hora ' + k); return body[k]; };
    const out = {
      open_time: time('open_time'), close_time: time('close_time'),
      slot_step: num('slot_step', 5, 240), min_advance_hours: num('min_advance_hours', 0, 240), window_days: num('window_days', 1, 90),
      closed_weekdays: /^([0-6](,[0-6])*)?$/.test(body.closed_weekdays || '') ? body.closed_weekdays || '' : (() => { throw new Err('Días cerrados inválidos'); })(),
      loyalty_discount_at: num('loyalty_discount_at', 1, 50), loyalty_discount_pct: num('loyalty_discount_pct', 1, 100), loyalty_free_at: num('loyalty_free_at', 1, 50),
      msg_confirm: String(body.msg_confirm || DEFAULTS.msg_confirm).slice(0, 500), msg_reject: String(body.msg_reject || DEFAULTS.msg_reject).slice(0, 500)
    };
    if (toMin(out.close_time) <= toMin(out.open_time)) throw new Err('El cierre tiene que ser después de la apertura.');
    for (const k in out) await env.DB.prepare('INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)').bind(k, out[k]).run();
    return { ok: true };
  }
  throw new Err('No encontrado', 404);
}

async function route(req, env, url, p) {
  const m = req.method;
  if (p === '/api/config' && m === 'GET') {
    const { results } = await env.DB.prepare('SELECT id,name,price_text,duration_min,note,cta,need_note FROM services WHERE active=1 ORDER BY sort,name').all();
    return { services: results };
  }
  if (p === '/api/availability' && m === 'GET') {
    const svc = await env.DB.prepare('SELECT * FROM services WHERE id=? AND active=1').bind(url.searchParams.get('service') || '').first();
    if (!svc) throw new Err('Servicio no disponible.', 404);
    return { days: await availability(env, svc) };
  }
  if (p === '/api/book' && m === 'POST') return book(req, env);
  if (p === '/api/card' && m === 'POST') return card(req, env);
  if (p.startsWith('/api/admin/')) {
    if (!(await isAdmin(req, env))) throw new Err('No autorizado', 401);
    if (m !== 'GET') { const o = req.headers.get('origin'); if (o && new URL(o).host !== url.host) throw new Err('Origen no permitido', 403); }
    return admin(req, env, url, p, m);
  }
  throw new Err('No encontrado', 404);
}

async function login(req, env) {
  if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET) throw new Err('Falta configurar ADMIN_PASSWORD y SESSION_SECRET en Cloudflare.', 500);
  if (!(await rate(env, 'login:' + await ipKey(req, env), 5, 900))) throw new Err('Demasiados intentos. Esperá 15 minutos.', 429);
  const b = await req.json().catch(() => ({}));
  const ok = same(await hmac(env.SESSION_SECRET, 'pw.' + String(b.password || '')), await hmac(env.SESSION_SECRET, 'pw.' + env.ADMIN_PASSWORD));
  if (!ok) throw new Err('Contraseña incorrecta.', 401);
  const exp = Date.now() + 7 * 864e5;
  const token = exp + '.' + await hmac(env.SESSION_SECRET, 'admin.' + exp);
  return json({ ok: true }, 200, { 'set-cookie': 'sf_admin=' + token + '; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=604800' });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), p = url.pathname;
    try {
      if (p === '/') return page(SITE);
      if (p === '/admin') return page(ADMIN, { 'x-robots-tag': 'noindex' });
      if (p === '/robots.txt') return new Response('User-agent: *\nDisallow: /admin\n');
      if (!p.startsWith('/api/')) return new Response('No encontrado', { status: 404 });
      if (!env.DB) throw new Err('Falta conectar la base de datos (variable DB).', 500);
      if (p === '/api/admin/login' && req.method === 'POST') return await login(req, env);
      if (p === '/api/admin/logout' && req.method === 'POST') return json({ ok: true }, 200, { 'set-cookie': 'sf_admin=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0' });
      return json(await route(req, env, url, p));
    } catch (e) {
      if (!(e instanceof Err)) console.error(e);
      return json({ error: e instanceof Err ? e.message : 'Error del servidor' }, e.status || 500);
    }
  }
};

/* ==========================================================
   PÁGINA PÚBLICA
   ========================================================== */
const SITE = String.raw`<!DOCTYPE html>
<html lang="es-AR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>STREET FADE — Barbería en San Juan</title>
<meta name="description" content="STREET FADE, barbería en San Juan. Cortes con diseños incluidos. Reservá tu turno online.">
<link rel="icon" href="data:,">
<style>
:root{--bg:#000;--text:#efe9db;--muted:#9a9382;--gold:#c9a24b;--gold-hi:#f1d68a;--gold-lo:#8a6a22;--soft:rgba(201,162,75,.05);--edge:rgba(201,162,75,.18);--bad:#f08c78;--good:#8fc98f;
--serif:"Bodoni MT","Didot","Playfair Display",Georgia,serif;--sans:"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;
--metal:linear-gradient(135deg,var(--gold-lo),var(--gold-hi) 45%,var(--gold) 70%,var(--gold-lo))}
*{box-sizing:border-box;margin:0}
html{scroll-behavior:smooth;scroll-padding-top:76px}
body{background:var(--bg);color:var(--text);font:400 1.0625rem/1.65 var(--sans);-webkit-font-smoothing:antialiased}
a{color:inherit}button{font:inherit;color:inherit}
:focus-visible{outline:2px solid var(--gold-hi);outline-offset:3px;border-radius:8px}
[hidden]{display:none!important}
h1,h2,h3{font-family:var(--serif);font-weight:700;line-height:1.12}
.muted{color:var(--muted)}
.f{position:relative;border-radius:18px;background:var(--soft)}
.f::before{content:"";position:absolute;inset:0;border-radius:inherit;padding:1px;pointer-events:none;background:linear-gradient(155deg,rgba(201,162,75,.55),rgba(201,162,75,.08) 55%,rgba(201,162,75,0));-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);mask-composite:exclude}
.logo{font-family:var(--serif);font-weight:700;letter-spacing:.2em;text-decoration:none;font-size:1.1rem;background:var(--metal);-webkit-background-clip:text;background-clip:text;color:transparent}
.top{position:sticky;top:0;z-index:20;display:flex;justify-content:space-between;align-items:center;padding:.8rem 1.3rem;background-color:rgba(0,0,0,.88);backdrop-filter:blur(10px);background-image:linear-gradient(90deg,transparent,rgba(201,162,75,.3),transparent);background-size:100% 1px;background-repeat:no-repeat;background-position:bottom}
.menu{position:absolute;top:100%;left:0;right:0;display:none;flex-direction:column;background:#000;padding:.4rem 1.3rem 1rem}
.menu.open{display:flex}
.menu a{padding:.9rem 0;text-decoration:none;color:var(--muted);transition:color .2s}
.menu a:hover{color:var(--gold-hi)}
.burger{background:none;border:0;width:48px;height:48px;cursor:pointer;display:grid;place-content:center;gap:7px}
.burger span{display:block;width:22px;height:1px;background:var(--gold);transition:transform .25s}
.burger[aria-expanded="true"] span:first-child{transform:translateY(4px) rotate(45deg)}
.burger[aria-expanded="true"] span:last-child{transform:translateY(-4px) rotate(-45deg)}
.hero-wrap{position:relative;isolation:isolate}
.hero-bg{position:absolute;inset:0;z-index:-1;pointer-events:none;background:radial-gradient(ellipse 70% 60% at 80% 0%,rgba(201,162,75,.16),transparent 70%)}
.hero{min-height:calc(100vh - 72px);min-height:calc(100svh - 72px);display:flex;flex-direction:column;justify-content:center;padding:4rem 1.4rem;max-width:1100px;margin:0 auto}
h1{font-size:clamp(2.6rem,10vw,5.8rem);background:var(--metal);-webkit-background-clip:text;background-clip:text;color:transparent;margin-bottom:1.3rem}
.lead{max-width:32rem;color:var(--muted);font-size:1.12rem;margin-bottom:2rem}
.btn{display:inline-flex;align-items:center;justify-content:center;min-height:48px;font-weight:600;font-size:1rem;padding:.8rem 1.8rem;border-radius:999px;border:0;cursor:pointer;text-decoration:none;transition:transform .2s,box-shadow .2s,opacity .2s}
.btn:disabled{opacity:.6;cursor:wait}
.btn.gold{background:var(--metal);color:#000}
.btn.gold:hover{box-shadow:0 8px 30px rgba(201,162,75,.28);transform:translateY(-1px)}
.btn.ghost{background:var(--soft);color:var(--gold-hi);box-shadow:inset 0 0 0 1px var(--edge)}
.btn.ghost:hover{box-shadow:inset 0 0 0 1px var(--gold)}
.btn.small{min-height:44px;padding:.5rem 1.3rem;font-size:.95rem}
.linkbtn{background:none;border:0;color:var(--muted);text-decoration:underline;cursor:pointer;font-size:.92rem;padding:.6rem 0}
.sec{padding:3.5rem 1.4rem;max-width:880px;margin:0 auto}
.sec h2{font-size:clamp(1.9rem,6vw,2.5rem);color:var(--gold-hi);margin-bottom:.7rem}
.sec>p.muted{margin-bottom:1.6rem;max-width:34rem}
.rule{height:1px;max-width:880px;margin:0 auto;background:linear-gradient(90deg,transparent,rgba(201,162,75,.28),transparent)}
.svc{display:grid;margin-top:1rem}
.row{display:grid;grid-template-columns:1fr auto;gap:.3rem 1rem;align-items:center;padding:1.5rem .8rem;cursor:pointer;border-radius:14px;transition:background-color .2s;background:linear-gradient(90deg,rgba(201,162,75,.3),transparent 85%) bottom/100% 1px no-repeat}
.row:hover{background-color:rgba(201,162,75,.05)}
.row h3{font-size:1.3rem}
.row p{grid-column:1/-1;color:var(--muted);font-size:.98rem}
.row .price{grid-column:2;grid-row:1;font-family:var(--serif);font-size:1.45rem;color:var(--gold-hi);text-align:right}
.row .btn{justify-self:start;margin-top:.7rem}
.overlay{position:fixed;inset:0;z-index:50;display:grid;place-items:center;padding:1rem;background:rgba(0,0,0,.76);backdrop-filter:blur(6px);animation:fin .2s ease}
.modal{width:min(520px,100%);max-height:calc(100dvh - 2rem);display:flex;flex-direction:column;overflow:hidden;background:#0a0907;animation:pop .25s ease}
.mbody{overflow-y:auto;padding:1.6rem 1.5rem 1.2rem;display:grid;gap:1.5rem;overscroll-behavior:contain}
.mbody h3{font-size:1.55rem;color:var(--gold-hi);padding-right:2.8rem}
.mfoot{padding:1rem 1.5rem 1.3rem;background:linear-gradient(90deg,transparent,rgba(201,162,75,.3),transparent) top/100% 1px no-repeat}
.mfoot .btn{width:100%}
.x{position:absolute;top:.7rem;right:.7rem;z-index:2;width:44px;height:44px;border-radius:50%;border:0;cursor:pointer;background:var(--soft);box-shadow:inset 0 0 0 1px var(--edge);color:var(--gold-hi);font-size:1.6rem;line-height:1;display:grid;place-items:center}
body.lock{overflow:hidden}
@keyframes fin{from{opacity:0}}
@keyframes pop{from{opacity:0;transform:translateY(12px) scale(.98)}}
.step{display:grid;gap:.7rem}
.who{display:grid;gap:1.5rem}
.step .t{font-size:1rem;color:var(--gold-hi);font-weight:600}
.err{color:var(--bad);font-size:.9rem}.err:empty{display:none}
.svcnote{color:var(--muted);font-size:.95rem}
.small{font-size:.85rem;color:var(--muted)}
.days{display:flex;gap:.5rem;overflow-x:auto;padding:.2rem .1rem .6rem;scrollbar-width:thin;scrollbar-color:var(--gold-lo) transparent}
.day{flex:0 0 auto;width:68px;padding:.65rem 0;border:0;border-radius:14px;cursor:pointer;background:var(--soft);box-shadow:inset 0 0 0 1px rgba(201,162,75,.16);display:grid;justify-items:center;line-height:1.25}
.day small{color:var(--muted);font-size:.8rem}.day b{font-family:var(--serif);font-size:1.4rem}
.day:hover{box-shadow:inset 0 0 0 1px var(--gold)}
.day[aria-checked="true"]{background:var(--gold);color:#000;box-shadow:none}.day[aria-checked="true"] small{color:#000}
.slots{display:grid;grid-template-columns:repeat(3,1fr);gap:.5rem}
.slot{min-height:48px;border:0;border-radius:12px;cursor:pointer;background:var(--soft);box-shadow:inset 0 0 0 1px rgba(201,162,75,.16)}
.slot:hover:not(:disabled){box-shadow:inset 0 0 0 1px var(--gold)}
.slot[aria-checked="true"]{background:var(--gold);color:#000;box-shadow:none;font-weight:600}
.slot:disabled{opacity:.28;cursor:not-allowed;text-decoration:line-through}
input[type=text],input[type=tel],textarea{width:100%;min-height:48px;background:rgba(255,255,255,.03);color:var(--text);border:0;border-radius:12px;padding:.9rem 1rem;font:inherit;box-shadow:inset 0 0 0 1px rgba(201,162,75,.18)}
textarea{resize:vertical;min-height:88px}
input:focus,textarea:focus{outline:none;box-shadow:inset 0 0 0 1px var(--gold)}
::placeholder{color:#645f52}
.hp{position:absolute;left:-9999px;width:1px;height:1px;opacity:0}
.msg{margin-top:.7rem;text-align:center;font-size:.92rem;color:var(--bad)}.msg:empty{display:none}
.done{text-align:center;display:grid;gap:.7rem;padding:1.5rem 0}.done .ok{font-size:2.4rem;color:var(--gold-hi)}.done p{color:var(--muted)}
.gallery{display:grid;grid-template-columns:repeat(2,1fr);gap:.8rem}
.ph-box{aspect-ratio:4/5;overflow:hidden}
.ph-box img{width:100%;height:100%;object-fit:cover;border-radius:inherit;display:block;-webkit-mask:radial-gradient(ellipse at center,#000 62%,transparent 100%);mask:radial-gradient(ellipse at center,#000 62%,transparent 100%)}
.cform{display:grid;gap:1rem;max-width:420px}
.cform label{display:grid;gap:.4rem;color:var(--muted);font-size:.95rem}
.lcard{max-width:500px;padding:1.5rem}
.lhead{display:flex;justify-content:space-between;align-items:center;margin-bottom:1.3rem;color:var(--muted);font-size:.9rem}
.stamps{display:grid;grid-template-columns:repeat(5,1fr);gap:.6rem;margin-bottom:1.2rem}
.stamp{aspect-ratio:1;border-radius:50%;display:grid;place-items:center;font-family:var(--serif);color:var(--gold-lo);box-shadow:inset 0 0 0 1px rgba(201,162,75,.25);font-size:.9rem}
.stamp.on{background:var(--metal);color:#000;font-weight:700;box-shadow:none}
.stamp.gift{color:var(--gold)}.stamp.on.gift{color:#000}
.stamp.big{font-size:.55rem}
.bar{height:3px;border-radius:3px;background:rgba(201,162,75,.12);margin-bottom:.9rem;overflow:hidden}
.bar i{display:block;height:100%;width:0;background:var(--metal);transition:width .4s}
.contact{display:grid;gap:.8rem;margin-top:1.5rem}
.stack{display:grid;gap:.8rem;align-content:start}
.card{padding:1.4rem;display:flex;flex-direction:column;gap:.5rem}
.card h3{font-size:1.2rem}.card p{color:var(--muted)}
.card .btn{align-self:flex-start;margin-top:.5rem}
.map{aspect-ratio:4/3;min-height:260px;overflow:hidden}
.map iframe{position:absolute;inset:0;width:100%;height:100%;border:0;filter:grayscale(1) invert(.92) contrast(.95) sepia(.3) brightness(.9);-webkit-mask:radial-gradient(ellipse at center,#000 62%,transparent 100%);mask:radial-gradient(ellipse at center,#000 62%,transparent 100%)}
.foot{padding:2.5rem 1.4rem;text-align:center;display:grid;gap:.5rem;color:var(--muted);font-size:.9rem}
@media(min-width:760px){
.top{padding:.9rem 3rem}.burger{display:none}
.menu{position:static;display:flex;flex-direction:row;gap:2rem;padding:0;background:none}.menu a{padding:0;font-size:.98rem}
.hero{padding:4rem 3rem}.gallery{grid-template-columns:repeat(3,1fr)}.slots{grid-template-columns:repeat(4,1fr)}
.contact{grid-template-columns:1fr 1.25fr}.map{aspect-ratio:auto;min-height:100%}
.row .btn{grid-column:2;grid-row:2;justify-self:end;margin-top:0}.row p{grid-column:1;grid-row:2}}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important;scroll-behavior:auto!important}}
</style>
</head>
<body>
<header class="top">
  <a class="logo" href="#inicio">STREET FADE</a>
  <button class="burger" id="burger" aria-label="Abrir menú" aria-expanded="false" aria-controls="menu"><span></span><span></span></button>
  <nav id="menu" class="menu">
    <a href="#servicios">Servicios</a>
    <a href="#galeria" id="navGaleria">Galería</a>
    <a href="#tarjeta">Mi tarjeta</a>
    <a href="#contacto">Contacto</a>
  </nav>
</header>
<main>
  <div class="hero-wrap" id="inicio"><div class="hero-bg"></div>
    <section class="hero">
      <p class="muted" style="margin-bottom:1.1rem">Barbería en San Juan, Argentina</p>
      <h1>El fade perfecto<br>no se improvisa.</h1>
      <p class="lead">Corte de precisión y diseño freestyle incluido, sin costo adicional. Lunes a sábado de 10 a 21 h.</p>
      <div><a class="btn gold" href="#servicios">Reservar turno</a></div>
    </section>
  </div>
  <div class="rule"></div>
  <section id="servicios" class="sec">
    <h2>Servicios</h2>
    <p class="muted">Tocá un servicio para elegir día y hora. La barbería confirma tu turno y te avisa por WhatsApp.</p>
    <div class="svc" id="svc"><p class="muted">Cargando…</p></div>
    <p class="err" id="svcErr" hidden>No pudimos cargar los servicios. Recargá la página o escribinos por WhatsApp.</p>
  </section>
  <div class="rule" id="ruleGaleria"></div>
  <section id="galeria" class="sec"><h2>Galería</h2><div class="gallery" id="gallery"></div></section>
  <div class="rule"></div>
  <section id="tarjeta" class="sec">
    <h2>Mi tarjeta</h2>
    <p class="muted" id="cardIntro">Sumás un sello por cada corte realizado. Ingresá tus datos para ver tu tarjeta.</p>
    <form class="cform" id="cardForm" novalidate>
      <label>Nombre<input type="text" id="cName" autocomplete="given-name" maxlength="80"></label>
      <label>Teléfono<input type="tel" id="cPhone" autocomplete="tel" inputmode="tel" placeholder="264 555 1234"></label>
      <span class="err" id="cardErr"></span>
      <button class="btn ghost" type="submit">Ver mi tarjeta</button>
    </form>
    <div id="cardBox" hidden>
      <div class="lcard f">
        <div class="lhead"><span class="logo" style="font-size:.9rem">STREET FADE</span><span id="lName"></span></div>
        <div class="stamps" id="stamps"></div>
        <div class="bar"><i id="bar"></i></div>
        <p><b id="lCount">0</b> cortes</p>
        <p class="muted" id="lNext"></p>
      </div>
      <button class="linkbtn" id="forget" type="button">No soy yo / borrar mis datos de este dispositivo</button>
    </div>
  </section>
  <div class="rule"></div>
  <section id="contacto" class="sec">
    <h2>Contacto</h2>
    <div class="contact">
      <div class="stack">
        <div class="card f"><h3>Horarios</h3><p>Lunes a sábado, 10:00 a 21:00.<br>Domingo cerrado.</p></div>
        <div class="card f"><h3>WhatsApp</h3><p>Escribinos para consultas de colores y otros servicios.</p>
          <a class="btn ghost small" href="https://wa.me/5492644603590" target="_blank" rel="noopener">Abrir WhatsApp</a></div>
        <div class="card f"><h3>Dirección</h3><p>Av. Leandro Alem 1452-1432, San Juan.</p>
          <a class="btn ghost small" href="https://maps.app.goo.gl/JsKBrQ5KqEz2uyXT7" target="_blank" rel="noopener">Ver en el mapa</a></div>
      </div>
      <div class="map f"><iframe title="Ubicación de STREET FADE en el mapa" loading="lazy" referrerpolicy="no-referrer-when-downgrade" src="https://maps.google.com/maps?q=-31.5519254,-68.5263129&amp;z=16&amp;hl=es&amp;output=embed"></iframe></div>
    </div>
  </section>
</main>
<div class="rule"></div>
<footer class="foot"><span class="logo" style="font-size:.9rem">STREET FADE</span><p>© <span id="year"></span> STREET FADE · Lunes a sábado, 10 a 21 h</p></footer>

<div class="overlay" id="modal" hidden>
  <div class="modal f" role="dialog" aria-modal="true" aria-labelledby="mTitle">
    <button type="button" class="x" id="close" aria-label="Cerrar">&times;</button>
    <div class="mbody">
      <div id="form" style="display:grid;gap:1.5rem">
        <h3 id="mTitle"></h3>
        <p class="svcnote" id="svcNote"></p>
        <div class="step"><span class="t">¿Qué día?</span>
          <p class="muted" id="daysLoad"></p>
          <div class="days" id="days" role="radiogroup" aria-label="Día"></div><span class="err" id="dayErr"></span></div>
        <div class="step" id="slotStep" hidden><span class="t">¿A qué hora?</span>
          <div class="slots" id="slots" role="radiogroup" aria-label="Horarios"></div><span class="err" id="slotErr"></span></div>
        <div class="who" id="who" hidden>
          <div class="step"><label class="t" for="name">Nombre y apellido</label>
            <input type="text" id="name" autocomplete="name" maxlength="80" placeholder="Ej: Juan Pérez"><span class="err" id="nameErr"></span></div>
          <div class="step"><label class="t" for="phone">Teléfono (WhatsApp)</label>
            <input type="tel" id="phone" autocomplete="tel" inputmode="tel" maxlength="25" placeholder="264 555 1234">
            <span class="small">Con código de área, sin 0 ni 15. Te avisamos por WhatsApp cuando se confirme.</span><span class="err" id="phoneErr"></span></div>
          <div class="step"><label class="t" for="note" id="noteLbl">Comentario (opcional)</label>
            <textarea id="note" maxlength="300"></textarea><span class="err" id="noteErr"></span></div>
          <input class="hp" type="text" id="website" tabindex="-1" autocomplete="off" aria-hidden="true">
          <p class="small">Guardamos tus datos en este dispositivo para que no tengas que escribirlos de nuevo. Usamos tu número solo para avisarte sobre tu turno.</p>
        </div>
      </div>
      <div class="done" id="done" hidden><div class="ok">✓</div><h3>Solicitud enviada</h3><p id="doneTxt"></p></div>
    </div>
    <div class="mfoot"><button type="button" class="btn gold" id="send">Enviar solicitud</button><p class="msg" id="msg" role="alert"></p></div>
  </div>
</div>

<script>
'use strict';
const $=(s,el=document)=>el.querySelector(s),$$=(s,el=document)=>[...el.querySelectorAll(s)];
/* Fotos de la galería. Mientras esté vacía, la sección no se muestra.
   Ej: [{src:'https://.../foto1.jpg',alt:'Fade con diseño'}] */
const GALLERY=[];
const LS='sf_cliente';
const mem=()=>{try{return JSON.parse(localStorage.getItem(LS)||'{}')||{}}catch(e){return{}}};
const remember=o=>{try{localStorage.setItem(LS,JSON.stringify(o))}catch(e){}};
const forget=()=>{try{localStorage.removeItem(LS)}catch(e){}};
async function api(path,body){
  let r;try{r=await fetch(path,body?{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}:undefined)}catch(e){throw new Error('Sin conexión. Probá de nuevo.')}
  let d=null;try{d=await r.json()}catch(e){}
  if(!r.ok)throw new Error((d&&d.error)||'Ocurrió un error. Probá de nuevo.');return d}
const fmt=(o,dt)=>new Intl.DateTimeFormat('es-AR',Object.assign({timeZone:'UTC'},o)).format(dt);
const dateOf=s=>{const a=s.split('-').map(Number);return new Date(Date.UTC(a[0],a[1]-1,a[2]))};

/* Menú y galería */
const menu=$('#menu'),burger=$('#burger');
burger.addEventListener('click',()=>{const o=menu.classList.toggle('open');burger.setAttribute('aria-expanded',String(o))});
$$('a',menu).forEach(a=>a.addEventListener('click',()=>{menu.classList.remove('open');burger.setAttribute('aria-expanded','false')}));
$('#year').textContent=new Date().getFullYear();
if(GALLERY.length){GALLERY.forEach(g=>{const d=document.createElement('div');d.className='ph-box f';const i=document.createElement('img');i.src=g.src;i.alt=g.alt||'';i.loading='lazy';d.appendChild(i);$('#gallery').appendChild(d)})}
else{['#galeria','#ruleGaleria','#navGaleria'].forEach(s=>$(s).hidden=true)}

/* Servicios */
let SVC=[];
function renderServices(){
  const box=$('#svc');box.replaceChildren();
  SVC.forEach(s=>{
    const row=document.createElement('div');row.className='row';
    const h=document.createElement('h3');h.textContent=s.name;
    const pr=document.createElement('div');pr.className='price';pr.textContent=s.price_text;
    const p=document.createElement('p');p.textContent=s.note;
    const b=document.createElement('button');b.type='button';b.className='btn ghost small';b.textContent=s.cta;
    row.append(h,pr,p,b);row.addEventListener('click',()=>openModal(s));box.appendChild(row)});
}
api('/api/config').then(d=>{SVC=d.services;renderServices()}).catch(()=>{$('#svc').replaceChildren();$('#svcErr').hidden=false});

/* Reserva */
const modal=$('#modal');
let cur=null,DAYS=[],lastFocus=null;
async function loadDays(){
  const s=cur.svc;$('#daysLoad').hidden=false;$('#daysLoad').textContent='Cargando días…';
  try{const d=await api('/api/availability?service='+encodeURIComponent(s.id));if(!cur||cur.svc!==s)return;DAYS=d.days;buildDays()}
  catch(e){$('#daysLoad').textContent=e.message}
}
function openModal(s){
  lastFocus=document.activeElement;cur={svc:s,date:null,time:null,done:false};
  $('#mTitle').textContent=s.name;$('#svcNote').textContent=s.note;
  $('#noteLbl').textContent=s.need_note?'¿Qué necesitás?':'Comentario (opcional)';
  const m=mem();$('#name').value=m.name||'';$('#phone').value=m.phone||'';$('#note').value='';
  $$('.err',modal).forEach(e=>e.textContent='');$('#msg').textContent='';
  $('#form').hidden=false;$('#done').hidden=true;$('#send').textContent='Enviar solicitud';$('#send').disabled=false;
  $('#slotStep').hidden=true;$('#who').hidden=true;$('#days').replaceChildren();
  modal.hidden=false;document.body.classList.add('lock');$('.mbody',modal).scrollTop=0;$('#close').focus();
  loadDays();
}
function closeModal(){modal.hidden=true;document.body.classList.remove('lock');if(lastFocus)lastFocus.focus()}
function buildDays(){
  const box=$('#days');box.replaceChildren();
  if(!DAYS.length){$('#daysLoad').hidden=false;$('#daysLoad').textContent='No hay turnos disponibles por ahora. Escribinos por WhatsApp.';return}
  $('#daysLoad').hidden=true;
  DAYS.forEach(d=>{
    const dt=dateOf(d.date),b=document.createElement('button');
    b.type='button';b.className='day';b.setAttribute('role','radio');b.setAttribute('aria-checked','false');
    const a=document.createElement('small');a.textContent=fmt({weekday:'short'},dt).replace('.','');
    const n=document.createElement('b');n.textContent=dt.getUTCDate();
    const c=document.createElement('small');c.textContent=fmt({month:'short'},dt).replace('.','');
    b.append(a,n,c);
    b.addEventListener('click',()=>{
      $$('.day').forEach(x=>x.setAttribute('aria-checked','false'));b.setAttribute('aria-checked','true');
      cur.date=d.date;cur.time=null;cur.label=fmt({weekday:'long',day:'numeric',month:'long'},dt);
      $('#who').hidden=true;$('#dayErr').textContent='';renderSlots(d);
      $('#slotStep').scrollIntoView({behavior:'smooth',block:'nearest'})});
    box.appendChild(b)});
}
function renderSlots(d){
  const box=$('#slots');box.replaceChildren();$('#slotErr').textContent='';$('#slotStep').hidden=false;
  d.slots.forEach(s=>{
    const b=document.createElement('button');b.type='button';b.className='slot';b.textContent=s.t;b.disabled=!s.ok;
    b.setAttribute('role','radio');b.setAttribute('aria-checked','false');
    b.addEventListener('click',()=>{
      $$('.slot').forEach(x=>x.setAttribute('aria-checked','false'));b.setAttribute('aria-checked','true');
      cur.time=s.t;$('#slotErr').textContent='';const first=$('#who').hidden;$('#who').hidden=false;
      if(first)setTimeout(()=>$('#who').scrollIntoView({behavior:'smooth',block:'nearest'}),60)});
    box.appendChild(b)});
}
$('#close').addEventListener('click',closeModal);
modal.addEventListener('click',e=>{if(e.target===modal)closeModal()});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!modal.hidden)closeModal()});
modal.addEventListener('keydown',e=>{
  if(e.key!=='Tab')return;
  const f=$$('button:not(:disabled),input,textarea,a[href]',modal).filter(x=>x.offsetParent!==null&&!x.classList.contains('hp'));
  if(!f.length)return;const a=f[0],z=f[f.length-1];
  if(e.shiftKey&&document.activeElement===a){e.preventDefault();z.focus()}
  else if(!e.shiftKey&&document.activeElement===z){e.preventDefault();a.focus()}});

$('#send').addEventListener('click',async()=>{
  if(cur.done){closeModal();return}
  const name=$('#name').value.trim(),phone=$('#phone').value.trim(),note=$('#note').value.trim(),msg=$('#msg');
  const err={day:cur.date?'':'Elegí un día.',slot:!cur.date||cur.time?'':'Elegí una hora.',
    name:name.length>=2?'':'Ingresá tu nombre y apellido.',phone:phone.replace(/\D/g,'').length>=8?'':'Ingresá tu teléfono con código de área.',
    note:cur.svc.need_note&&!note?'Contanos qué necesitás.':''};
  Object.keys(err).forEach(k=>$('#'+k+'Err').textContent=err[k]);
  const first=Object.keys(err).find(k=>err[k]);
  if(first){$('#'+first+'Err').scrollIntoView({behavior:'smooth',block:'center'});return}
  msg.textContent='';$('#send').disabled=true;$('#send').textContent='Enviando…';
  try{
    await api('/api/book',{service:cur.svc.id,date:cur.date,time:cur.time,name:name,phone:phone,note:note,website:$('#website').value});
    remember({name:name,phone:phone});
    $('#form').hidden=true;$('#done').hidden=false;
    $('#doneTxt').textContent=cur.svc.name+' · '+cur.label+' a las '+cur.time+' h. Cuando la barbería la confirme, te avisamos por WhatsApp al número que dejaste.';
    cur.done=true;$('#send').textContent='Listo';$('.mbody',modal).scrollTop=0;
    if(mem().name)loadCard(mem().name,mem().phone,true);
  }catch(e){
    msg.textContent=e.message;$('#send').textContent='Enviar solicitud';
    if(/horario/i.test(e.message)){cur.time=null;$('#who').hidden=true;$('#slotStep').hidden=true;loadDays()}
  }
  $('#send').disabled=false;
});

/* Tarjeta de fidelización */
async function loadCard(name,phone,silent){
  $('#cardErr').textContent='';
  try{const c=await api('/api/card',{name:name,phone:phone});remember({name:name,phone:phone});showCard(c)}
  catch(e){if(!silent)$('#cardErr').textContent=e.message}
}
function showCard(c){
  $('#cardForm').hidden=true;$('#cardBox').hidden=false;
  $('#lName').textContent=c.name;
  const box=$('#stamps');box.replaceChildren();
  for(let i=1;i<=c.free_at;i++){
    const s=document.createElement('div');
    s.className='stamp'+(i<=c.cuts?' on':'')+(i===c.discount_at||i===c.free_at?' gift':'')+(i===c.free_at?' big':'');
    s.textContent=i===c.discount_at&&i!==c.free_at?c.discount_pct+'%':i===c.free_at?'GRATIS':(i<=c.cuts?'✓':i);
    box.appendChild(s)}
  $('#bar').style.width=Math.min(100,c.cuts/c.free_at*100)+'%';
  $('#lCount').textContent=c.cuts;
  $('#cardIntro').textContent='A los '+c.discount_at+' cortes, '+c.discount_pct+'% de descuento. A los '+c.free_at+', un corte gratis.';
  $('#lNext').textContent=c.cuts<c.discount_at?'Te faltan '+(c.discount_at-c.cuts)+' corte(s) para el '+c.discount_pct+'% de descuento.'
    :c.cuts<c.free_at?'Ya tenés '+c.discount_pct+'% de descuento. Te faltan '+(c.free_at-c.cuts)+' corte(s) para uno gratis.'
    :'¡Completaste la tarjeta! Tenés un corte gratis: avisale a la barbería.';
}
$('#cardForm').addEventListener('submit',e=>{
  e.preventDefault();
  const n=$('#cName').value.trim(),p=$('#cPhone').value.trim();
  if(n.length<2||p.replace(/\D/g,'').length<8){$('#cardErr').textContent='Ingresá tu nombre y tu teléfono con código de área.';return}
  loadCard(n,p,false)});
$('#forget').addEventListener('click',()=>{forget();$('#cardBox').hidden=true;$('#cardForm').hidden=false;$('#cName').value='';$('#cPhone').value=''});
(function(){const m=mem();if(m.name&&m.phone){$('#cName').value=m.name;$('#cPhone').value=m.phone;loadCard(m.name,m.phone,true)}})();
</script>
</body>
</html>`;

/* ==========================================================
   PANEL DE ADMINISTRACIÓN  (/admin)
   ========================================================== */
const ADMIN = String.raw`<!DOCTYPE html>
<html lang="es-AR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Panel — STREET FADE</title>
<link rel="icon" href="data:,">
<style>
:root{--bg:#000;--text:#efe9db;--muted:#9a9382;--gold:#c9a24b;--gold-hi:#f1d68a;--gold-lo:#8a6a22;--soft:rgba(201,162,75,.06);--edge:rgba(201,162,75,.2);--bad:#f08c78;
--serif:"Bodoni MT","Didot","Playfair Display",Georgia,serif;--sans:"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;--metal:linear-gradient(135deg,var(--gold-lo),var(--gold-hi) 45%,var(--gold) 70%,var(--gold-lo))}
*{box-sizing:border-box;margin:0}
body{background:var(--bg);color:var(--text);font:400 1rem/1.55 var(--sans)}
[hidden]{display:none!important}
button,input,select,textarea{font:inherit;color:inherit}
:focus-visible{outline:2px solid var(--gold-hi);outline-offset:2px}
.logo{font-family:var(--serif);font-weight:700;letter-spacing:.2em;background:var(--metal);-webkit-background-clip:text;background-clip:text;color:transparent}
.muted{color:var(--muted)}.err{color:var(--bad)}
.wrap{max-width:860px;margin:0 auto;padding:1rem 1.1rem 4rem}
.narrow{max-width:360px;padding-top:18vh;display:grid;gap:1rem;text-align:center}
.bar{display:flex;justify-content:space-between;align-items:center;padding:.8rem 1.1rem;border-bottom:1px solid var(--edge)}
.tabs{display:flex;gap:.4rem;overflow-x:auto;padding:.8rem 1.1rem;max-width:860px;margin:0 auto}
.tabs button{flex:0 0 auto;background:none;border:0;border-radius:999px;padding:.6rem 1.1rem;color:var(--muted);cursor:pointer;box-shadow:inset 0 0 0 1px var(--edge)}
.tabs button.on{background:var(--gold);color:#000;box-shadow:none;font-weight:600}
.btn{display:inline-flex;align-items:center;justify-content:center;min-height:44px;padding:.5rem 1.2rem;border-radius:999px;border:0;cursor:pointer;font-weight:600;text-decoration:none;font-size:.95rem}
.btn.gold{background:var(--metal);color:#000}
.btn.ghost{background:var(--soft);color:var(--gold-hi);box-shadow:inset 0 0 0 1px var(--edge)}
.btn.small{min-height:40px;padding:.4rem 1rem;font-size:.9rem}
input,select,textarea{width:100%;min-height:44px;background:rgba(255,255,255,.04);border:0;border-radius:10px;padding:.65rem .8rem;box-shadow:inset 0 0 0 1px var(--edge)}
input[type=checkbox]{width:auto;min-height:0;accent-color:var(--gold)}
textarea{min-height:80px;resize:vertical}
label{display:grid;gap:.3rem;color:var(--muted);font-size:.9rem}
label.inl{display:flex;align-items:center;gap:.5rem}
.item{background:var(--soft);border-radius:14px;padding:1rem 1.1rem;margin-bottom:.7rem;display:grid;gap:.4rem;box-shadow:inset 0 0 0 1px var(--edge)}
.item .top{display:flex;justify-content:space-between;gap:1rem;flex-wrap:wrap;align-items:baseline}
.item b{font-size:1.05rem}
.acts{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.4rem}
.chip{display:inline-block;padding:.1rem .6rem;border-radius:999px;background:rgba(201,162,75,.18);color:var(--gold-hi);font-size:.8rem}
.chip.past{background:rgba(240,140,120,.18);color:var(--bad)}
.grid2{display:grid;gap:.8rem}
@media(min-width:640px){.grid2{grid-template-columns:1fr 1fr}}
.toast{position:sticky;top:0;z-index:10;display:flex;gap:.8rem;align-items:center;justify-content:center;flex-wrap:wrap;background:#14110a;padding:.8rem 3rem .8rem 1rem;border-bottom:1px solid var(--gold)}
.toast .x{position:absolute;right:.5rem;top:.4rem;background:none;border:0;font-size:1.6rem;color:var(--gold-hi);cursor:pointer;width:40px;height:40px}
h2{font-family:var(--serif);color:var(--gold-hi);margin:.6rem 0 1rem}
.days{display:flex;gap:.5rem;flex-wrap:wrap}
.days label{flex-direction:row;align-items:center;display:flex;gap:.3rem}
</style>
</head>
<body>
<main id="login" class="wrap narrow">
  <span class="logo" style="font-size:1.4rem">STREET FADE</span>
  <p class="muted">Panel de administración</p>
  <form id="lf" style="display:grid;gap:.8rem">
    <input type="password" id="pw" placeholder="Contraseña" autocomplete="current-password" aria-label="Contraseña">
    <button class="btn gold" type="submit">Entrar</button>
    <p class="err" id="lerr" role="alert"></p>
  </form>
</main>
<div id="app" hidden>
  <header class="bar"><span class="logo">STREET FADE</span><button class="btn ghost small" id="out" type="button">Salir</button></header>
  <div id="toast" class="toast" hidden></div>
  <nav class="tabs" id="tabs"></nav>
  <main class="wrap" id="body"></main>
</div>
<script>
'use strict';
const $=s=>document.querySelector(s);
function h(tag,props,...kids){
  const e=document.createElement(tag);
  for(const k in(props||{})){const v=props[k];
    if(k==='class')e.className=v;
    else if(k.slice(0,2)==='on')e.addEventListener(k.slice(2),v);
    else if(k==='value'||k==='checked')e[k]=v;
    else if(v===true)e.setAttribute(k,'');
    else if(v!==false&&v!=null)e.setAttribute(k,v)}
  kids.flat(9).forEach(c=>{if(c!=null&&c!==false)e.append(c.nodeType?c:String(c))});
  return e}
async function api(path,method,body){
  const r=await fetch('/api/admin/'+path,{method:method||'GET',headers:{'content-type':'application/json'},body:body?JSON.stringify(body):undefined,credentials:'same-origin'});
  let d=null;try{d=await r.json()}catch(e){}
  if(r.status===401&&path!=='login'){showLogin();throw new Error('Sesión vencida')}
  if(!r.ok)throw new Error((d&&d.error)||'Error');return d}

let S={},PENDING=0,tab='pendiente',AG='agenda';
const fmt=(o,d)=>new Intl.DateTimeFormat('es-AR',Object.assign({timeZone:'UTC'},o)).format(d);
const dl=s=>{const a=s.split('-').map(Number);return fmt({weekday:'short',day:'numeric',month:'short'},new Date(Date.UTC(a[0],a[1]-1,a[2])))};
const hm=t=>String(Math.floor(t/60)).padStart(2,'0')+':'+String(t%60).padStart(2,'0');
const pf=p=>p.slice(3,6)+' '+p.slice(6,9)+' '+p.slice(9);
const todaySJ=()=>new Intl.DateTimeFormat('en-CA',{timeZone:'America/Argentina/San_Juan'}).format(new Date());
const L=(t,el)=>h('label',null,t,el);
const btn=(t,c,f)=>h('button',{class:'btn small '+c,type:'button',onclick:f},t);

function wa(b,kind){
  const t=S[kind==='reject'?'msg_reject':'msg_confirm'].replace(/\{nombre\}/g,b.name.split(' ')[0]).replace(/\{servicio\}/g,b.service_name).replace(/\{dia\}/g,dl(b.date)).replace(/\{hora\}/g,hm(b.start_min));
  return 'https://wa.me/'+b.phone+'?text='+encodeURIComponent(t)}
function notify(text,href){
  const t=$('#toast');
  t.replaceChildren(h('span',null,text),href?h('a',{class:'btn gold small',href:href,target:'_blank',rel:'noopener'},'Avisar por WhatsApp'):null,h('button',{class:'x',type:'button','aria-label':'Cerrar',onclick:()=>t.hidden=true},'×'));
  t.hidden=false}
const fail=e=>notify(e.message);

function showLogin(){$('#app').hidden=true;$('#login').hidden=false}
async function start(){
  S=await api('settings');$('#login').hidden=true;$('#app').hidden=false;drawTabs();view()}
$('#lf').addEventListener('submit',async e=>{
  e.preventDefault();$('#lerr').textContent='';
  try{await api('login','POST',{password:$('#pw').value});$('#pw').value='';await start()}catch(x){$('#lerr').textContent=x.message}});
$('#out').addEventListener('click',async()=>{await fetch('/api/admin/logout',{method:'POST'});showLogin()});

const TABS=[['pendiente','Solicitudes'],['agenda','Agenda'],['clientes','Clientes'],['servicios','Servicios'],['ajustes','Ajustes']];
function drawTabs(){
  $('#tabs').replaceChildren(...TABS.map(t=>h('button',{type:'button',class:t[0]===tab?'on':'',onclick:()=>{tab=t[0];drawTabs();view()}},t[1]+(t[0]==='pendiente'&&PENDING?' ('+PENDING+')':''))))}
async function view(){
  const box=$('#body');box.replaceChildren(h('p',{class:'muted'},'Cargando…'));
  try{box.replaceChildren(...await({pendiente:vPending,agenda:vAgenda,clientes:vClients,servicios:vServices,ajustes:vSettings}[tab])())}
  catch(e){box.replaceChildren(h('p',{class:'err'},e.message))}}

const item=(b,acts)=>h('div',{class:'item'},
  h('div',{class:'top'},h('b',null,b.name),h('a',{href:'tel:+'+b.phone,class:'muted'},pf(b.phone))),
  h('div',null,b.service_name+' · '+dl(b.date)+' · '+hm(b.start_min)+' h'),
  b.note?h('div',{class:'muted'},'“'+b.note+'”'):null,
  h('div',{class:'acts'},acts));
async function setStatus(b,status,msgKind){
  try{await api('bookings/'+b.id,'POST',{status:status});
    if(msgKind)notify('Turno de '+b.name.split(' ')[0]+(status==='confirmado'?' aceptado.':' rechazado.'),wa(b,msgKind));
    view()}catch(e){fail(e)}}

async function vPending(){
  const d=await api('bookings?g=pendiente');PENDING=d.pending;drawTabs();
  if(!d.items.length)return[h('p',{class:'muted'},'No hay solicitudes pendientes.')];
  return d.items.map(b=>item(b,[btn('Aceptar','gold',()=>setStatus(b,'confirmado','ok')),btn('Rechazar','ghost',()=>{if(confirm('¿Rechazar este turno?'))setStatus(b,'rechazado','reject')})]))}

async function vAgenda(){
  const sel=h('select',{onchange:()=>{AG=sel.value;view()}},[['agenda','Próximos confirmados'],['realizado','Realizados'],['otros','Cancelados y rechazados']].map(o=>h('option',{value:o[0]},o[1])));
  sel.value=AG;
  const d=await api('bookings?g='+AG);PENDING=d.pending;drawTabs();
  const today=todaySJ();
  const rows=d.items.map(b=>{
    let acts=[];
    if(AG==='agenda')acts=[btn('Realizado','gold',()=>setStatus(b,'realizado')),btn('Cancelar','ghost',()=>{if(confirm('¿Cancelar este turno?'))setStatus(b,'cancelado')}),h('a',{class:'btn ghost small',href:wa(b,'ok'),target:'_blank',rel:'noopener'},'WhatsApp')];
    else if(AG==='realizado')acts=[btn('Deshacer','ghost',()=>setStatus(b,'confirmado'))];
    else acts=[btn('Volver a pendiente','ghost',()=>setStatus(b,'pendiente'))];
    const it=item(b,acts);
    if(AG==='agenda'&&b.date<today)it.insertBefore(h('div',null,h('span',{class:'chip past'},'Ya pasó: marcalo como realizado o cancelalo')),it.children[1]);
    return it});
  return[sel,h('div',{style:'height:.8rem'}),...(rows.length?rows:[h('p',{class:'muted'},'No hay turnos en esta lista.')])]}

async function vClients(){
  const q=h('input',{type:'search',placeholder:'Buscar por nombre o teléfono',value:vClients.q||''});
  const list=h('div');
  async function load(){
    vClients.q=q.value;
    try{const d=await api('customers?q='+encodeURIComponent(q.value));
      list.replaceChildren(...(d.items.length?d.items.map(c=>{
        const reward=c.cuts>=+S.loyalty_free_at?'Corte gratis':c.cuts>=+S.loyalty_discount_at?S.loyalty_discount_pct+'% de descuento':'';
        const post=body=>api('customers/'+c.id,'POST',body).then(load).catch(fail);
        return h('div',{class:'item'},
          h('div',{class:'top'},h('b',null,c.name),h('a',{href:'tel:+'+c.phone,class:'muted'},pf(c.phone))),
          h('div',null,c.cuts+' corte(s) ',reward?h('span',{class:'chip'},reward):null),
          h('div',{class:'acts'},btn('+1 sello','ghost',()=>post({delta:1})),btn('−1 sello','ghost',()=>post({delta:-1})),
            btn('Premio canjeado (reiniciar)','ghost',()=>{if(confirm('¿Reiniciar la tarjeta de '+c.name+' a 0?'))post({reset:true})}),
            btn('Renombrar','ghost',()=>{const n=prompt('Nombre del cliente',c.name);if(n)post({name:n})}),
            h('a',{class:'btn ghost small',href:'https://wa.me/'+c.phone,target:'_blank',rel:'noopener'},'WhatsApp')))
      }):[h('p',{class:'muted'},'Sin resultados.')]))}catch(e){fail(e)}}
  let t;q.addEventListener('input',()=>{clearTimeout(t);t=setTimeout(load,300)});
  setTimeout(load,0);
  return[q,h('div',{style:'height:.8rem'}),list]}

function svcForm(s){
  const isNew=!s;s=s||{name:'',price_text:'',duration_min:45,note:'',cta:'Reservar',need_note:0,active:1,sort:0};
  const name=h('input',{value:s.name}),price=h('input',{value:s.price_text}),dur=h('input',{type:'number',value:s.duration_min,min:5,max:480}),
    cta=h('input',{value:s.cta}),note=h('textarea',{value:s.note}),need=h('input',{type:'checkbox',checked:!!s.need_note}),
    act=h('input',{type:'checkbox',checked:!!s.active}),sort=h('input',{type:'number',value:s.sort});
  return h('div',{class:'item'},
    h('div',{class:'grid2'},L('Nombre',name),L('Precio (texto que se muestra)',price),L('Duración (minutos)',dur),L('Texto del botón',cta),L('Orden',sort)),
    L('Descripción',note),
    h('label',{class:'inl'},need,'Pedir un comentario obligatorio'),
    h('label',{class:'inl'},act,'Visible en la web'),
    h('div',{class:'acts'},btn(isNew?'Agregar servicio':'Guardar','gold',async()=>{
      try{await api('services','POST',{id:s.id,name:name.value,price_text:price.value,duration_min:dur.value,note:note.value,cta:cta.value,need_note:need.checked,active:act.checked,sort:sort.value});
        notify(isNew?'Servicio agregado.':'Cambios guardados.');view()}catch(e){fail(e)}})))}
async function vServices(){
  const d=await api('services');
  return[h('h2',null,'Servicios'),...d.items.map(svcForm),h('h2',null,'Agregar servicio'),svcForm()]}

async function vSettings(){
  S=await api('settings');
  const I=(k,type,extra)=>h('input',Object.assign({type:type||'number',value:S[k]},extra||{}));
  const f={open_time:I('open_time','time'),close_time:I('close_time','time'),slot_step:I('slot_step'),min_advance_hours:I('min_advance_hours'),window_days:I('window_days'),
    loyalty_discount_at:I('loyalty_discount_at'),loyalty_discount_pct:I('loyalty_discount_pct'),loyalty_free_at:I('loyalty_free_at'),
    msg_confirm:h('textarea',{value:S.msg_confirm}),msg_reject:h('textarea',{value:S.msg_reject})};
  const closed=S.closed_weekdays.split(',');
  const dn=['Dom','Lun','Mar','Mié','Jue','Vie','Sáb'];
  const cks=dn.map((n,i)=>h('input',{type:'checkbox',checked:closed.includes(String(i))}));
  return[h('h2',null,'Horarios'),
    h('div',{class:'item'},h('div',{class:'grid2'},L('Abre',f.open_time),L('Cierra',f.close_time),L('Cada cuántos minutos hay un turno',f.slot_step),L('Anticipación mínima (horas)',f.min_advance_hours),L('Cuántos días adelante se puede reservar',f.window_days)),
      h('div',null,h('p',{class:'muted'},'Días cerrados'),h('div',{class:'days'},dn.map((n,i)=>h('label',{class:'inl'},cks[i],n))))),
    h('h2',null,'Tarjeta de fidelización'),
    h('div',{class:'item'},h('div',{class:'grid2'},L('Cortes para el descuento',f.loyalty_discount_at),L('Porcentaje de descuento',f.loyalty_discount_pct),L('Cortes para el corte gratis',f.loyalty_free_at))),
    h('h2',null,'Mensajes de WhatsApp'),
    h('div',{class:'item'},h('p',{class:'muted'},'Podés usar: {nombre} {servicio} {dia} {hora}'),L('Cuando aceptás un turno',f.msg_confirm),L('Cuando rechazás un turno',f.msg_reject)),
    btn('Guardar ajustes','gold',async()=>{
      const o={};for(const k in f)o[k]=f[k].value;
      o.closed_weekdays=cks.map((c,i)=>c.checked?i:null).filter(x=>x!==null).join(',');
      try{await api('settings','POST',o);S=await api('settings');notify('Ajustes guardados.')}catch(e){fail(e)}})]}

api('me').then(start).catch(showLogin);
setInterval(()=>{if(!document.hidden&&!$('#app').hidden&&tab==='pendiente')view()},60000);
</script>
</body>
</html>`;
