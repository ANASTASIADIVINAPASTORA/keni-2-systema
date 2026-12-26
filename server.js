// Keni-2-Systema: servidor para Render con contraseña y segundo factor (Microsoft Authenticator)
// Variables en Render (Environment):
//   KENI2_CLAVE  contraseña de acceso (obligatoria)
//   KENI2_TOTP   clave del segundo factor (se añade después, desde el asistente «Activar» de la app)
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const QRCode = require('qrcode');

const VERSION = 'v1.1';
const NOMBRE = 'Keni-2-Systema';
const CLAVE = process.env.KENI2_CLAVE || '';
const TOTP = (process.env.KENI2_TOTP || '').replace(/\s/g, '').toUpperCase();
const DIAS_SESION = 30, MAX_FALLOS = 5, MIN_BLOQUEO = 15;
const FIRMA = crypto.createHash('sha256').update('keni2|' + CLAVE + '|' + TOTP).digest();

// ---- Segundo factor (TOTP, RFC 6238: SHA-1, 30 s, 6 cifras) ----
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32aBytes(s) {
  let bits = '';
  for (const c of s.replace(/[\s=]/g, '').toUpperCase()) {
    const v = B32.indexOf(c);
    if (v < 0) throw new Error('clave no válida');
    bits += v.toString(2).padStart(5, '0');
  }
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
function bytesAb32(buf) {
  let bits = '', s = '';
  for (const b of buf) bits += b.toString(2).padStart(8, '0');
  for (let i = 0; i < bits.length; i += 5) s += B32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
  return s;
}
function codigoTotp(secreto, paso) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(paso));
  const h = crypto.createHmac('sha1', b32aBytes(secreto)).update(msg).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, '0');
}
// Devuelve el paso de tiempo con el que coincide el código (admite ±30 s), o 0 si no coincide
function pasoValido(secreto, codigo) {
  const c = String(codigo || '').replace(/\D/g, '');
  if (c.length !== 6) return 0;
  const ahora = Math.floor(Date.now() / 30000);
  for (const p of [ahora, ahora - 1, ahora + 1]) {
    try { if (iguales(codigoTotp(secreto, p), c)) return p; } catch (e) { return 0; }
  }
  return 0;
}
function iguales(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

// ---- Sesión: cookie firmada, sin base de datos ----
function nuevaSesion() {
  const caduca = Date.now() + DIAS_SESION * 86400000;
  return caduca + '.' + crypto.createHmac('sha256', FIRMA).update(String(caduca)).digest('hex');
}
function sesionValida(req) {
  const m = /(?:^|;\s*)k2s=([^;]+)/.exec(req.headers.cookie || '');
  if (!m) return false;
  const [caduca, firma] = m[1].split('.');
  if (!caduca || !firma || Number(caduca) < Date.now()) return false;
  return iguales(firma, crypto.createHmac('sha256', FIRMA).update(caduca).digest('hex'));
}
const cookie = (valor, segundos) => `k2s=${valor}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${segundos}` + (process.env.RENDER ? '; Secure' : '');

// ---- Bloqueo tras varios fallos seguidos ----
const fallos = new Map();
let ultimoPaso = 0;
function bloqueado(ip) {
  const f = fallos.get(ip);
  return f && f.hasta > Date.now() ? Math.ceil((f.hasta - Date.now()) / 60000) : 0;
}
function anotaFallo(ip) {
  const f = fallos.get(ip) || { n: 0, hasta: 0 };
  f.n++;
  if (f.n >= MAX_FALLOS) { f.hasta = Date.now() + MIN_BLOQUEO * 60000; f.n = 0; }
  fallos.set(ip, f);
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '2kb' }));
app.use((req, res, next) => { res.set('Cache-Control', 'no-store'); res.set('X-Frame-Options', 'DENY'); next(); });

app.get('/health', (req, res) => res.json({ ok: true, version: VERSION, protegido: !!CLAVE, dosFactores: !!TOTP }));

const ESTILO = `:root{--bg:#eef1f4;--s:#fff;--ink:#16202b;--mu:#5b6876;--li:#d5dbe2;--ac:#0b6e8f;--on:#fff;--bad:#b3261e}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#10161c;--s:#19222b;--ink:#e7edf3;--mu:#9aa7b4;--li:#2c3945;--ac:#5cc0e0;--on:#06222c;--bad:#f08a80}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.45 system-ui,sans-serif}
main{max-width:380px;margin:0 auto;padding:48px 16px}form,.caja{background:var(--s);border:1px solid var(--li);border-radius:12px;padding:20px;display:flex;flex-direction:column;gap:12px}
h1{font-size:22px;margin:0 0 16px}label{font-size:14px;color:var(--mu);display:flex;flex-direction:column;gap:4px}
input{width:100%;padding:11px;border:1px solid var(--li);border-radius:8px;background:var(--bg);color:var(--ink);font:inherit}
button{width:100%;padding:12px;border:0;border-radius:8px;background:var(--ac);color:var(--on);font:600 16px system-ui,sans-serif;cursor:pointer}
#error{color:var(--bad);font-size:14px;margin:0;min-height:1.4em}p{margin:0;color:var(--mu);font-size:14px}`;
const cabecera = `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${NOMBRE}</title><style>${ESTILO}</style></head><body><main><h1>${NOMBRE}</h1>`;

app.get('/acceso', (req, res) => {
  if (!CLAVE) return res.status(503).send(cabecera + `<div class="caja"><p>Falta la contraseña. En Render, abre el servicio, entra en Environment y crea la variable <b>KENI2_CLAVE</b> con la contraseña que quieras. La app se abrirá cuando Render se reinicie.</p></div></main></body></html>`);
  if (sesionValida(req)) return res.redirect('/');
  res.send(cabecera + `<form id="f" autocomplete="on">
<label>Contraseña<input id="clave" type="password" autocomplete="current-password" required></label>
${TOTP ? '<label>Código de Microsoft Authenticator<input id="codigo" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></label>' : ''}
<p id="error" role="alert"></p><button>Entrar</button></form></main>
<script>
document.getElementById('f').addEventListener('submit', async e => {
  e.preventDefault();
  const c = document.getElementById('codigo'), err = document.getElementById('error');
  err.textContent = '';
  try {
    const r = await fetch('/api/entrar', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ clave: document.getElementById('clave').value, codigo: c ? c.value : '' }) });
    const d = await r.json();
    if (d.ok) location.href = '/'; else err.textContent = d.error;
  } catch (x) { err.textContent = 'No se ha podido conectar. Inténtalo de nuevo.'; }
});
</script></body></html>`);
});

app.post('/api/entrar', (req, res) => {
  if (!CLAVE) return res.status(503).json({ ok: false, error: 'Falta la variable KENI2_CLAVE en Render.' });
  const min = bloqueado(req.ip);
  if (min) return res.status(429).json({ ok: false, error: `Demasiados intentos. Espera ${min} min.` });
  const b = req.body || {};
  let bien = iguales(b.clave || '', CLAVE);
  if (TOTP) {
    const paso = pasoValido(TOTP, b.codigo);
    if (!paso || paso <= ultimoPaso) bien = false;       // un código no vale dos veces
    else if (bien) ultimoPaso = paso;
  }
  if (!bien) { anotaFallo(req.ip); return res.status(401).json({ ok: false, error: TOTP ? 'Contraseña o código incorrectos.' : 'Contraseña incorrecta.' }); }
  fallos.delete(req.ip);
  res.set('Set-Cookie', cookie(nuevaSesion(), DIAS_SESION * 86400));
  res.json({ ok: true });
});

app.post('/api/salir', (req, res) => { res.set('Set-Cookie', cookie('', 0)); res.json({ ok: true }); });

// ---- A partir de aquí, todo exige sesión ----
app.use((req, res, next) => {
  if (sesionValida(req)) return next();
  if (req.path.startsWith('/api/')) return res.status(401).json({ ok: false, error: 'Sesión caducada. Vuelve a entrar.' });
  res.redirect('/acceso');
});

app.get('/api/2fa/estado', (req, res) => res.json({ ok: true, activo: !!TOTP, version: VERSION }));

app.post('/api/2fa/nuevo', async (req, res) => {
  if (TOTP) return res.status(400).json({ ok: false, error: 'El segundo factor ya está activo.' });
  const secreto = bytesAb32(crypto.randomBytes(20));
  const enlace = 'otpauth://totp/' + encodeURIComponent(NOMBRE + ':acceso') + '?secret=' + secreto + '&issuer=' + encodeURIComponent(NOMBRE);
  const qr = await QRCode.toString(enlace, { type: 'svg', margin: 2, width: 220 });
  res.json({ ok: true, secreto, qr });
});

app.post('/api/2fa/comprobar', (req, res) => {
  const b = req.body || {};
  if (!/^[A-Z2-7]{32}$/.test(b.secreto || '')) return res.status(400).json({ ok: false, error: 'Clave no válida. Pulsa Activar otra vez.' });
  if (!pasoValido(b.secreto, b.codigo)) return res.json({ ok: false, error: 'Ese código no coincide. Espera al siguiente y vuelve a probar.' });
  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, 'public')));

if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log(`${NOMBRE} ${VERSION} en el puerto ${PORT} · ${CLAVE ? 'acceso protegido' : 'SIN CONTRASEÑA (falta KENI2_CLAVE)'} · segundo factor ${TOTP ? 'activo' : 'sin activar'}`));
}
module.exports = { app, codigoTotp };
