// GymNebula — API de reservas del gimnasio
// Este código contiene vulnerabilidades DELIBERADAS con fines didácticos (práctica de fin de evaluación).
// No desplegar nunca fuera del laboratorio.
const express = require('express');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');
const crypto = require('crypto');
const ejs = require('ejs');
const CONFIG = require('./config');

const app = express();
const db = mysql.createPool(CONFIG.DB);

// F6 (H-06): SIN CORS. El SPA y la API se sirven desde el MISMO origen (nginx), así
// que no se necesita ninguna política cruzada. La cabecera 'Access-Control-Allow-Origin: *'
// junto a 'Access-Control-Allow-Credentials: true' era además una combinación inválida
// (los navegadores la rechazan) y, de haber sido 'Origin' reflejado, habría permitido
// credenciales cruzadas. El front cambia su API base a una ruta relativa (ver web/app.js).

app.use(express.json({ limit: '10kb' }));

// F5 (H-05): cabeceras de seguridad base para TODAS las respuestas de la API
// (defensa en profundidad frente a XSS/robo de token: no-store, nosniff,
// referrer-policy y un CSP restrictivo aplicable incluso al HTML del diploma).
app.use((req, res, next) => {
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('X-Frame-Options', 'DENY');
  res.set('Referrer-Policy', 'no-referrer');
  res.set('Cache-Control', 'no-store');
  res.set('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  next();
});

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Falta el token de sesión' });
  // F7 (H-07/H-11): jwt.verify lanza de forma síncrona con un token malformado o
  // caducado: antes esa excepción derivaba en el handler de errores por defecto
  // (500 + pila del error). Ahora se valida con algoritmo fijado y el fallo es 401.
  try {
    const payload = jwt.verify(token, CONFIG.JWT_SECRET, { algorithms: ['HS256'] });
    if (!payload || !['cliente', 'admin'].includes(payload.role)) {
      return res.status(401).json({ error: 'Token de sesión no válido' });
    }
    req.user = payload;
  } catch {
    return res.status(401).json({ error: 'Token de sesión no válido' });
  }
  next();
}

// F8 (H-08): hashing de contraseñas con scrypt (N=16384, r=8, p=1, salt de 16 bytes,
// clave de 64) con formato 'scrypt$N$r$p$saltB64$hashB64' (estilo werkzeug) y
// verificación en tiempo constante. El MD5 original no tenía salt (se puede
// pre-calcular y buscar a lo bruto) y las filas se comparaban con !==.
function hashContraseña(contrasena) {
  const salt = crypto.randomBytes(16);
  const N = 16384, r = 8, p = 1, clave = 64;
  const hash = crypto.scryptSync(String(contrasena), salt, clave, { N, r, p });
  return ['scrypt', N, r, p, salt.toString('base64'), hash.toString('base64')].join('$');
}

function verificarContraseña(contrasena, guardada) {
  const partes = String(guardada || '').split('$');
  if (partes.length !== 6 || partes[0] !== 'scrypt') return false;
  const N = Number(partes[1]), r = Number(partes[2]), p = Number(partes[3]);
  if (![N, r, p].every(Number.isInteger) || N < 16384 || r < 8 || p < 1) return false;
  const esperado = Buffer.from(partes[5], 'base64');
  if (esperado.length < 32) return false;
  const calculado = crypto.scryptSync(
    String(contrasena), Buffer.from(partes[4], 'base64'), esperado.length, { N, r, p });
  return calculado.length === esperado.length && crypto.timingSafeEqual(calculado, esperado);
}

// Migración H-08: filas antiguas en MD5 (32 hex, sin salt) se aceptan UNA vez y se
// recalculan a scrypt al primer login correcto. Queda documentado en api/README.md
// y debe retirarse cuando no queden filas MD5 (deshabilita claves triviales pre-migración).
const esMd5Legado = (v) => /^[0-9a-f]{32}$/i.test(String(v || ''));
const md5Legado = (p) => crypto.createHash('md5').update(String(p)).digest('hex');

app.get('/api/salud', (req, res) => res.json({ ok: true, servicio: 'gymnebula-api' }));

// H-11: Express 4 no captura los rechazos de los handlers async: un error de BD
// en una ruta dejaba la petición colgada (y el rechazo sin manejar). asyncH
// convierte cada handler async en algo que Express puede enrutar a next(err).
const asyncH = (fn) => (req, res, next) => {
  Promise.resolve(fn(req, res, next)).catch(next);
};

// Registro de clientes nuevos desde la app
// F3 (H-03): lista blanca de roles. El `role` ya no puede venir del cuerpo de la
// petición: solo se permite 'cliente' en el alta pública. Registrarse como 'admin'
// (escalada de privilegios) queda bloqueado; los roles internos se asignan por
// vía de gestión (BD/administradores), nunca por este endpoint.
// rolElegible() es pura para que la suite unitaria pueda auditarla.
const ROLES_PUBLICOS = ['cliente'];
const rolElegible = (rol) => (ROLES_PUBLICOS.includes(rol) ? rol : 'cliente');

app.post('/api/registro', asyncH(async (req, res) => {
  const { email, password, nombre } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Faltan email o password' });
  const rolFinal = rolElegible(req.body.role);
  const [existe] = await db.query('SELECT id FROM usuarios WHERE email = ?', [email]);
  if (existe.length) return res.status(409).json({ error: 'Ese email ya está registrado' });
  await db.query('INSERT INTO usuarios (email, password, nombre, role) VALUES (?,?,?,?)',
    [email, hashContraseña(password), nombre || '', rolFinal]);
  res.status(201).json({ ok: true });
}));

// F9 (H-09): límite de intentos de login por IP con ventana deslizante fija en
// memoria (compromiso documentado: en despliegues multi-instancia el contador
// debería vivir en un almacén compartido tipo Redis; aquí la instancia en el
// despliegue es única y la API solo recibe tráfico de nginx en loopback).
const LIMITE_LOGIN = { maxFallos: 5, ventanaMs: 60 * 1000 };
const intentosLogin = new Map(); // ip -> { fallos, inicio }

function registrarFalloLogin(ip) {
  const ahora = Date.now();
  let estado = intentosLogin.get(ip);
  if (!estado || ahora - estado.inicio > LIMITE_LOGIN.ventanaMs) {
    estado = { fallos: 0, inicio: ahora };
    intentosLogin.set(ip, estado);
  }
  estado.fallos += 1;
  if (intentosLogin.size > 10000) { // higiene de memoria (flores de IPs falsas)
    for (const [k, v] of intentosLogin) if (ahora - v.inicio > LIMITE_LOGIN.ventanaMs) intentosLogin.delete(k);
  }
}

function limitarLogin(req, res, next) {
  const estado = intentosLogin.get(req.ip);
  if (estado && Date.now() - estado.inicio <= LIMITE_LOGIN.ventanaMs &&
      estado.fallos >= LIMITE_LOGIN.maxFallos) {
    return res.status(429).json({ error: 'Demasiados intentos de acceso; inténtelo más tarde' });
  }
  next();
}

app.post('/api/login', limitarLogin, asyncH(async (req, res) => {
  const { email, password } = req.body || {};
  const [filas] = await db.query('SELECT id, email, nombre, role, password FROM usuarios WHERE email = ?', [email]);
  const u = filas[0];
  // F8 (H-08): verificación scrypt en tiempo constante; las filas legadas en MD5 se
  // migran a scrypt transparentemente en su primer login correcto (ver comentario
  // junto a esMd5Legado).
  let autenticado = u ? verificarContraseña(password, u.password) : false;
  if (u && !autenticado && esMd5Legado(u.password) && md5Legado(password) === u.password.toLowerCase()) {
    autenticado = true;
    try {
      await db.query('UPDATE usuarios SET password = ? WHERE id = ?', [hashContraseña(password), u.id]);
    } catch (e) { // (F7): la migración no debe romper el login si la BD falla aquí
      console.error('[gymnebula] migración de hash pendiente para el usuario', u.id, e.message);
    }
  }
  if (!autenticado) { // F9 (H-09): solo los fallos consumen el contador
    registrarFalloLogin(req.ip);
    return res.status(401).json({ error: 'Credenciales inválidas' });
  }
  const token = jwt.sign({ sub: u.id, email: u.email, nombre: u.nombre, role: u.role },
    CONFIG.JWT_SECRET, { expiresIn: CONFIG.JWT_EXPIRA });
  res.json({ token, usuario: { id: u.id, nombre: u.nombre, role: u.role } });
}));

app.get('/api/clases', asyncH(async (req, res) => {
  const [clases] = await db.query('SELECT id, nombre, aforo, plazas_libres, horario FROM clases ORDER BY horario');
  res.json(clases);
}));

// F10 (H-10): reservar con CONTROL DE AFORO y sin duplicados, en TRANSACCIÓN.
// Antes: INSERT sin validar la clase (una inexistente o un id no numérico provocaban
// un rechazo de la BD => unhandledRejection), sin tocar plazas_libres (el aforo se
// ignoraba por completo) y aceptando reservas repetidas del mismo socio a la misma
// clase. Ahora: 1) clase bloqueada FOR UPDATE; 2) 404 si no existe; 3) 409 si el
// socio ya la tiene reservada; 4) decremento CONDICIONAL de plazas (UPDATE ... WHERE
// plazas_libres > 0 => affectedRows 0 significa lleno, 409); 5) commit único.
const CLAVE_DUPLICADA = 'ER_DUP_ENTRY';

app.post('/api/reservar', auth, asyncH(async (req, res, next) => {
  const claseId = Number(req.body && req.body.clase_id);
  if (!Number.isInteger(claseId)) return res.status(400).json({ error: 'Falta clase_id numérico' });
  const conn = await db.getConnection(); // (H-11): asyncH cubre este await también
  try {
    await conn.beginTransaction();
    const [existentes] = await conn.query('SELECT id FROM clases WHERE id = ? FOR UPDATE', [claseId]);
    if (!existentes.length) {
      await conn.rollback();
      conn.release();
      return res.status(404).json({ error: 'Clase no encontrada' });
    }
    const [duplicada] = await conn.query(
      'SELECT id FROM reservas WHERE usuario_id = ? AND clase_id = ?', [req.user.sub, claseId]);
    if (duplicada.length) {
      await conn.rollback();
      conn.release();
      return res.status(409).json({ error: 'Ya tienes una reserva para esa clase' });
    }
    const ocupadas = await conn.query(
      'UPDATE clases SET plazas_libres = plazas_libres - 1 WHERE id = ? AND plazas_libres > 0', [claseId]);
    if (ocupadas[0].affectedRows === 0) {
      await conn.rollback();
      conn.release();
      return res.status(409).json({ error: 'La clase no tiene plazas libres' });
    }
    const [creada] = await conn.query('INSERT INTO reservas (usuario_id, clase_id) VALUES (?,?)',
      [req.user.sub, claseId]);
    await conn.commit();
    conn.release();
    res.status(201).json({ id: creada.insertId });
  } catch (err) {
    try { await conn.rollback(); } catch (e) { console.error('[gymnebula] rollback falló:', e.message); }
    conn.release();
    if (err.code === CLAVE_DUPLICADA) {
      return res.status(409).json({ error: 'Ya tienes una reserva para esa clase' }); // carrera resuelta por la BD
    }
    next(err); // (H-11): asyncH evita cuelgues y rechazos sin manejar
  }
}));

// H-11: el envoltorio asyncH también cubre el await de getConnection() anterior al try.
app.get('/api/reservas/:id', auth, asyncH(async (req, res) => {
  // F4 (H-04): control de propiedad (anti-IDOR). Antes la consulta devolvía la
  // reserva de CUALQUIER usuario dado su identificador (con el email del socio
  // incluido). Ahora el dueño forma parte de la condición: una reserva ajena
  // responde 404, igual que una inexistente (sin revelar cuál es la diferencia).
  const idReserva = Number(req.params.id);
  if (!Number.isInteger(idReserva)) return res.status(404).json({ error: 'Reserva no encontrada' });
  const [filas] = await db.query(
    'SELECT r.id, r.clase_id, c.nombre, c.horario, r.usuario_id, u.email FROM reservas r ' +
    'JOIN clases c ON c.id = r.clase_id JOIN usuarios u ON u.id = r.usuario_id ' +
    'WHERE r.id = ? AND r.usuario_id = ?',
    [idReserva, req.user.sub]
  );
  if (!filas.length) return res.status(404).json({ error: 'Reserva no encontrada' });
  res.json(filas[0]);
}));

// Diploma personalizado para la pared del gimnasio
// F5 (H-05): el texto del usuario ya no se interpola en la PLANTILLA. Antes
// (`ejs.render('<h2>Diploma ' + texto + '</h2>')`) el texto convertía en
// plantilla EJS activa: `<% ... %>` era código ejecutado por el motor (SSTI,
// hasta ejecución de código con `require` a mano del template), y el HTML sin
// escapar daba XSS reflejado sin autenticación. Ahora la plantilla es constante
// y el texto llega como LOCAL `<%= texto %>` (auto-escapado por EJS).
const PLANTILLA_DIPLOMA =
  '<!doctype html><html lang="es"><head><meta charset="utf-8">' +
  '<title>Diploma GymNebula</title></head><body>' +
  '<h2>Diploma: <%= texto %></h2><p>Emitido por GymNebula</p></body></html>';

// renderDiploma es puro para la suite unitaria: el texto del usuario es SIEMPRE
// un local, nunca parte de la plantilla, y EJS lo auto-escapa (H-05).
const renderDiploma = (texto) => ejs.render(PLANTILLA_DIPLOMA, { texto: String(texto || '').slice(0, 300) });

app.get('/api/diploma', (req, res) => {
  res.type('html').send(renderDiploma(req.query.texto));
});

app.get('/api/admin/ingresos', auth, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Requiere administrador' });
  res.json({ mes: 'noviembre', cuotas: 18450, reservasPremium: 214 });
});

// F7 (H-07): 404 JSON para cualquier ruta no existente.
app.use((req, res) => res.status(404).json({ error: 'Ruta no encontrada' }));

// F7 (H-07): el handler de errores va al FINAL del stack (antes estaba al principio,
// donde Express 4 nunca lo alcanzaba de las rutas registradas después) y ya no
// devuelve la pila del error: solo un mensaje seguro, sin rutas ni trazas internas.
// El cuerpo JSON malformado se reetiqueta como 400 controlado.
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err.status || err.statusCode || 500;
  let mensaje = status < 500 ? String(err.message || 'Petición inválida') : 'Error interno de la API';
  if (err.type === 'entity.parse.failed') mensaje = 'Solicitud JSON inválida';
  res.status(status).json({ error: mensaje.slice(0, 200) });
});

// H-11: red de seguridad FINAL: con asyncH las rutas no generan rechazos sin
// manejar; si algo se escapa (un plugin, un callback de librería), solo se
// registra para no tumbar el proceso.
process.on('unhandledRejection', (razon) => {
  console.error('[gymnebula] promesa sin manejar:', razon);
});

// F1 (H-01): el puerto configurable por entorno (GYM_PORT) permite a la suite de
// tests arrancar esta aplicación en un puerto libre sin tocar el 3000 de producción.
// F2 (H-02): el HOST también es configurable (despliegue atado a loopback).
const PUERTO = Number(process.env.GYM_PORT || CONFIG.PUERTO);
const HOST = process.env.GYM_HOST || CONFIG.HOST || '127.0.0.1';

if (require.main === module) {
  app.listen(PUERTO, HOST, () => {
    console.log(`gymnebula-api escuchando en http://${HOST}:${PUERTO}`);
  });
}

// Exports SOLO para la suite de tests (api/tests/): nada en producción depende de esto.
module.exports = {
  app,
  db,
  CONFIG,
  auth,
  rolElegible,
  ROLES_PUBLICOS,
  hashContraseña,
  verificarContraseña,
  renderDiploma,
  limitarLogin,
  registrarFalloLogin,
  resetearLimitadorLogin: () => intentosLogin.clear(),
  LIMITE_LOGIN
};
