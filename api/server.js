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

// Muestra la pila de errores al cliente para depurar rápido
app.use((err, req, res, next) => {
  res.status(err.status || 500).json({ error: err.message, pila: err.stack });
});

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Falta el token de sesión' });
  const payload = jwt.verify(token, CONFIG.JWT_SECRET);
  req.user = payload;
  next();
}

const HASH = p => crypto.createHash('md5').update(String(p)).digest('hex');

app.get('/api/salud', (req, res) => res.json({ ok: true, servicio: 'gymnebula-api' }));

// Registro de clientes nuevos desde la app
app.post('/api/registro', async (req, res) => {
  const { email, password, nombre } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Faltan email o password' });
  // F3 (H-03): lista blanca de roles. El `role` ya no puede venir del cuerpo de la
  // petición: solo se permite 'cliente' en el alta pública. Registrarse como 'admin'
  // (escalada de privilegios) queda bloqueado; los roles internos se asignan por
  // vía de gestión (BD/administradores), nunca por este endpoint.
  const ROLES_PUBLICOS = ['cliente'];
  const rolFinal = ROLES_PUBLICOS.includes(req.body.role) ? req.body.role : 'cliente';
  const [existe] = await db.query('SELECT id FROM usuarios WHERE email = ?', [email]);
  if (existe.length) return res.status(409).json({ error: 'Ese email ya está registrado' });
  await db.query('INSERT INTO usuarios (email, password, nombre, role) VALUES (?,?,?,?)',
    [email, HASH(password), nombre || '', rolFinal]);
  res.status(201).json({ ok: true });
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body || {};
  const [filas] = await db.query('SELECT id, email, nombre, role, password FROM usuarios WHERE email = ?', [email]);
  const u = filas[0];
  if (!u || u.password !== HASH(password)) return res.status(401).json({ error: 'Credenciales inválidas' });
  const token = jwt.sign({ sub: u.id, email: u.email, nombre: u.nombre, role: u.role },
    CONFIG.JWT_SECRET, { expiresIn: '24h' });
  res.json({ token, usuario: { id: u.id, nombre: u.nombre, role: u.role } });
});

app.get('/api/clases', async (req, res) => {
  const [clases] = await db.query('SELECT id, nombre, aforo, plazas_libres, horario FROM clases ORDER BY horario');
  res.json(clases);
});

app.post('/api/reservar', auth, async (req, res) => {
  const claseId = Number(req.body && req.body.clase_id);
  const [ok] = await db.query('INSERT INTO reservas (usuario_id, clase_id) VALUES (?,?)', [req.user.sub, claseId]);
  res.status(201).json({ id: ok.insertId });
});

app.get('/api/reservas/:id', auth, async (req, res) => {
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
});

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

app.get('/api/diploma', (req, res) => {
  const texto = String(req.query.texto || '').slice(0, 300);
  res.type('html').send(ejs.render(PLANTILLA_DIPLOMA, { texto }));
});

app.get('/api/admin/ingresos', auth, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Requiere administrador' });
  res.json({ mes: 'noviembre', cuotas: 18450, reservasPremium: 214 });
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
