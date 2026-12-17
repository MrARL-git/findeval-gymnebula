// Tests de INTEGRACIÓN de la API GymNebula — node:test + fetch, sin dependencias extra.
// Ejecutar:  node --test tests/integracion.test.mjs   (o npm run test:integracion desde api/)
//
// Arrancan la app REAL (server.js) en un puerto libre de loopback y la golpean por
// HTTP. Necesitan MySQL/MariaDB accesible con las credenciales GYM_DB_*; si la BD
// NO responde, la batería se SALTA (skip) en vez de fallar: en el equipo de desarrollo
// no hay BD, por eso las corre la VM de despliegue (deploy/prov_gymnebula.sh deja
// MariaDB + semillas listas). También se puede forzar el salto con GYM_SKIP_DB=1.
// Los datos usados se crean (y al final se limpian) por SQL propio, para NO depender
// de las semillas de setup.sql ni ensuciarlas.
import { createRequire } from 'node:module';
import net from 'node:net';
import { test, after } from 'node:test';
import assert from 'node:assert/strict';

process.env.GYM_JWT_SECRET ||= 'secreto-de-laboratorio-int-0123456789abcdef';
process.env.GYM_DB_HOST ||= '127.0.0.1';
process.env.GYM_DB_USER ||= 'gymnebula';
process.env.GYM_DB_NAME ||= 'gymnebula';
process.env.GYM_DB_PASSWORD ||= 'clave-de-laboratorio-int';

const require = createRequire(import.meta.url);
const { app, db, hashContraseña, resetearLimitadorLogin } = require('../server.js');

// ------------------------------------------------------------------ utilidades
const conTimeout = (promesa, ms, etiqueta) => Promise.race([
  promesa,
  new Promise((_, rechaza) => setTimeout(() => rechaza(new Error(`${etiqueta}: timeout ${ms}ms`)), ms))
]);

const post = (ruta, cuerpo, cab = {}) => fetch(`${URL}${ruta}`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', ...cab },
  body: JSON.stringify(cuerpo)
});
const get = (ruta, cab = {}) => fetch(`${URL}${ruta}`, { headers: cab });

const registro = (email, password, nombre = 'Cliente Test') =>
  post('/api/registro', { email, password, nombre });
const login = (email, password) => post('/api/login', { email, password });
const tokenDe = async (email, password) => (await (await login(email, password)).json()).token;

// ------------------------------------------------------------------- fixtures
const TS = Date.now();
const MARCA_EMAIL = 'test-%@lab.local';   // limpieza de TODOS los correos de prueba
const SALT_CLASE = `TEST-AFORO-${TS}`;
const CLAVE = (sufijo) => `ClaveLab2026!${sufijo}`;
const usuarios = [];   // correos creados por la suite (informativo)
const clases = [];     // ids de clases creadas (informativo)
let DB_OK = false;
let motivoSkip = '';
let servidor, URL = '';
const ADMIN_EMAIL = `test-admin-${TS}@lab.local`;
let CLASE_ID = null;

// Sondeo de la BD + datos de prueba + arranque del servidor en un puerto libre.
try {
  if (process.env.GYM_SKIP_DB === '1') motivoSkip = 'GYM_SKIP_DB=1 fijado manualmente';
  else {
    await conTimeout(db.query('SELECT 1'), 4000, 'sondeo de la BD');
    DB_OK = true;
  }
} catch (e) {
  motivoSkip = `MySQL/MariaDB no disponible en ${process.env.GYM_DB_HOST} (${e.code || e.message}); ` +
    `la batería completa corre en la VM de despliegue (deploy/prov_gymnebula.sh)`;
}

if (DB_OK) {
  try {
    // limpieza de restos de otras corridas
    await db.query('DELETE FROM reservas WHERE usuario_id IN (SELECT id FROM usuarios WHERE email LIKE ?)', [MARCA_EMAIL]);
    await db.query('DELETE FROM reservas WHERE clase_id IN (SELECT id FROM clases WHERE nombre LIKE ?)', ['TEST-AFORO-%']);
    await db.query('DELETE FROM usuarios WHERE email LIKE ?', [MARCA_EMAIL]);
    await db.query('DELETE FROM clases WHERE nombre LIKE ?', ['TEST-AFORO-%']);

    // admin de prueba (los clientes se crean por la API, el admin directo por SQL)
    await db.query('INSERT INTO usuarios (email, password, nombre, role) VALUES (?,?,?,?)',
      [ADMIN_EMAIL, hashContraseña(CLAVE('Admin')), 'Admin Test', 'admin']);
    usuarios.push(ADMIN_EMAIL);

    // clase de aforo 2 para el test de llenado
    const [clase] = await db.query('INSERT INTO clases (nombre, aforo, plazas_libres, horario) VALUES (?, ?, ?, ?)',
      [SALT_CLASE, 2, 2, 'TEST']);
    clases.push(clase.insertId);
    CLASE_ID = clase.insertId;

    // servidor HTTP real en puerto libre de loopback
    const puerto = await new Promise((resuelve, rechaza) => {
      const sonda = net.createServer();
      sonda.unref();
      sonda.on('error', rechaza);
      sonda.listen(0, '127.0.0.1', () => {
        const p = sonda.address().port;
        sonda.close(() => resuelve(p));
      });
    });
    URL = `http://127.0.0.1:${puerto}`;
    servidor = app.listen(puerto, '127.0.0.1');
    await new Promise((r) => setTimeout(r, 300)); // margen de arranque
  } catch (e) {
    DB_OK = false;
    motivoSkip = `No se pudo preparar el entorno de pruebas: ${e.message}`;
  }
}

const SKIP_OPT = { skip: DB_OK ? false : motivoSkip };

// ---------------------------------------------------------------------- tests
test('arranque: /api/salud responde 200 en el puerto libre', SKIP_OPT, async () => {
  const r = await get('/api/salud');
  assert.equal(r.status, 200);
  assert.equal((await r.json()).servicio, 'gymnebula-api');
});

test('registro: alta 201 y duplicado 409 con mensaje claro', SKIP_OPT, async () => {
  const email = `test-cli1-${TS}@lab.local`;
  usuarios.push(email);
  assert.equal((await registro(email, CLAVE('Aa'))).status, 201);
  const dup = await registro(email, CLAVE('Aa'));
  assert.equal(dup.status, 409);
  assert.ok((await dup.json()).error.toLowerCase().includes('registrado'));
});

test('F3/H-03: role=admin en el alta NO da admin (403 en métricas internas)', SKIP_OPT, async () => {
  const email = `test-intento-admin-${TS}@lab.local`;
  usuarios.push(email);
  const alta = await post('/api/registro', { email, password: CLAVE('Bb'), role: 'admin' });
  assert.equal(alta.status, 201);
  const token = await tokenDe(email, CLAVE('Bb'));
  const ingresos = await get('/api/admin/ingresos', { Authorization: `Bearer ${token}` });
  assert.equal(ingresos.status, 403, 'el pretendido admin es en realidad cliente');
  // control positivo: el admin REAL sí pasa
  const tokenAdmin = await tokenDe(ADMIN_EMAIL, CLAVE('Admin'));
  const ok = await get('/api/admin/ingresos', { Authorization: `Bearer ${tokenAdmin}` });
  assert.equal(ok.status, 200);
});

test('login: 200 con credencial correcta; 401 genérico con la incorrecta', SKIP_OPT, async () => {
  const email = `test-cli2-${TS}@lab.local`;
  usuarios.push(email);
  await registro(email, CLAVE('Cc'));
  assert.equal((await login(email, CLAVE('Cc'))).status, 200);
  const mal = await login(email, 'clave-erronea');
  assert.equal(mal.status, 401);
  assert.equal((await mal.json()).error, 'Credenciales inválidas');
});

test('F7/H-07: token malformado => 401 (antes derivaba en 500 con pila)', SKIP_OPT, async () => {
  const r = await get('/api/reservas/1', { Authorization: 'Bearer papeles' });
  assert.equal(r.status, 401);
});

test('F7/H-07: cuerpo JSON malformado => error controlado SIN pila del servidor', SKIP_OPT, async () => {
  const r = await fetch(`${URL}/api/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"email":'
  });
  const texto = await r.text();
  assert.ok([400, 500].includes(r.status));
  assert.ok(!texto.includes('pila'), 'ya no se devuelve err.stack');
  assert.ok(!texto.includes('\nat '), 'no hay trazas de pila internas');
  const j = JSON.parse(texto);
  assert.ok(j.error);
});

test('ruta inexistente => 404 JSON', SKIP_OPT, async () => {
  const r = await get('/api/pepito-inexistente');
  assert.equal(r.status, 404);
  assert.ok((await r.json()).error);
});

test('F10/H-10: reservar sin token => 401', SKIP_OPT, async () => {
  const r = await post('/api/reservar', { clase_id: CLASE_ID });
  assert.equal(r.status, 401);
});

test('F10/H-10: clase inexistente => 404; clase_id no numérico => 400', SKIP_OPT, async () => {
  const email = `test-cli3-${TS}@lab.local`;
  usuarios.push(email);
  await registro(email, CLAVE('Dd'));
  const token = await tokenDe(email, CLAVE('Dd'));
  const sinClase = await post('/api/reservar', { clase_id: 999999 }, { Authorization: `Bearer ${token}` });
  assert.equal(sinClase.status, 404);
  const malId = await post('/api/reservar', { clase_id: 'no-es-numero' }, { Authorization: `Bearer ${token}` });
  assert.equal(malId.status, 400);
});

test('F10/H-10: aforo respetado, plazas_libres decrece, duplicado 409 y sin plazas 409', SKIP_OPT, async () => {
  const tokens = [];
  for (const sufijo of ['u1', 'u2', 'u3']) {
    const email = `test-${sufijo}-${TS}@lab.local`;
    usuarios.push(email);
    assert.equal((await registro(email, CLAVE(sufijo))).status, 201);
    tokens.push(await tokenDe(email, CLAVE(sufijo)));
  }
  const claseAntes = (await (await get('/api/clases')).json()).find((c) => c.id === CLASE_ID);
  assert.equal(claseAntes.plazas_libres, 2, 'la clase de prueba arranca completa de plazas');

  assert.equal((await post('/api/reservar', { clase_id: CLASE_ID }, { Authorization: `Bearer ${tokens[0]}` })).status, 201);
  const medio = (await (await get('/api/clases')).json()).find((c) => c.id === CLASE_ID);
  assert.equal(medio.plazas_libres, 1, 'plazas_libres decrece al reservar (antes nunca bajaba)');

  assert.equal((await post('/api/reservar', { clase_id: CLASE_ID }, { Authorization: `Bearer ${tokens[1]}` })).status, 201);
  const llena = (await (await get('/api/clases')).json()).find((c) => c.id === CLASE_ID);
  assert.equal(llena.plazas_libres, 0);

  const tercero = await post('/api/reservar', { clase_id: CLASE_ID }, { Authorization: `Bearer ${tokens[2]}` });
  assert.equal(tercero.status, 409, 'clase llena');

  const duplicado = await post('/api/reservar', { clase_id: CLASE_ID }, { Authorization: `Bearer ${tokens[0]}` });
  assert.equal(duplicado.status, 409, 'una reserva por socio y clase');

  const final = (await (await get('/api/clases')).json()).find((c) => c.id === CLASE_ID);
  assert.ok(final.plazas_libres >= 0, 'plazas_libres nunca negativas');
});

test('F4/H-04: IDOR bloqueado — la reserva de otro socio responde 404 al ajeno', SKIP_OPT, async () => {
  const emailA = `test-dueno-${TS}@lab.local`;
  const emailB = `test-otro-${TS}@lab.local`;
  usuarios.push(emailA, emailB);
  await registro(emailA, CLAVE('Ea'));
  await registro(emailB, CLAVE('Eb'));
  const tokenA = await tokenDe(emailA, CLAVE('Ea'));
  const tokenB = await tokenDe(emailB, CLAVE('Eb'));

  const [creada] = await db.query('INSERT INTO clases (nombre, aforo, plazas_libres, horario) VALUES (?, ?, ?, ?)',
    [`${SALT_CLASE}-idor`, 5, 5, 'TEST']);
  clases.push(creada.insertId);
  const resA = await post('/api/reservar', { clase_id: creada.insertId }, { Authorization: `Bearer ${tokenA}` });
  assert.equal(resA.status, 201);
  const idReserva = (await resA.json()).id;

  const ajena = await get(`/api/reservas/${idReserva}`, { Authorization: `Bearer ${tokenB}` });
  assert.equal(ajena.status, 404, 'otro socio NO ve la reserva ajena (antes: 200 con el email del socio)');

  const propia = await get(`/api/reservas/${idReserva}`, { Authorization: `Bearer ${tokenA}` });
  assert.equal(propia.status, 200, 'el dueño sigue viendo su reserva');
  assert.equal((await propia.json()).id, idReserva);
});

test('F5/H-05: diploma XSS escapado y SSTI sin ejecutar, con cabeceras de seguridad', SKIP_OPT, async () => {
  const r1 = await get(`/api/diploma?texto=${encodeURIComponent('<script>alert(1)</script>')}`);
  assert.equal(r1.status, 200);
  const cuerpo1 = await r1.text();
  assert.ok(!cuerpo1.includes('<script>'), 'no hay <script> crudo en la respuesta');
  assert.ok(cuerpo1.includes('&lt;script&gt;'), 'el marcado queda escapado');
  assert.equal(r1.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
  assert.equal(r1.headers.get('cache-control'), 'no-store');
  assert.equal(r1.headers.get('x-content-type-options'), 'nosniff');
  const r2 = await get(`/api/diploma?texto=${encodeURIComponent('<% return process.version %>')}`);
  const cuerpo2 = await r2.text();
  assert.ok(!cuerpo2.includes('<%'), 'los delimitadores EJS no se ejecutan (SSTI cerrada)');
  const r3 = await get(`/api/diploma?texto=${encodeURIComponent('<%= 7*7 %>')}`);
  const cuerpo3 = await r3.text();
  assert.ok(!cuerpo3.includes('>49<'), 'la plantilla inyectada nunca se evalúa');
});

// ======================================================== rate limit (AL FINAL)
test('F9/H-09: 5 fallos de login => la 6ª petición desde esa IP responde 429', SKIP_OPT, async () => {
  resetearLimitadorLogin(); // aisla este test del resto (los tests comparten IP local)
  const email = `test-cli1-${TS}@lab.local`; // usuario existente
  for (let i = 0; i < 5; i++) {
    const r = await login(email, `fallo-${i}`);
    assert.equal(r.status, 401, `intento ${i + 1} debe ser 401`);
  }
  const bloqueado = await login(email, 'sexta');
  assert.equal(bloqueado.status, 429, 'la 6ª ya está limitada');
  assert.ok((await bloqueado.json()).error.toLowerCase().includes('demasiados'));
});

// ------------------------------------------------------------------------ fin
after(async () => {
  if (DB_OK) {
    try {
      await db.query('DELETE FROM reservas WHERE usuario_id IN (SELECT id FROM usuarios WHERE email LIKE ?)', [MARCA_EMAIL]);
      await db.query('DELETE FROM reservas WHERE clase_id IN (SELECT id FROM clases WHERE nombre LIKE ?)', ['TEST-AFORO-%']);
      await db.query('DELETE FROM usuarios WHERE email LIKE ?', [MARCA_EMAIL]);
      await db.query('DELETE FROM clases WHERE nombre LIKE ?', ['TEST-AFORO-%']);
    } catch (e) {
      console.error('[tests] limpieza no completada:', e.message);
    }
  }
  if (servidor) await new Promise((r) => servidor.close(r));
  await db.end().catch(() => {});
});
