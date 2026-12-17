// Tests unitarios de la API GymNebula — framework node:test (integrado en Node, cero dependencias extra).
// Ejecutar:  node --test tests/unitarios.test.mjs   (o npm run test:unit desde api/)
// No necesitan MySQL ni red: prueban UNIDADES puras del módulo server.js.
import { createRequire } from 'node:module';
import test from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';

// Variables de entorno de laboratorio (config.js es fail-closed desde F2/H-02):
// se fijan ANTES de require del módulo.
process.env.GYM_JWT_SECRET ||= 'secreto-de-laboratorio-unit-0123456789abcdef';
process.env.GYM_DB_PASSWORD ||= 'clave-de-laboratorio-unit';
process.env.GYM_SKIP_DB ||= '1';

const require = createRequire(import.meta.url);
const srv = require('../server.js');
const {
  auth, rolElegible, ROLES_PUBLICOS, hashContraseña, verificarContraseña,
  renderDiploma, limitarLogin, registrarFalloLogin, resetearLimitadorLogin, LIMITE_LOGIN
} = srv;

// ---------------------------------------------------------------- res mocks
function resMock() {
  const r = { codigo: null, cuerpo: null };
  r.status = (s) => { r.codigo = s; return r; }; // mismo nombre que usa Express
  r.json = (b) => { r.cuerpo = b; return r; };
  r.type = () => r;
  r.send = () => r;
  return r;
}
function nextMock() {
  const n = () => { n.llamado = true; };
  n.llamado = false;
  return n;
}

// ------------------------------------------------------- F8/H-08: contraseñas
test('hash scrypt: ida y vuelta correcta y formato completo', () => {
  const hash = hashContraseña('ClaveLab2026!X');
  const partes = hash.split('$');
  assert.equal(partes[0], 'scrypt');
  assert.equal(partes[1], '16384');
  assert.equal(partes[2], '8');
  assert.equal(partes[3], '1');
  assert.ok(Buffer.from(partes[4], 'base64').length >= 16, 'salt >= 16 bytes');
  assert.ok(Buffer.from(partes[5], 'base64').length >= 64, 'clave >= 64 bytes');
  assert.equal(verificarContraseña('ClaveLab2026!X', hash), true);
  assert.equal(verificarContraseña('otra-clave', hash), false);
});

test('hash scrypt: salt distinta en cada generacion (no reutilizara)', () => {
  assert.notEqual(hashContraseña('misma-clave'), hashContraseña('misma-clave'));
});

test('hash scrypt: rechaza filas MD5 y filas truncanas', () => {
  assert.equal(verificarContraseña('cualquiera', '5f4dcc3b5aa765d61d8324d4c3f2f5e1'), false);
  assert.equal(verificarContraseña('cualquiera', 'scrypt$16384$8$1$trunc$'), false);
  assert.equal(verificarContraseña('cualquiera', null), false);
});

test('verificarContraseña: compara en tiempo constante sin lanzar', () => {
  // no debe lanzar con entradas malformadas
  assert.doesNotThrow(() => verificarContraseña('x', 'rubbish$$'));
});

// --------------------------------------------------------- F3/H-03: roles
test('lista blanca de roles: el cliente no puede elegir privilegio', () => {
  assert.equal(rolElegible('admin'), 'cliente');
  assert.equal(rolElegible('superadmin'), 'cliente');
  assert.equal(rolElegible(undefined), 'cliente');
  assert.equal(rolElegible(''), 'cliente');
  assert.deepEqual(ROLES_PUBLICOS, ['cliente']);
  assert.equal(rolElegible('cliente'), 'cliente');
});

// -------------------------------------------------------------- F5/H-05: SSTI/XSS
test('renderDiploma: el texto del usuario nunca es parte de la plantilla (anti-SSTI)', () => {
  const ssti = renderDiploma('<%= 7*7 %>');
  assert.ok(!ssti.includes('>49<'), 'no debe ejecutar la plantilla inyectada');
  assert.ok(ssti.includes('&lt;%= 7*7 %&gt;'), 'se muestra escapado');
  const exec = renderDiploma('<% process.exitCode = 1 %>');
  assert.ok(!exec.includes('<%'), 'los delimitadores EJS no quedan activos');
});

test('renderDiploma: XSS reflejado escapado (<script>, comillas, &)', () => {
  const html = renderDiploma('<script>alert("x")&</script>');
  assert.ok(!html.includes('<script>'), 'no hay <script> crudo');
  assert.ok(html.includes('&lt;script&gt;'), 'se escapa el marcado');
  assert.ok(html.includes('&#34;'), 'se escapan comillas dobles (ref numérica de EJS)');
  assert.ok(html.includes('&amp;'), 'se escapan &');
});

test('renderDiploma: el texto legible se conserva', () => {
  assert.ok(renderDiploma('Lucía — 2026').includes('Diploma: Lucía — 2026'));
});

// -------------------------------------------------------- F7/H-07/H-11: auth y JWT
test('auth: sin cabecera Authorization responde 401', () => {
  const req = { headers: {} };
  const res = resMock();
  const next = nextMock();
  auth(req, res, next);
  assert.equal(res.codigo, 401);
  assert.equal(next.llamado, false);
});

test('auth: token malformado responde 401 (no 500 ni stack)', () => {
  const req = { headers: { authorization: 'Bearer papeles-falsos' } };
  const res = resMock();
  const next = nextMock();
  auth(req, res, next);
  assert.equal(res.codigo, 401);
  assert.equal(next.llamado, false);
});

test('auth: token firmado con otro secreto responde 401', () => {
  const mal = jwt.sign({ sub: 1, role: 'cliente' }, 'otro-secreto', { expiresIn: '1h' });
  const res = resMock();
  const next = nextMock();
  auth({ headers: { authorization: `Bearer ${mal}` } }, res, next);
  assert.equal(res.codigo, 401);
});

test('auth: token con rol fuera de {cliente, admin} responde 401', () => {
  const raro = jwt.sign({ sub: 1, role: 'dios' }, process.env.GYM_JWT_SECRET, { expiresIn: '1h' });
  const res = resMock();
  const next = nextMock();
  auth({ headers: { authorization: `Bearer ${raro}` } }, res, next);
  assert.equal(res.codigo, 401);
});

test('auth: token valido (alg HS256) pasa y rellena req.user', () => {
  const ok = jwt.sign({ sub: 7, email: 't@lab.local', role: 'cliente' }, process.env.GYM_JWT_SECRET, { expiresIn: '1h' });
  const req = { headers: { authorization: `Bearer ${ok}` } };
  const res = resMock();
  const next = nextMock();
  auth(req, res, next);
  assert.equal(next.llamado, true);
  assert.equal(req.user.sub, 7);
});

// --------------------------------------------------------- F9/H-09: limitador
test('limitador: 5 fallos en la ventana => la 6a peticion con IP bloqueada recibe 429', () => {
  resetearLimitadorLogin();
  const ip = '198.51.100.77';
  for (let i = 0; i < LIMITE_LOGIN.maxFallos; i++) registrarFalloLogin(ip);
  const res = resMock();
  const next = nextMock();
  limitarLogin({ ip }, res, next);   // la ventana ya tiene maxFallos
  assert.equal(res.codigo, 429);
  assert.equal(next.llamado, false);
});

test('limitador: por debajo del maximo deja pasar (next)', () => {
  resetearLimitadorLogin();
  const ip = '203.0.113.9';
  registrarFalloLogin(ip);
  const res = resMock();
  const next = nextMock();
  limitarLogin({ ip }, res, next);
  assert.equal(res.codigo, null);
  assert.equal(next.llamado, true);
});

test('limitador: IPs distintas no se contamine entre si', () => {
  resetearLimitadorLogin();
  for (let i = 0; i < LIMITE_LOGIN.maxFallos; i++) registrarFalloLogin('10.0.0.1');
  const res = resMock();
  const next = nextMock();
  limitarLogin({ ip: '10.0.0.2' }, res, next);
  assert.equal(next.llamado, true);
});
