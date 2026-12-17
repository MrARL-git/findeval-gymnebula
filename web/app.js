// Front de GymNebula — SPA ligera que consume la API (fork remediado, F13/H-13)
//
// - API base RELATIVA: el SPA y la API comparten origen (nginx sirve los estáticos
//   y hace proxy de /api). Antes se apuntaba a 'http://localhost:3000' con CORS '*'.
// - Se mantiene el token en localStorage (paridad con el original) PERO el riesgo
//   queda documentado en api/README.md e informe.md: cualquier XSS que ejecute JS
//   en este origen puede leer ese token. Mitigaciones implementadas: render sin
//   interpolación de HTML crudo (createElement/textContent), CSP meta sin scripts
//   inline y cabeceras de la API (no-store/nosniff/CSP). Para producción, migrar a
//   cookie HttpOnly + SameSite=Strict (queda como trabajo pendiente).
const API = window.API_URL || '';

function msg(t) { document.getElementById('msg').textContent = t; }

// F13/H-13: escapado de HTML para CUALQUIER dato que acabe en el documento.
// El render ya no interpola strings crudos en innerHTML; esc() se conserva como
// herramienta única para el caso en que haya que construir HTML con datos.
function esc(t) {
  return String(t).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

async function pedir(url, opciones) {
  const r = await fetch(url, opciones);
  const cuerpo = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(cuerpo.error || ('Error ' + r.status));
  return cuerpo;
}

async function entrar() {
  try {
    const datos = await pedir(API + '/api/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: document.getElementById('email').value, password: document.getElementById('pass').value })
    });
    // F13/H-13: el token sigue en localStorage (riesgo documentado, ver cabecera).
    localStorage.setItem('token', datos.token);
    localStorage.setItem('nombre', datos.usuario.nombre);
    mostrarApp();
  } catch (e) { msg(e.message); }
}

async function crear() {
  try {
    await pedir(API + '/api/registro', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: document.getElementById('email').value,
        password: document.getElementById('pass').value,
        nombre: document.getElementById('nombre').value
      })
    });
    msg('Cuenta creada. Ahora pulsa Entrar.');
  } catch (e) { msg(e.message); }
}

function cabecera() { return { 'Authorization': 'Bearer ' + (localStorage.getItem('token') || '') }; }

async function mostrarApp() {
  document.getElementById('zona-login').hidden = true;
  document.getElementById('zona-app').hidden = false;
  document.getElementById('hola').textContent = 'Hola, ' + localStorage.getItem('nombre');
  const clases = await pedir(API + '/api/clases');
  const tb = document.querySelector('#tabla-clases tbody');
  tb.innerHTML = '';
  // F13/H-13: filas construidas con DOM estructural (textContent). Antes se
  // montaba con innerHTML concatenando nombre/horario de la BD: cualquier dato
  // malicioso en base de datos era HTML ejecutado (XSS almacenado).
  for (const c of clases) {
    const tr = document.createElement('tr');
    const tdNombre = document.createElement('td');
    tdNombre.textContent = c.nombre;
    const tdHorario = document.createElement('td');
    tdHorario.textContent = c.horario;
    const tdPlazas = document.createElement('td');
    tdPlazas.textContent = c.plazas_libres + '/' + c.aforo;
    const tdAccion = document.createElement('td');
    const btn = document.createElement('button');
    btn.textContent = 'Reservar';
    btn.addEventListener('click', () => reservar(c.id));
    tdAccion.appendChild(btn);
    tr.append(tdNombre, tdHorario, tdPlazas, tdAccion);
    tb.appendChild(tr);
  }
}

async function reservar(id) {
  try {
    const r = await pedir(API + '/api/reservar', {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...cabecera() },
      body: JSON.stringify({ clase_id: id })
    });
    msg('Reserva ' + r.id + ' creada');
    mostrarApp();
  } catch (e) { msg(e.message); }
}

async function ver_reserva() {
  try {
    const id = document.getElementById('reserva-id').value;
    const r = await pedir(API + '/api/reservas/' + encodeURIComponent(id), { headers: cabecera() });
    document.getElementById('reserva-out').textContent = JSON.stringify(r, null, 2);
  } catch (e) { document.getElementById('reserva-out').textContent = e.message; }
}

function diploma() {
  const t = prompt('Texto del diploma');
  if (t) window.open(API + '/api/diploma?texto=' + encodeURIComponent(t), '_blank', 'noopener');
}

async function ingresos() {
  try {
    const r = await pedir(API + '/api/admin/ingresos', { headers: cabecera() });
    msg(JSON.stringify(r));
  } catch (e) { msg(e.message); }
}

function salir() { // logout real (antes solo recargaba la página)
  localStorage.removeItem('token');
  localStorage.removeItem('nombre');
  location.reload();
}

// F13/H-13: los controladores van por addEventListener (index.html ya no usa
// onclick inline) para que la CSP meta pueda exigir script-src 'self'.
document.getElementById('btn-entrar').addEventListener('click', entrar);
document.getElementById('btn-crear').addEventListener('click', crear);
document.getElementById('btn-ver-reserva').addEventListener('click', ver_reserva);
document.getElementById('btn-diploma').addEventListener('click', diploma);
document.getElementById('btn-ingresos').addEventListener('click', ingresos);
document.getElementById('btn-salir').addEventListener('click', salir);

const TOKEN_GUARDADO = localStorage.getItem('token');
if (TOKEN_GUARDADO) mostrarApp().catch(() => localStorage.removeItem('token'));
