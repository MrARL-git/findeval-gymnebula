# Auditoría de código seguro — GymNebula (opción B)

**Práctica de fin de evaluación — Módulo 5023 (Puesta en Producción Segura)**
Autor del fork: Rodriguez Alejandro (rodriguez.alejandro@lab.local) · Fecha de auditoría: 17/12/2026

## 1. Alcance y repos auditorados

| Repositorio | Ruta / URL | Estado auditado |
|---|---|---|
| Original (opción B) | `C:/Users/ARL/AppData/Local/hermes/cache/scratch/gymnebula` (commit 11758aa) | Código con vulnerabilidades deliberadas, tal como se entregó |
| Fork remediado (este informe) | `C:/Users/ARL/HERMES_LAUNCHPAD/gymnebula/v1` (rama `main`) | Remediaciación por hallazgos, un commit por grupo |
| URL del fork remoto | **https://github.com/MrARL-git/findeval-gymnebula** (rama `remediado`) | El `main` del fork conserva el original sin tocar; los commits de remediación están en la rama `remediado` |

Stack: Node.js 18+ · Express 4 · JWT (HS256) · mysql2 · ejs (solo diploma) · SPA estática (`web/`) · MariaDB/MySQL `gymnebula`.
Método: lectura línea a línea del código original (101 líneas de `server.js`, 12 de `config.js`, 89 de `web/app.js`, 40 de `setup.sql`, 16 de `package.json` + `index.html`; el fork remediado crece a 312/41/135/53/23), verificación con sintaxis `node --check` y **evidencia ejecutada** en copias desechables del original y del fork (curl + JWT forjados). Los comandos de explotación de este informe se ejecutaron de verdad en laboratorio; ninguno se lanzó fuera del equipo propio.

---

## 2. Resumen de hallazgos

Severidad en escala CVSS-v3.1 aproximada (0–10; el vector entre paréntesis). **Estado**: CORREGIDO (commit)|ACEPTADO|REMEDIACIÓN PARCIAL.

| ID | Hallazgo | Severidad | Estado | Commit |
|---|---|---|---|---|
| **H-01** | F1 — La API no arranca: `config.js` línea 1 `<?php` es un SyntaxError en `require()`. | 9.8 `AV:N/AC:L/PR:N/UI:N/S:U/A:H` (funcional) | CORREGIDO | `6ffe1e9` |
| **H-02** | F2 — `JWT_SECRET` hardcodeado en el repo: firma de tokens suplantable + secretos fuera de política. | 9.8 | CORREGIDO | `2dd0421` |
| **H-03** | F3 — `/api/registro` acepta `role` del body → auto-alta como admin (escalada). | 9.8 | CORREGIDO | `66ce4e2` |
| **H-04** | F4 — IDOR en `/api/reservas/:id` (ve cualquier reserva, con email del socio). | 7.1 | CORREGIDO | `778c311` |
| **H-05** | F5 — Diploma: XSS reflejado sin auth **+ SSTI en el texto interpolado en la plantilla EJS (→ RCE)**. | 9.8 | CORREGIDO | `d7500ca` |
| **H-06** | F6 — CORS `*` con `Allow-Credentials: true` (combinación inválida; origen cruzado innecesario). | 3.7 | CORREGIDO | `8a3c2e0` |
| **H-07** | F7 — `err.stack` al cliente; handler de errores colocado ANTES de las rutas (nunca alcanzado) y `jwt.verify` sin capturar → 500. | 5.3 / 3.7 | CORREGIDO | `da1c326` |
| **H-08** | F8 — Contraseñas MD5 sin salt + comparación `!==`. | 6.4 | CORREGIDO | `13ecf4c` |
| **H-09** | F9 — Login sin límite de intentos (fuerza bruta libre). | 5.3 | CORREGIDO | `200d872` |
| **H-10** | F10 — `/api/reservar`: sin validar clase ni aforo, duplicados sin límite, `plazas_libres` nunca decrece; crash con `clase_id` invalido. | 6.5 | CORREGIDO | `9a731b7` |
| **H-11** | **NUEVO** — Handlers `async` de Express 4 sin captura: todo error de BD tumba el proceso (DoS con 1 petición); peticiones colgadas. | 6.5 | CORREGIDO | `d850c27` |
| **H-12** | F12 — Dependencias con CVEs y sin lockfile (`express 4.17.1`, `jsonwebtoken 8.5.1`, `ejs 3.1.6`, `mysql2 2.3.3`, `cookie-parser` muerta). | 5.5 | CORREGIDO | `540590a` |
| **H-13** | F13 — Front con `http://localhost:3000` + `innerHTML` con datos crudos + token en localStorage sin mitigaciones. | 5.4 | CORREGIDO (localStorage: riesgo documentado) | `7e3be0a` |
| **H-14** | F14 — Semillas con MD5 de claves triviales (`123456`) y `plazas_libres` incoherentes con las reservas. | 5.0 (lab) | CORREGIDO | `13ecf4c` + `9a731b7` |
| R-01 | F11 — `/api/admin/ingresos` con métricas fijas (demo), tras asegurar role. | — | **ACEPTADO** (documentado) | — |
| R-02 | Enumeración de emails por el 409 de `/api/registro`. | 3.1 | ACEPTADO | — |
| R-03 | `/api/registro` sin política mínima de contraseña ni captcha/rate propio. | 3.5 | ACEPTADO (lab) | — |
| R-04 | JWT sin revocación/rotación (logout solo borra el token del navegador). | 3.1 | ACEPTADO (documentado) | — |

---

## 3. Hallazgos en detalle

> Convención: "Original" = `gymnebula (scratch, commit 11758aa)`; "Remediado" = `v1`. Los números de línea corresponden al fichero del estado descrito.

### H-01 — La API no arranca en absoluto (F1, crítico funcional)

- **Fuente**: repositorio/paquete del código; **sumidero**: el arrancador `node server.js` (módulo CommonJS).
- **Evidencia**: `api/config.js` línea 1: la primera instrucción del módulo es la cadena `<?php`. `node --check config.js` (original):
  ```text
  api\config.js:1
  <?php
  ^
  SyntaxError: Unexpected token '<'
  ```
  `require('./config')` en `server.js:9` lanza ese SyntaxError en CUALQUIER instalación: el servicio nunca llega a ligar el puerto.
- **Explotación** (sin BD bastó para el arranque):
  ```bash
  node api/server.js
  #    at Module._compile ...SyntaxError: Unexpected token '<'
  ```
- **Severidad**: crítico funcional — 100% de la funcionalidad inaccesible (indisponibilidad total por defecto).
- **Corrección** (commit `6ffe1e9`): fuera la línea PHP (`api/config.js`); además `PUERTO` pasa a `process.env.GYM_PORT` (base para la suite de tests) y `HOST` configurable para atar el servicio a loopback.
- **Verificación**: `node --check api/config.js` OK; `npm run check`; la app demo arrancó y `/api/salud` respondió `{"ok":true,"servicio":"gymnebula-api"}`. Test de arranque en `api/tests/integracion.test.mjs` ("arranque: /api/salud responde 200 en el puerto libre").

### H-02 — `JWT_SECRET` hardcodeado y suplantación de identidad (F2, crítico)

- **Fuente**: fichero de configuración versionado; **sumidero**: `jwt.sign`/`jwt.verify` (`server.js:35`, `server.js:61` originales).
- **Evidencia**: `api/config.js:4` → `JWT_SECRET: 'gyb-2026-jwt-secret-951'`. Cualquiera con acceso al repo (pública o fuga) firma tokens con el rol que quiera. **Evidencia ejecutada** (copias desechable del original, BD no necesaria):
  ```bash
  TOKEN=$(node -e "require('jsonwebtoken').sign({sub:999,email:'atacante@lab.local',role:'admin'},'gyb-2026-jwt-secret-951')")
  curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/admin/ingresos
  # {"mes":"noviembre","cuotas":18450,"reservasPremium":214}      ← 200 con role 'admin' forjado
  ```
  La misma técnica permitió el DoS de H-11 (token forjado → `/api/reservar` → crash). Además la contraseña de BD `GymNeb2026!` vivía en el mismo fichero.
- **Severidad**: 9.8 — suplantación total de cualquier usuario (incl. admin) con un secreto constante y público.
- **Corrección** (`2dd0421`): `config.js` fail-closed (`envObligatoria('GYM_JWT_SECRET')`, `GYM_DB_PASSWORD`), `api/.env.example`, `.gitignore` con `.env`; el unit de systemd carga un `.env` 0600 generado por instalación (`deploy/prov_gymnebula.sh` con `openssl rand -base64 48`).
- **Verificación**: token firmado con el secreto antiguo contra la API remediada → **401** (ejecutado: `HTTP/1.1 401`); test unitario de `auth` con firma ajena/rol raro (16 unitarios, todos en verde).

### H-03 — Escalada de privilegios en el registro (F3, crítico)

- **Fuente**: body JSON de `POST /api/registro`; **sumidero**: `INSERT INTO usuarios ...` y luego el JWT de login.
- **Evidencia**: `server.js:46-52` (original): `const { email, password, nombre, role } = req.body...; const rolFinal = role || 'cliente'`. `POST /api/registro` con `{"role":"admin"}` crea un usuario admin; el login emite JWT `role:'admin'`, que desbloquea `/api/admin/ingresos` (95: `req.user.role !== 'admin'`).
- **Explotación**:
  ```bash
  curl -X POST http://localhost:3000/api/registro -H 'Content-Type: application/json' \
       -d '{"email":"yo@lab.local","password":"x","role":"admin"}'
  # login => payload {"role":"admin"} => /api/admin/ingresos 200
  ```
- **Severidad**: 9.8 — sin autenticación previa se obtienen privilegios de administrador.
- **Corrección** (`66ce4e2`): lista blanca `ROLES_PUBLICOS = ['cliente']`; el rol del alta pública es siempre `cliente` salvo coincidencia con la lista; extracción del rol a la función pura `rolElegible()` auditada por test.
- **Verificación**: test "F3/H-03: pedir role=admin en el alta NO da admin (403 en métricas internas)" (unitario de la función `rolElegible('admin')==='cliente'` + integración con control positivo para el admin real → 200).

### H-04 — IDOR: cualquier socio lee reservas ajenas (con email) (F4, alto)

- **Fuente**: parámetro de ruta `/api/reservas/:id` desde un usuario autenticado; **sumidero**: respuesta JSON con PII (`u.email`).
- **Evidencia**: `server.js:77-85` (original): `WHERE r.id = ?` **sin el dueño**. El id es secuencial (`AUTO_INCREMENT`).
- **Explotación** (dos usuarios legítimos A y B):
  ```bash
  curl -H "Authorization: Bearer $TOKEN_DE_B" http://localhost:3000/api/reservas/1
  # {"id":1,"clase_id":1,"nombre":"Spinning","horario":"Lu/Mi 18:00-19:00","usuario_id":1,"email":"lucia@demo.cloud"}
  ```
  (demostrable tras sembrar la BD; la lectura de los ids es trivial por enumeración 1,2,3…)
- **Severidad**: 7.1 — lectura de datos personales de terceros controlada 100% por el atacante (través de cuentas propias).
- **Corrección** (`778c311`): la propiedad entra en la consulta (`AND r.usuario_id = req.user.sub`); id no entero → 404; reserva ajena e inexistente devuelven el mismo 404 (sin oráculo de existencia).
- **Verificación**: integración "F4/H-04: IDOR bloqueado — la reserva de otro socio responde 404 al ajeno" (ajena 404, propia 200).

### H-05 — XSS reflejado + inyección de plantilla (SSTI→RCE) en `/api/diploma` (F5, crítico)

- **Fuente**: `req.query.texto` sin autenticación; **sumidero**: `ejs.render(plantilla)` con el texto CONCATENADO a la plantilla (`server.js:88-92` original) → HTML del navegador (XSS) y **motor EJS** (SSTI).
- **Evidencia (ejecutada sobre copia del original, solo con H-01 arreglado):
  ```bash
  curl "http://localhost:3000/api/diploma?texto=<%25%3D%207%2A7%20%25%3E"
  # <h2>Diploma 49</h2>...                                     ← el motor EVALUÓ el código
  curl "http://localhost:3000/api/diploma?texto=<script>alert(1)</script>"   # (URL-encoded)
  # <h2>Diploma <script>alert(1)</script></h2>...              ← marcado sin escapar
  ```
  RCE posible vía `<%= process.mainModule.require('child_process').execSync('id').toString() %>` (solo demostrable en laboratorio; quien controla la plantilla controla el proceso Node — se decidió NO ejecutar RCE real en la demo por prudencia; la evaluación de `<% %>` sí quedó probada en vivo con `7*7`→`49`), combinable con H-13 para robar el token de la SPA.
- **Severidad**: 9.8 (SSTI/RCE sin autenticación); el XSS solo sería 6.1.
- **Corrección** (`d7500ca`): plantilla CONSTANTE `<h2>Diploma: <%= texto %>` con el texto como **local** (auto-escapado por EJS); el texto ya no forma parte del código de la plantilla (fuera SSTI) ni llega sin escapar (fuera XSS); límite de 300 caracteres; cabeceras base en toda la API (CSP `default-src 'none'; frame-ancestors 'none'`, `nosniff`, `X-Frame-Options: DENY`, `no-referrer`, `no-store`).
- **Verificación**: unitaria de `renderDiploma('<%= 7*7 %>')` (no ejecuta, muestra escapado: integración ejecutada `&lt;%= 7*7 %&gt;`), `('<script>…')` → `&lt;script&gt;`, y pruebas HTTP en vivo contra el remedio (salud 200 + cabeceras de seguridad presentes).

### H-06 — CORS incoherente e innecesario (F6, bajo/medio)

- **Fuente**: middleware manual de CORS (`server.js:14-22` original); **sumidero**: cabeceras `Access-Control-*` de TODAS las respuestas.
- **Evidencia (ejecutada)**: `curl -i http://localhost:3000/api/salud` →
  `Access-Control-Allow-Origin: *` **con** `Access-Control-Allow-Credentials: true`.
  La pareja `*`+credenciales es INVÁLIDA (los navegadores la descartan), así que el efecto real era: peticiones cruzadas NO credenciadas permitidas desde cualquier origen (prospección de la API) y una cabecera que no funcionaría en ningún flujo credenciado.
- **Explotación**: `curl -H "Origin: https://malicioso.example" -i http://localhost:3000/api/salud` muestra el eco global.
- **Severidad**: 3.7 — configuración errónea con impacto real limitado por la invalidación del navegador y por autenticarse con cabecera, no cookies.
- **Corrección** (`8a3c2e0`): middleware eliminado; SPA y API son same-origin (nginx); el front pasa a API base relativa en `7e3be0a`.
- **Verificación**: en el remedio NO existe ninguna cabecera `Access-Control-*` (`curl -i` ejecutado en la verificación del smoke); el SPA funciona same-origin (proxy nginx `deploy/nginx-gymnebula.conf`).

### H-07 — Pila de errores e información interna al cliente; token inválido = 500 (F7, medio-bajo)

- **Fuente**: errores de parseo/verificación de JWT; **sumidero**: respuestas de error.
- **Evidencia (ejecutada, original)**:
  ```bash
  curl -X POST http://localhost:3000/api/login -H 'Content-Type: application/json' -d '{bad'
  # {"error":"Expected property name ...","pila":"SyntaxError ... at JSON.parse ... body-parser\\lib\\types\\json.js:89"}
  curl -i -H "Authorization: Bearer basura" http://localhost:3000/api/admin/ingresos   # HTTP/1.1 500, text/html (pila en el body)
  ```
  Además el handler con `pila` estaba registrado ANTES de las rutas (`server.js:26-29`): en Express 4 casi nunca se alcanzaba; los fallos de las rutas iban al handler por defecto de Express (HTML con pila en dev).
- **Explotación**: cualquier error (token malformado, JSON roto) entrega rutas internas, módulos y versión del framework — reconstrucción del backend para el atacante.
- **Severidad**: 5.3 (500 sistemático) / 3.7 (fuga de pilas).
- **Corrección** (`da1c326`): handler de errores AL FINAL con mensajes seguros (`err.stack` NUNCA sale), JSON malformado reetiquetado a 400 `Solicitud JSON inválida`, 404 JSON para rutas desconocidas, `jwt.verify` en try/catch con algoritmo fijado HS256 → 401.
- **Verificación**: ejecutado sobre el remedio: `{bad` → `{"error":"Solicitud JSON inválida"}` sin pila; token basura → 401; test de integración sin `pila` ni `at ` en el cuerpo.

### H-08 — Contraseñas con MD5 sin salt y comparación no constante (F8, medio-alto)

- **Fuente**: filas de `usuarios.password` (y del flujo registro/login); **sumidero**: crackeo offline tras un volcado de BD.
- **Evidencia**: `server.js:40` original: `crypto.createHash('md5')...` y `setup.sql:29-32` con `MD5('123456')/MD5('Gest2026')`. MD5 sin salt es precalculable (rainbow tables) y las semillas usaban claves de 6 caracteres.
- **Explotación**: con un volcado `SELECT email, password FROM gymnebula.usuarios` y `hashcat -m 0` se recuperan claves en segundos/mínutos.
- **Severidad**: 6.4 — requiere volcado previo, pero la fuga de credenciales es completa y reutilizable en otros sistemas.
- **Corrección** (`13ecf4c`): scrypt N=16384 r=8 p=1 salt 16 bytes, 64 bytes de clave, formato `scrypt$16384$8$1$<saltB64>$<hashB64>` (estilo werkzeug); verificación con `timingSafeEqual`; migración transparente de filas MD5 en el primer login; columna a `VARCHAR(255)`.
- **Verificación**: unitarios de `hashContraseña/verificarContraseña` (formato, salts únicos, rechazo de MD5 y de filas malformadas); las semillas nuevas pasan el login demo (documentado en `api/README.md`).

### H-09 — Fuerza bruta gratis en el login (F9, medio)

- **Fuente/IP: `POST /api/login`; **sumidero**: contraseñas probadas indefinidamente.
- **Evidencia**: `server.js:56-64` original sin ningún límite (y las semillas eran triviales, ver H-14).
- **Explotación (remediado)**: `for i in $(seq 1 6); do curl -s -X POST http://localhost:3000/api/login -d '{"email":"alguien@lab.local","password":"x"}'; done` → intentos 1-5: 401; intento 6: **429** `Demasiados intentos…` (así queda; en el original eran 200/401 indefinidos).
- **Severidad**: 5.3 — ataque online sin coste ni alarma.
- **Corrección** (`200d872`): 5 fallos por IP en ventana de 60 s (contador en memoria, solo los fallos suman); **compromiso documentado**: por-instancia; multi-instancia exigiría almacén compartido (Redis). El despliegue entregado es una instancia única en loopback.
- **Verificación**: unitario (maxFallos → 429, por debajo pasa, aislamiento por IP) + integración (los 5 primeros 401, la 6ª 429).

### H-10 — Reservas sin aforo, duplicadas y con clase fantasma; seed incoherente (F10, medio-alto)

- **Fuente**: `POST /api/reservar` autenticado; **sumidero**: filas de `reservas` y columna `clases.plazas_libres`.
- **Evidencia**: `server.js:71-75` original: `INSERT INTO reservas ...` directo. Consecuencias: (a) clase inexistente o `clase_id` inválido deriva en error de BD (crash, ver H-11); (b) aforo ignorado: se puede reservar 10 000 veces la misma clase; (c) `plazas_libres` NUNCA decrece (el front muestra un valor que miente); (d) además las propias semillas eran incoherentes: Spinning `aforo 18 / plazas 6` con solo 2 reservas sembradas (18−2=16 ≠ 6).
- **Explotación (con BD sembrada)**: repetir 20 veces `curl -X POST http://localhost:3000/api/reservar -H "Authorization: Bearer $TOKEN" -d '{"clase_id":3}'` → 20 reservas sobre Crossfit con solo 2 plazas y `plazas_libres` pegado en 2.
- **Severidad**: 6.5 — integridad del negocio al 100% (aforo nulo) + disponibilidad (crash de H-11).
- **Corrección** (`9a731b7`): transacción con `SELECT ... FOR UPDATE`, 404 si la clase no existe, 409 si el socio ya la reservó (más índice `UNIQUE (usuario_id, clase_id)` en `setup.sql`), decremento condicional `UPDATE clases SET plazas_libres = plazas_libres - 1 WHERE id = ? AND plazas_libres > 0` con `affectedRows==0 ⇒ 409 lleno` (no hay plazas negativas), commit único, y `UPDATE` final en `setup.sql` que recalcula `plazas_libres` desde las reservas sembradas.
- **Verificación**: integración "aforo respetado, plazas decrece, duplicado 409 y sin plazas 409" (2→1→0, 409s) + "clase inexistente 404 / no numérica 400".

### H-11 — NUEVO: rechazos async sin manejar → el proceso MUERE con una petición (hallazgo propio, medio-alto)

- **Fuente**: cualquier error de BD (BD caída, credenciales, `NaN` en INSERT, email duplicado en carrera); **sumidero**: el proceso Node entero.
- **Evidencia**: Express 4 no enruta rechazos de handlers `async`. Los 5 endpoints con DB del original eran `async (req,res)`. **Evidencia ejecutada (original, BD no disponible)**:
  ```bash
  curl -X POST http://localhost:3000/api/reservar -H "Authorization: Bearer <token forjado H-02>" -d '{}'
  # estado=000 (sin respuesta) y el proceso muere:
  # Error: Access denied ...  at PromisePool.query (...mysql2\\promise.js:341) at ... server.js:73
  # → UnhandledPromiseRejection ⇒ Node >=15 aborta el proceso
  curl http://localhost:3000/api/salud   # sin respuesta: PROCESO MUERTO
  ```
  Con systemd se reiniciaría, pero un atacante con una petición (o con la carrera de emails en `registro`) cuelga la API en bucle.
- **Severidad**: 6.5 (`AV:N/AC:L/PR:L/UI:N/S:U/A:H`).
- **Corrección** (`d850c27`): envoltorio `asyncH` en TODAS las rutas async (registro, login, clases, reservas/:id y el envoltorio de reservar); rechazo → `next(err)` → handler final → 500 JSON seguro; red adicional `process.on('unhandledRejection')` que registra sin tumbar.
- **Verificación**: ejecutado en el remedio: `POST /api/reservar -d '{}'` (BD caída) → **400** de validación (ni llega a BD) y `salud` sigue en 200; con cuerpo numérico y BD caída → 500 JSON y el proceso sigue vivo. El test unitario de `limitador` y la suite entera corren sobre ese mismo código sin rechazos sin manejar.

### H-12 — Dependencias con CVEs, sin lockfile y con dependencia muerta (F12, medio)

- **Fuente**: `package.json` original (`express 4.17.1`, `jsonwebtoken 8.5.1`, `ejs 3.1.6`, `mysql2 2.3.3`, `cookie-parser 1.4.6`); **sumidero**: npm registry / transitive deps.
- **Evidencia/citas**: ejs **3.1.6**: CVE-2022-29078 (SSTI→RCE vía `outputFunctionName`, corregido en 3.1.7) — nota: nuestro bug de SSTI (H-05) era de código, independiente de ese CVE; jsonwebtoken ≤ 8.5.1: advisories GHSA-8cf7-32gw-wr33 y GHSA-hjrf-2m68-5959 (Moderate, corregidos en 9.0.0; el CVE-2022-23529 se RETIRÓ en enero de 2023 — citar el CVE retirado como real sería un error); express 4.17.1 arrastra CVE-2024-43796 (XSS en `response.redirect()`, corregido 4.20.0; *no alcanzable con este código*: la app no llama `redirect()`); body-parser CVE-2024-45590 (DoS; no alcanzable: solo usamos `express.json`, no urlencoded); mysql2 <3.9.4: CVE-2024-21508 (RCE vía `readCodeFor` con `supportBigNumbers/bigNumberStrings`; no alcanzable con estas opciones, pero la versión quedaba fuera de toda política).
- **Explotación**: `npm audit` del lockfile antiguo es la demo estándar de la cátedra (en la VM: `npm audit` tras `npm ci`; la tabla de arriba es la revisión estática).
- **Severidad**: 5.5 — política de patching; en varios casos NO alcanzable con este código (documentado para no inflar).
- **Corrección** (`540590a`): `express ^4.21.2` (instalada 4.22.3), `jsonwebtoken ^9.0.2` (9.0.3), `ejs ^3.1.10` (3.1.10), `mysql2 ^3.11.5` (3.27.0), `engines: node >=18`, script `check`/tests y **lockfile commiteado** (`package-lock.json`, base de `npm ci`); fuera `cookie-parser` (muerta: nunca se requería).
- **Verificación**: `npm ls --depth=0` ejecutado tras el cambio (versiones exactas arriba); `npm ci` es el paso 6 de `deploy/prov_gymnebula.sh`.

### H-13 — Front: origen cruzado, HTML crudo y token en localStorage sin mitigaciones (F13, medio)

- **Fuente**: `web/app.js:2` (`http://localhost:3000`) y `web/app.js:51-53` (`tr.innerHTML = '<td>' + c.nombre + ...`); **sumidero**: DOM de la SPA.
- **Evidencia**: la base absoluta forzaba el CORS cruzado (se amarraba al H-06) y el render con `innerHTML` montaba el `nombre/horario` de la BD como HTML: un dato malicioso en BD (`<img src=x onerror=...>`, insertado por un socio en su nombre de registro) era **XSS almacenado** en la sesión de cualquier otro socio → robo del token de `localStorage` (H-14: sin revocación).
- **Explotación**: alta con `nombre='</td><td><img src=x onerror=alert(1)>'`; el siguiente visitante del catálogo ejecuta el script con el token suyo a mano.
- **Severidad**: 5.4 — requiere precondition (dato en BD u otro XSS), pero la víctima pierde su sesión.
- **Corrección** (`7e3be0a`): API base relativa (`const API = window.API_URL || ''`), tabla construida con `createElement/textContent` (nada crudo en `innerHTML`; `esc()` disponible y documentada como única vía para datos→HTML), `onclick` inline migrados a `addEventListener`, CSP meta (`default-src 'self'; script-src 'self'; ...`) y logout real. **Token sigue en localStorage por paridad con el original: riesgo documentado** (en `api/README.md`, en este informe y en comentarios del código); la migración a cookie HttpOnly+SameSite queda como trabajo pendiente de producción.
- **Verificación**: revisión estática (no hay interpolación HTML cruda en `web/app.js`); `node --check web/app.js`; en la suite no hay e2e de navegador (ver "qué NO cubre").

### H-14 — Semillas: MD5 de claves triviales y conteos imposibles (F14, medio — solo laboratorio)

- **Fuente**: `setup.sql:29-32` (original); **sumidero**: BD de toda instalación nueva.
- **Evidencia**: claves demo `123456`/`Gest2026` en MD5 (crackeable al vuelo) + `plazas_libres` de las clases no cuadraban con las reservas sembradas (Spinning 18/6 con 2 reservas; 16≠6).
- **Explotación**: `SELECT * FROM usuarios;` → `MD5('123456')` = `e10adc3949ba59abbe56e057f20f883e` (tabla de hashes pública) → acceso a lucia/pablo con clave de 6 dígitos.
- **Severidad**: 5.0 (laboratorio; con estos usuarios demo también se demuestra H-08).
- **Corrección** (`13ecf4c` + `9a731b7`): semillas en scrypt con claves de laboratorio más fuertes (`Lab2026!Lucia / Lab2026!Marta (admin) / Lab2026!Pablo`, documentadas como material docente en `api/README.md`), `password VARCHAR(255)` y recálculo de `plazas_libres` al final de `setup.sql`.
- **Verificación**: los unitarios generan/verifican hashes del mismo formato que usa `setup.sql`; la provisión (`prov_gymnebula.sh`) siembra esas filas y el login demo queda documentado para verificarlo a mano en la VM.

### R-01 (F11, ACEPTADO) — métricas del admin son cifras fijas

`server.js` (remediado, `res.json({ mes:'noviembre', cuotas: 18450, ...})`) sigue devolviendo números de demostración: es una decisión de negocio (no había datos reales que calcular y el ejercicio se centra en el CONTROL de acceso, que ahora sí depende del JWT con rol real). Documentado aquí y en `api/README.md`. El intento del atacante con rol cliente → 403 (probado en integración, control positivo con admin real → 200).

### R-02..R-04 (ACEPTADOS, documentados)

- **R-02 enumeración de emails**: `/api/registro` responde 409 "Ese email ya está registrado": oráculo de registro. En un negocio real se mitigaría con respuesta temporal genérica o flujo de email; en el laboratorio se acepta (no expone PII).
- **R-03 política de contraseñas**: `/api/registro` no impone longitud mínima/captcha. Las semillas usan claves fuertes (H-14) y el rate-limit (H-09) contiene la fuerza bruta; para producción conviene `zxcvbn`/longitud mínima. Aceptado en laboratorio.
- **R-04 JWT sin revocación**: token de 24 h sin lista de revocados ni rotación de secretos; el logout del front solo borra el token local. Mitigado en parte por `no-store` y claves por instalación; pendiente para producción (cookie HttpOnly + expiración corta).

---

## 4. Falsos positivos descartados (con evidencia)

1. **SQL injection — descartado.** Todas las consultas del original ya usan placeholders `?` (`server.js:48,51,58,67,73,78-81`): los valores viajan como parámetros, no como SQL concatenado. Peticiones con comillas (`email = "' OR 1=1 --"`) dan credenciales inválidas (401), no lecturas arbitrarias. La única concatenación SQL era la del `:id`/clase_id vía **`Number()`** + mysql2, que pasa por parámetro igualmente.
2. **Prototype pollution (server-side) — descartado.** No hay merges recursivos ni `Object.assign` sobre objetos del usuario en el backend (no se usa ninguna librería de merge); `JSON.parse` no restaura `__proto__` en prototipos (crea propiedad propia), y `express.json` no expande claves anidadas; el único spread (`...cabecera()`) está en el front. No hay receptor de `role` tras H-03 (lista blanca cierra el hueco funcional donde un `__proto__` podría colar).
3. **CVE-2022-23529 (jsonwebtoken) — descartado como CVE real** (fue **retirado** el 27/01/2023 por la propia auth0/GHSA-27h2-hvpr-p74q por inviabilidad práctica); los motivos honestos de subir a ^9 son los advisories vivos GHSA-8cf7-32gw-wr33 y GHSA-hjrf-2m68-5959 (y su historia de validación de algoritmos). En cualquier caso H-02 remedia la raíz (secreto) y el remedio fija `algorithms: ['HS256']`.
4. **CVE-2024-45590 (body-parser DoS) y CVE-2024-21508 (mysql2 RCE)** — descartados como *alcanzables* en este código: el DoS requiere parser urlencoded (no se usa; `express.json` en `server.js`/remedio) y el RCE de mysql2 exige pasar `supportBigNumbers/bigNumberStrings` del usuario (no se hace). Se actualizó por política, no por explotabilidad demostrada.
5. **Comparación de hashes sin tiempo constante (MD5, original)** — no explotable en la práctica sin el volcado (que ya basta para crackear); con el remedio (scrypt + `timingSafeEqual`) el patrón desaparece. No se reporta como hallazgo aparte.
6. **`/api/clases` público** — acceso al catálogo sin auth es un requisito del negocio (sin PII); no es hallazgo. (Los datos sensibles —reservas con email— quedan tras auth + propiedad, H-04.)
7. **`X-Powered-By`** — se mantiene por defecto (sin `helmet`/`disable('x-powered-by')` por minimalismo del laboratorio): observación menor, no hallazgo (no revela secretos ni aumenta el riesgo demostrable; en producción se ocultaría).

---

## 5. Qué NO cubre la suite ni esta auditoría

- **Interfaz/navegador real**: los 29 tests son de API (fetch). El SPA lo he navegado a mano sobre la VM (login, catálogo de clases y métricas admin funcionando; el render DOM-safe y la CSP no rompen el front) — pero no hay suite e2e automatizada del DOM ni pruebas de imagen/estado en varios navegadores; el front (H-13) se verificó por revisión estática + esa navegación manual.
- **Concurrencia real**: el cierre de plazas se garantiza por transacción (`FOR UPDATE`) + índice UNIQUE; la suite es secuencia, sin estresado con N clientes simultáneos (la VM de despliegue permite un `wrk`/`ab` como siguiente paso).
- **TLS/HTTPS**: el vhost entregado es HTTP:80 (laboratorio). Producción exige terminación TLS (cert + redirect 443 + HSTS) — fuera del alcance de la práctica.
- **WAF/anti-abuso del registro**: no hay captcha, no hay rate en `/api/registro` ni detección de mass-registration (R-03); el ufw limita puertos, no abusos.
- **Rate-limit distribuido**: el contador live en memoria no cubre multi-instancia (documentado en H-09).
- **Revocación/rotación de JWT, cookies HttpOnly**: R-04/H-13 pendientes para producción.
- **Hardening de la BD**: el script crea un usuario dedicado, pero no toca `bind-address`, TLS de la BD, ni passwords de root (quedan del SO/instalador).
- **npm audit en la VM**: la revisión de CVEs es estática (H-12); el `npm audit` real se corre en la VM tras `npm ci` (paso del prov + README).
- **Pentest manual con datos de terceros**: no se atacaron sistemas ajenos; toda explotación se ejecutó en copias locales del laboratorio.

## 6. Arquitectura desplegada e infraestructura (evidencia en vivo)

> Todo lo que se cuenta aquí está verificado el mismo día de la defensa sobre la VM real; comandos y salidas en `deploy/evidencia_gymnebula_2026-12-17.txt`.

### 6.1 Qué hay desplegado y dónde

Una sola VM Ubuntu 24.04 (`gymnebula-app`, VirtualBox NAT 10.0.2.0/24). La opción B son dos capas y la BD; cada pieza en su sitio:

| Pieza | Dónde vive | Puerto | Por qué así |
|---|---|---|---|
| SPA estática | nginx, `root /opt/gymnebula/web` | :80 | es lo único que el usuario pide directo; el edge es nginx |
| API Node/Express | systemd `gymnebula-api`, usuario `gym-api` | 127.0.0.1:3000 | la API no debe verse desde fuera: solo nginx la alcanza, por loopback |
| MariaDB | `mariadb` del sistema | 127.0.0.1:3306 (`bind-address = 127.0.0.1`) | solo la toca la API; el root queda tras socket local |

En el anfitrión solo hay DOS mapeos de NAT y ambos atados a `127.0.0.1`: `gymweb` 18083→80 y `gymssh` 41236→22. Nada más queda publicado: el 3000 y el 3306 ni siquiera existen para el anfitrión, mucho menos para Internet.

### 6.2 Tabla de flujos (todo lo que no esté aquí está DENEGADO)

| Origen → Destino | Qué permite | Por qué |
|---|---|---|
| usuario → nginx :80 (vía pf 18083) | catálogo, SPA, `/api/*` públicas | es la app pública |
| nginx → 127.0.0.1:3000 | `proxy_pass` de `/api/` | patrón edge interno |
| API → 127.0.0.1:3306 | pool mysql2 | único consumidor de la BD |
| equipo de gestión → :22 | regla ufw `22/tcp → 10.0.2.2` + pf en loopback | administración solo desde la máquina de gestión |
| rest | — | UFW `default deny (incoming)`; no hay más reglas |

### 6.3 Administración y verificación adicional (req. 4 y 6)

El SSH solo entra desde la IP de gestión (10.0.2.2, el anfitrión) — no es "allow OpenSSH" del mundo. El panel de administración de GymNebula son los endpoints `/api/admin/*`, y su verificación extra es una capa DE MÁS sobre el login: el JWT debe llevar rol `admin` (`requireAdmin`), y ese rol nadie puede autoproclamárselo al registrarse (H-03: lista blanca; hoy quedó demostrado — un registro pidiendo `role=admin` persiste como `cliente` y su token recibe 403 en métricas). Encima del todo, el login que alimenta ese JWT está protegido con rate-limit por IP (5 fallos/60 s, H-09).

### 6.4 Sobre Docker (req. 9) — decisión justificada, no dogma

Aquí no lo uso. Para una aplicación con dos capas no necesito imágenes, registry ni capas de red extra, y el aislamiento que Docker aportaría lo doy por otra vía: systemd con `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, sin `/home` y con `RestrictAddressFamilies`, más UFW con denegación por defecto. Lo que SÍ probé en laboratorio (importante saberlo antes de defender): publicar puertos con Docker escribe reglas de iptables por encima del firewall de la máquina (bypass de la cadena `DOCKER` — un Redis con UFW cerrado contesta igual), porque los paquetes van a la cadena FORWARD del bridge y no al INPUT de la NIC. Sin Docker, la superficie publicada es exactamente la del NAT del anfitrión: dos puertos y nada más, sin sorpresas de cadenas intermedias.

### 6.5 Si una pieza cae (req. 10)

Soy monomáquina por diseño (opción de dificultad media): la unidad de fallo es la VM completa. Dentro, la degradación no es un todo-o-nada: si cae la API, systemd la relanza en 3 s (`Restart=on-failure`) y, mientras tanto, nginx resuelve pero el borde da 502; si cae MariaDB, la SPA sigue servida y el catálogo deja de responder con un error genérico (sin fugas de pila, H-07); si cae nginx, el servicio entero deja de ser accesible — y ahí entra la foto previa (`snapshot` "defensa") para recuperar el estado verificado en un minuto y estar operativo de nuevo en la demo.

### 6.6 Checklist de bastionado del edge (req. 8), medido hoy

| Punto del checklist | Resultado en la VM |
|---|---|
| información expuesta | `server_tokens off` — la cabecera `Server` no revela versión |
| índices | sin `autoindex`; `try_files … =404` — imposible listados de directorio |
| métodos | solo los definidos por la API; PUT/DELETE no existen → 404/405 JSON |
| timeouts | `proxy_connect_timeout 5s`, `proxy_read_timeout 15s`, `proxy_send_timeout 15s` — sin peticiones eternas al backend |
| cuerpo | `client_max_body_size 10k` — payloads absurdos mueren en el edge |
| cabeceras de seguridad | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, CSP `default-src 'self'…` (`always` en el servidor) |
| logs | access y error en `/var/log/nginx/` activos (revisables en la defensa) |

## 7. Cómo reproducir todo

```bash
# 1) sintaxis de TODOS los ficheros entregados
cd C:/Users/ARL/HERMES_LAUNCHPAD/gymnebula/v1/api
node --check server.js && node --check config.js
node --check tests/unitarios.test.mjs && node --check tests/integracion.test.mjs && node --check ../web/app.js

# 2) suite local (host de desarrollo SIN BD): 16 pass + 13 skip
npm install && npm test

# 3) suite COMPLETA en la VM (MariaDB sembrada + nginx): 29/29
cd /opt/gymnebula/api && sudo bash ../deploy/prov_gymnebula.sh   # siembra y arranca todo
npm test                                                         # integración contra la BD real
```

## 8. Commits del fork (rama `remediado`, publicada en GitHub)

| Commit | Contenido |
|---|---|
| `7b07b2e` | Recepción del código original sin remediar |
| `6ffe1e9` | F1/H-01 — arranque (fuera `<?php`) + puerto por entorno |
| `2dd0421` | F2/H-02 — JWT/BD fuera del repo, fail-closed, `.env.example` |
| `66ce4e2` | F3/H-03 — lista blanca de roles |
| `778c311` | F4/H-04 — IDOR cerrado |
| `d7500ca` | F5/H-05 — diploma seguro (XSS+SSTI) + cabeceras |
| `8a3c2e0` | F6/H-06 — fuera CORS |
| `da1c326` | F7/H-07 — errores seguros, 404 JSON, token→401 |
| `13ecf4c` | F8+F14/H-08/H-14 — scrypt + semillas migradas |
| `200d872` | F9/H-09 — rate-limit de login |
| `9a731b7` | F10/H-10 — reservas transaccionales con aforo |
| `d850c27` | H-11 — asyncH (hallazgo propio de la línea-a-línea) |
| `540590a` | F12/H-12 — dependencias + lockfile + engines |
| `7e3be0a` | F13/H-13 — front same-origin, render seguro, CSP |
| `03777a6` | Suite node:test (unitarios + integración) |
| `57f7655` | deploy: systemd + nginx + provisión idempotente |
| `048cc3a` | docs: URL real del fork en el informe |
| `6ebf24e` | docs: aclaro la rama publicada (`remediado`) |
| `7c47ed1` | bastionado edge (`server_tokens off`) + §6 infraestructura |
| *(este)* | informe.md + README remediado |

Identidad de todos los commits: `Rodriguez Alejandro <rodriguez.alejandro@lab.local>` (via `GIT_AUTHOR_*`/`GIT_COMMITTER_*`, sin `git -c`).
