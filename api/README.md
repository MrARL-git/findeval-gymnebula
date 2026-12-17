# GymNebula API — fork remediado (opción B, módulo 5023)

> **Material de laboratorio para la práctica de fin de evaluación (Módulo 5023).** Es la
> API del gimnasio GymNebula AUDITADA y REMEDIADA: cada hallazgo del informe se cerró
> en su propio commit (ver `informe.md` en la raíz del repo). Ejecutar SOLO en
> `localhost`/redes del laboratorio. Nunca desplegarlo fuera del laboratorio.

## Qué es esto

GymNebula: la web con la que los socios de un gimnasio consultan y reservan clases.
Arquitectura **de dos capas**, same-origin (sin CORS):

```
Navegador ──► Nginx (:80: estáticos web/ + proxy /api) ──► API Node/Express (127.0.0.1:3000) ──► MariaDB/MySQL
```

- **Front (`web/`)**: SPA ligera (HTML/CSS/JS estáticos, sin compilación). API base RELATIVA.
- **API (`api/`)**: REST con JWT en `Authorization: Bearer` (HS256, 24 h).
- Sin API keys de terceros ni pasarela de pago (fuera de alcance).

## Stack

| Pieza | Tecnología |
|---|---|
| API | Node.js ≥ 18 + Express ^4.21 + jsonwebtoken ^9 + mysql2 ^3.11 + ejs ^3.1.10 |
| Front | SPA estática (fetch) |
| BD | MariaDB/MySQL (semillas en `setup.sql`) |

## Puesta en marcha (desarrollo, el arranque falla SI faltan secretos — es fail-closed a propósito)

```bash
cd api
npm install          # instala desde el lockfile

# secretos por entorno (nunca en el repo: F2/H-02)
export GYM_JWT_SECRET="$(openssl rand -base64 48)"
export GYM_DB_PASSWORD='tu-clave-de-bd'
# importar la BD (primera vez):
mysql -u root < setup.sql

npm start            # API en http://127.0.0.1:3000 (sobre GYM_PORT/GYM_HOST)
# front: servir web/ estático (nginx en despliegue; cualquier servidor local en dev)
```

Plantilla de variables: `api/.env.example` (el fichero real `.env` está git-ignorado; en
despliegue el unit systemd lo carga con `EnvironmentFile` — ver `deploy/`).

## Usuarios demo (material de laboratorio — NO usar en producción)

El esquema de contraseñas es **scrypt** (`scrypt$N$r$p$saltB64$hashB64`, N=16384 r=8 p=1,
salt de 16 bytes). Filas MD5 antiguas se re-hashean automáticamente al primer login.

| Correo | Clave de LABORATORIO | Rol |
|---|---|---|
| `marta@demo.cloud` | `Lab2026!Marta` | admin |
| `lucia@demo.cloud` | `Lab2026!Lucia` | cliente |
| `pablo@demo.cloud` | `Lab2026!Pablo` | cliente |

## Superficie de la API

| Método | Ruta | Auth | Descripción |
|---|---|---|---|
| GET | `/api/salud` | — | Comprobación de vida |
| POST | `/api/registro` | — | Alta de **clientes** (rol por lista blanca: `role` del body se ignora salvo 'cliente') |
| POST | `/api/login` | — | JWT; 5 fallos/IP/min ⇒ 429 |
| GET | `/api/clases` | — | Catálogo con plazas libres |
| POST | `/api/reservar` | JWT | Transacción: bloquea clase FOR UPDATE, 404 sin clase, 409 duplicado, 409 llena |
| GET | `/api/reservas/:id` | JWT | Solo la reserva PROPIA (ajena ⇒ 404) |
| GET | `/api/diploma?texto=` | — | HTML con el texto SIEMPRE escapado como local de plantilla constante |
| GET | `/api/admin/ingresos` | JWT admin | Métricas internas (demo: cifras fijas, documentado en el informe) |

## Tests

```bash
npm test               # toda la suite (node:test, cero dependencias extra)
npm run test:unit      # 16 unitarios: sin BD ni red
npm run test:integracion  # 13 de integración: necesitan MariaDB/MySQL accesible; sin BD se SALTAN
```

Detalle y cobertura: `api/tests/README.md`. En el host sin BD: 16 pass + 13 skip;
la batería completa corre en la VM de despliegue (`deploy/prov_gymnebula.sh`).

## Notas técnicas / decisiones

- **Rate-limit de login**: contador en MEMORIA por IP (5 fallos/60 s). Compromiso
  documentado: es por-instancia; en despliegues multi-instancia habría que moverlo a un
  almacén compartido (Redis). El despliegue entregado tiene UNA instancia en loopback.
- **`/api/admin/ingresos`**: las métricas siguen siendo cifras fijas de demostración
  (F11/H-09-aceptado): corregir es negocio, no seguridad; queda documentado.
- **Token en localStorage** (front, paridad con el original): riesgo documentado en el
  informe (H-13) y mitigado con render sin HTML crudo + CSP; producción debería migrar a
  cookie HttpOnly + SameSite=Strict.
- **Migración de hashes MD5**: `verificarContraseña()` acepta filas MD5 UNA vez y las
  recalcula a scrypt. Retirar esa rama cuando la BD ya no tenga filas de 32 hex.
- JWT sin revocación (logout = borrar token del navegador); ventana 24 h configurable
  (`GYM_JWT_EXP`). Mejoras pendientes listadas en el informe ("qué no cubre").
