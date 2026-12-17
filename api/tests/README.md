# Tests de la API GymNebula — cómo correrlos

Framework **node:test** (integrado en Node ≥ 18): **cero dependencias extra**, solo las
del `package.json`. Se ejecutan desde `api/`:

```bash
npm install             # una sola vez
npm test                # TODA la suite (unitarios + integración)
npm run test:unit       # solo unitarios: no toca ni BD ni red
npm run test:integracion  # solo integración (necesita MySQL/MariaDB)
# cada fichero también se puede verificar con: node --check tests/<fichero>.mjs
```

## Qué cubre cada fichero

| Fichero | Requiere BD | Qué demuestra |
|---|---|---|
| `unitarios.test.mjs` | **No** | scrypt hash/verify (formato, salts únicos, rechazo de MD5), lista blanca de roles (`rolElegible`), escape de `<script>`/SSTI en `renderDiploma`, `auth` JWT (401 sin token/malformado/firma ajena/rol raro, ok con HS256), limitador (5 fallos ⇒ 429, aislamiento por IP) |
| `integracion.test.mjs` | **Sí** | arranque real en puerto libre, registro/login, duplicados, intento de `role=admin` bloqueado (403), IDOR cerrado (reserva ajena ⇒ 404), diploma XSS/SSTI escapado + cabeceras, aforo con transacción (plazas decrecen, 409 llena, 409 duplicado, 404 sin clase), JSON malformado sin pila, 404 JSON, rate-limit 429 en el 6º intento |

## La BD no está disponible: skip, no fallo

Los tests de integración **sondean la BD con `SELECT 1`** antes de nada:

- Si MariaDB/MySQL no responde (o se exporta `GYM_SKIP_DB=1`), TODOS los tests de
  integración se marcan `skip` con el motivo y la suite termina verde: así el entorno
  de desarrollo sin BD no rompe el CI.
- La batería COMPLETA (con BD) corre en la **VM de despliegue**:
  `deploy/prov_gymnebula.sh` deja MariaDB + usuario + semillas de `setup.sql` listas,
  y allí se lanza `cd /opt/gymnebula/api && npm test` como verificación final.

Variables útiles (opcional): `GYM_DB_HOST`, `GYM_DB_USER`, `GYM_DB_PASSWORD`,
`GYM_DB_NAME`, `GYM_SKIP_DB=1`. El JWT de prueba se fija por defecto con
`GYM_JWT_SECRET` de laboratorio si no se exporta uno.

## Datos de prueba y limpieza

- Correos del tipo `test-*@lab.local` y clases `TEST-AFORO-*` se crean por la propia
  suite (el admin, directo por SQL con `hashContraseña`).
- Al terminar (`after`) se borran de la BD: la suite es **idempotente** y limpia
  restos de corridas anteriores al arrancar.
- El rate-limit test corre **al final** y resetea el contador (`resetearLimitadorLogin`)
  porque todos los tests salen de la misma IP local.

## Qué NO cubre esta suite

UI/navegador real, concurrencia simultánea real (los tests son secuenciales; el
cierre de plazas concurrente se garantiza por transacción/índice, no se estresa aquí),
TLS de nginx, WAF, y `npm audit` (se recomienda correrlo en la VM tras `npm ci`).
