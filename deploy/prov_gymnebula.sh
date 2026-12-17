#!/usr/bin/env bash
#
# prov_gymnebula.sh — provisión IDEMPOTENTE de GymNebula (opción B, módulo 5023)
# Objetivo: Ubuntu 24.04 (VM de despliegue del laboratorio).
#
#   cd <repo>/deploy && sudo bash prov_gymnebula.sh
#
# Qué hace (cada paso seguro de repetir):
#   1. apt: nodejs + npm (repo de Ubuntu), mariadb-server, nginx, ufw, openssl, rsync
#   2. usuario/gupo dedicado del servicio: gym-api (sin login)
#   3. código a /opt/gymnebula (api/ + web/), SECRETS FUERA DEL REPO en .env 0600
#      (genera GYM_JWT_SECRET y contraseña de BD SOLO la primera vez; en re-runs
#      reutiliza los existentes para no invalidar credenciales)
#   4. MariaDB: base gymnebula + usuario @localhost con la contraseña del .env;
#      siembra setup.sql UNA vez (si la tabla usuarios está vacía/no existe)
#   5. dependencias del API: npm ci (lockfile) o npm install --omit=dev
#   6. systemd: unit gymnebula-api.service (loopback 127.0.0.1:3000, usuario gym-api)
#   7. nginx: vhost :80 con el SPA + proxy /api (desactiva el sitio default)
#   8. ufw: negado por defecto, permitido 80/tcp y SSH activo si aplica
#   9. verificación: /api/salud + / y batería de tests (unitarios siempre;
#      integración contra la BD real de la VM)
#
set -euo pipefail

APP_DIR="/opt/gymnebula"
APP_USER="gym-api"
DB_USER="gymnebula"
DB_NAME="gymnebula"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

log()  { printf '\n\033[1;35m[gymnebula]\033[0m %s\n' "$*"; }

# ---------------------------------------------------------------- 0. requisitos
if [[ ${EUID} -ne 0 ]]; then
  echo "Ejecutar como root (sudo bash prov_gymnebula.sh)" >&2
  exit 1
fi
for dep in apt-get systemctl; do
  command -v "${dep}" >/dev/null 2>&1 || { echo "Falta ${dep}" >&2; exit 1; }
done

# -------------------------------------------------------------------- 1. apt
log "apt: nodejs npm mariadb-server mariadb-client nginx ufw openssl rsync (idempotente)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq nodejs npm mariadb-server mariadb-client nginx ufw openssl rsync

# --------------------------------------------------------- 2. usuario del servicio
if ! id -u "${APP_USER}" >/dev/null 2>&1; then
  log "creando usuario del servicio ${APP_USER}"
  useradd --system --shell /usr/sbin/nologin --home-dir "${APP_DIR}" "${APP_USER}"
else
  log "usuario ${APP_USER} ya existe"
fi

# ------------------------------------------------------------------ 3. código
log "copiando código del repo a ${APP_DIR} (api/ y web/)"
install -d -m 0755 "${APP_DIR}"
rsync -a --delete "${REPO_ROOT}/api/" "${APP_DIR}/api/" \
  --exclude node_modules --exclude .env --exclude .env.example
rsync -a --delete "${REPO_ROOT}/web/" "${APP_DIR}/web/"

# ---------------------------------------------- 4. secretos en .env (0600) fuera del repo
ENV_FILE="${APP_DIR}/api/.env"
if [[ -f ${ENV_FILE} ]]; then
  log ".env existente: se conservan los secretos generados"
  # shellcheck disable=SC1090
  set -a; . "${ENV_FILE}"; set +a
fi
JWT_SECRET="${GYM_JWT_SECRET:-}"
DB_PASSWORD="${GYM_DB_PASSWORD:-}"
if [[ -z ${JWT_SECRET} ]]; then
  JWT_SECRET="$(openssl rand -base64 48 | tr -d '\n')"
  log "generado nuevo GYM_JWT_SECRET"
fi
if [[ -z ${DB_PASSWORD} ]]; then
  DB_PASSWORD="$(openssl rand -base64 24 | tr -d '\n')"
  log "generado nuevo GYM_DB_PASSWORD"
fi
umask 077
cat > "${ENV_FILE}" <<EOF
# Secretos de ESTA instalación (F2/H-02: fuera del repo). Permisos 0600.
GYM_JWT_SECRET=${JWT_SECRET}
GYM_JWT_EXP=24h
GYM_DB_HOST=127.0.0.1
GYM_DB_USER=${DB_USER}
GYM_DB_PASSWORD=${DB_PASSWORD}
GYM_DB_NAME=${DB_NAME}
GYM_PORT=3000
GYM_HOST=127.0.0.1
EOF
chown "${APP_USER}:${APP_USER}" "${ENV_FILE}"
chmod 0600 "${ENV_FILE}"

# ----------------------------------------------------------------- 5. MariaDB
log "MariaDB: base y usuario (idempotente)"
systemctl enable --now mariadb
for _i in $(seq 1 30); do
  mariadb -e 'SELECT 1' >/dev/null 2>&1 && break
  sleep 1
done
mariadb --batch <<SQL
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASSWORD}';
ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASSWORD}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
SQL

# semillas SOLO si la tabla usuarios no existe o está vacía (idempotente);
# setup.sql es CREATE TABLE IF NOT EXISTS + INSERT, no re-segmenta sobre datos
N_USUARIOS="$(mariadb --skip-column-names -N -e "SELECT COUNT(*) FROM \`${DB_NAME}\`.usuarios" 2>/dev/null || echo 0)"
if [[ ${N_USUARIOS} -eq 0 ]]; then
  log "sembrando setup.sql (BD sin usuarios)"
  mariadb < "${APP_DIR}/api/setup.sql"
else
  log "BD ya sembrada (${N_USUARIOS} usuarios): no se toca setup.sql"
fi

# --------------------------------------------------------- 6. dependencias npm
log "npm: dependencias de producción en ${APP_DIR}/api"
(
  cd "${APP_DIR}/api"
  if [[ -f package-lock.json ]]; then
    npm ci --omit=dev --no-audit --no-fund
  else
    npm install --omit=dev --no-audit --no-fund
  fi
)
chown -R "${APP_USER}:${APP_USER}" "${APP_DIR}"

# ------------------------------------------------------------------ 7. systemd
log "systemd: gymnebula-api (loopback 127.0.0.1:3000, usuario ${APP_USER})"
install -m 0644 "${REPO_ROOT}/deploy/gymnebula-api.service" /etc/systemd/system/gymnebula-api.service
systemctl daemon-reload
systemctl enable --now gymnebula-api.service
systemctl restart gymnebula-api.service

# -------------------------------------------------------------------- 8. nginx
log "nginx: vhost :80 (SPA + proxy /api)"
install -m 0644 "${REPO_ROOT}/deploy/nginx-gymnebula.conf" /etc/nginx/sites-available/gymnebula
ln -sfn /etc/nginx/sites-available/gymnebula /etc/nginx/sites-enabled/gymnebula
# el default de nginx compite por :80 con default_server: se retira (idempotente)
if [[ -L /etc/nginx/sites-enabled/default ]]; then
  rm -f /etc/nginx/sites-enabled/default
  log "retirado el vhost default de nginx (compete por :80)"
fi
nginx -t
systemctl enable --now nginx
systemctl reload nginx

# ---------------------------------------------------------------------- 9. ufw
log "ufw: deny entrante por defecto, permitir 80/tcp y SSH (idempotente)"
ssh_active() { systemctl is-active --quiet ssh || systemctl is-active --quiet sshd || return 1; }
if ssh_active; then
  ufw allow 'OpenSSH' >/dev/null 2>&1 || ufw allow 22/tcp >/dev/null 2>&1 || true
  log "SSH activo: dejamos el 22/tcp abierto antes de cerrar el firewall"
fi
ufw default deny incoming
ufw default allow outgoing
ufw allow 80/tcp
yes | ufw enable
ufw status verbose | sed -n '1,20p'

# --------------------------------------------------------------- 10. verificación
log "verificación de vida"
sleep 2
echo "-- http://127.0.0.1/api/salud (vía nginx)"
curl -fsS http://127.0.0.1/api/salud
echo
echo "-- http://127.0.0.1/ (SPA)"
curl -fsS http://127.0.0.1/ | head -c 120
echo
echo "-- unitarios (sin BD)"
( set -a; . "${ENV_FILE}"; set +a; cd "${APP_DIR}/api" && node --test tests/unitarios.test.mjs ) 2>&1 | tail -5
echo "-- integración (contra la BD REAL de esta VM)"
( set -a; . "${ENV_FILE}"; set +a; cd "${APP_DIR}/api" && node --test tests/integracion.test.mjs ) 2>&1 | tail -8

log "TERMINADO. Credenciales/secretos en ${ENV_FILE} (0600)."
log "Usuarios demo del laboratorio (material docente): lucia/pablo con 'Lab2026!Lucia/Pablo', admin marta con 'Lab2026!Marta' (ver api/README.md)."
