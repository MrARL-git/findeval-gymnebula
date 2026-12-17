#!/usr/bin/env bash
# Alinea el usuario MariaDB de GymNebula con el .env generado por prov_gymnebula.sh
set -euo pipefail
PW=$(grep '^GYM_DB_PASSWORD=' /opt/gymnebula/api/.env | cut -d= -f2-)
mysql -e "DROP USER IF EXISTS 'gymnebula'@'127.0.0.1';
CREATE USER 'gymnebula'@'127.0.0.1' IDENTIFIED BY '${PW}';
GRANT ALL PRIVILEGES ON gymnebula.* TO 'gymnebula'@'127.0.0.1';
FLUSH PRIVILEGES;"
echo "USUARIO_ALINEADO"
