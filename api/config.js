// Configuración de la aplicación — GymNebula (API)
//
// F1 (H-01): la línea 1 original ("<?php") provocaba un SyntaxError y la API no arrancaba.
// F2 (H-02): el JWT_SECRET y la contraseña de BD ya NO viven en el repositorio
// (política: secretos fuera del repo). Se leen de variables de entorno y el
// arranque es fail-closed: si falta una variable obligatoria, el proceso aborta
// con un error claro en vez de arrancar con un secreto conocido.
//
// En desarrollo copia api/.env.example y exporta esas variables (en despliegue el
// unit de systemd las carga con EnvironmentFile: ver deploy/gymnebula-api.service).
const envObligatoria = (nombre) => {
  const valor = process.env[nombre];
  if (!valor || valor.trim() === '') {
    throw new Error(`[config] Falta la variable de entorno obligatoria ${nombre} (F2: secretos fuera del repo)`);
  }
  return valor;
};

module.exports = {
  // H-02: firma de JWT. Definir GYM_JWT_SECRET con un aleatorio de >=32 bytes
  // (deploy/prov_gymnebula.sh lo genera por instalación).
  JWT_SECRET: envObligatoria('GYM_JWT_SECRET'),
  JWT_EXPIRA: process.env.GYM_JWT_EXP || '24h',
  DB: {
    host: process.env.GYM_DB_HOST || '127.0.0.1',
    user: process.env.GYM_DB_USER || 'gymnebula',
    password: envObligatoria('GYM_DB_PASSWORD'),
    database: process.env.GYM_DB_NAME || 'gymnebula',
    charset: 'utf8mb4',
    waitForConnections: true,
    connectionLimit: 10,
    // MySQL 8 con caching_sha2_password y sin contraseña cacheada exige aceptar la
    // clave pública del servidor; no es necesario con MariaDB (mysql_native_password).
    allowPublicKeyRetrieval: process.env.GYM_DB_ALLOW_PUBKEY === '1'
  },
  // F1 (H-01): el puerto pasa a poder sobrescribirse por entorno (GYM_PORT) para
  // permitir a la suite de tests arrancar la API en un puerto libre.
  PUERTO: Number(process.env.GYM_PORT || 3000),
  // En despliegue la API solo escucha en loopback (nginx hace de front).
  HOST: process.env.GYM_HOST || '127.0.0.1'
};
