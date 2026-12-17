// Configuración de la aplicación — GymNebula (API)
// F1 (H-01): el primer carácter de este fichero era la cadena "<?php", que convertía
// el módulo en un SyntaxError: la API no llegaba a arrancar en ninguna instalación.
module.exports = {
  JWT_SECRET: 'gyb-2026-jwt-secret-951',
  DB: {
    host: '127.0.0.1',
    user: 'gymnebula',
    password: 'GymNeb2026!',
    database: 'gymnebula'
  },
  // F1 (H-01): el puerto pasa a poder sobrescribirse por entorno (GYM_PORT) para
  // permitir a la suite de tests arrancar la API en un puerto libre.
  PUERTO: Number(process.env.GYM_PORT || 3000)
};
