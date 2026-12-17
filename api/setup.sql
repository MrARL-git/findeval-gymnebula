-- setup.sql — base de datos GymNebula (MariaDB / MySQL 8)
CREATE DATABASE IF NOT EXISTS gymnebula CHARACTER SET utf8mb4;
USE gymnebula;

CREATE TABLE IF NOT EXISTS usuarios (
  id INT AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(150) NOT NULL UNIQUE,
  -- F8/H-08: el hash 'scrypt$...' ocupa ~135 caracteres (el MD5 cabía en 64)
  password VARCHAR(255) NOT NULL,
  nombre VARCHAR(80) NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'cliente'
);

CREATE TABLE IF NOT EXISTS clases (
  id INT AUTO_INCREMENT PRIMARY KEY,
  nombre VARCHAR(80) NOT NULL,
  aforo INT NOT NULL,
  plazas_libres INT NOT NULL,
  horario VARCHAR(40) NOT NULL
);

CREATE TABLE IF NOT EXISTS reservas (
  id INT AUTO_INCREMENT PRIMARY KEY,
  usuario_id INT NOT NULL,
  clase_id INT NOT NULL,
  creada_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  -- F10/H-10: una clase reservada por el mismo socio, una sola vez
  UNIQUE KEY unica_por_socio (usuario_id, clase_id),
  KEY idx_clase (clase_id)
);

-- F8/H-08 + F14/H-14: fuera el MD5 sin salt (legado de 2021) y las claves triviales
-- tipo '123456'. Contraseñas hasheadas con scrypt N=16384 r=8 p=1 en el formato
-- 'scrypt$N$r$p$saltB64$hashB64' que verifica api/server.js (verificarContraseña()).
-- Claves demo de ESTE LABORATORIO (material docente, nunca producción; listadas en README).
INSERT INTO usuarios (email, password, nombre, role) VALUES
  ('lucia@demo.cloud', 'scrypt$16384$8$1$f5SiKRsWE9rIx+JPDmSOOA==$9lp5BtRv6dKHr48NC6XPDAK1P9/hVfJaETxMRwuP7MIdyK6dDVVxWJIUG3JRFegK/N3EZdPVWxLPzZPcGC1d2w==', 'Lucía Ferrer', 'cliente'),
  ('marta@demo.cloud', 'scrypt$16384$8$1$1+zaz+/kaYYQP04x3Z1qxw==$GG2KhIrJrBWcCqZW62dGox/g/GottISD6xlS2ceER3SbjRbjVwJp5lm0u5dIFwbTfAdwX0DvBj+4nJDixuB3ig==', 'Marta Ibáñez', 'admin'),
  ('pablo@demo.cloud', 'scrypt$16384$8$1$BZLuYmys6TxT40P8cGAvig==$Z/0dMi7hSaeDjPBwKMiwewhvd5am4eS8QHxMfUfh+aq/UewxKPzLgyrAq9Auv0R+lPF6qun5jfgsXSnCcLe+AQ==', 'Pablo Sanz', 'cliente');

INSERT INTO clases (nombre, aforo, plazas_libres, horario) VALUES
  ('Spinning', 18, 6, 'Lu/Mi 18:00-19:00'),
  ('Yoga', 22, 14, 'Ma/Ju 10:00-11:00'),
  ('Crossfit', 16, 2, 'Lu-Vi 07:00-08:00'),
  ('Pilates', 20, 9, 'Sa 11:00-12:00');

INSERT INTO reservas (usuario_id, clase_id) VALUES (1,1), (1,2), (3,3), (2,1);

-- F10/H-10: las semillas originales dejaban plazas_libres incoherentes (Spinning
-- 18/6 con 2 reservas => aforo-reservas = 16, no 6). Ahora se recalculan a partir
-- de las reservas realmente existentes, que es lo que decremente la API.
UPDATE clases c
SET plazas_libres = c.aforo - (SELECT COUNT(*) FROM reservas r WHERE r.clase_id = c.id);
