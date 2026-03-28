-- ==========================================================
-- Archivo: schema.sql
-- Ubicacion: api/database/schema.sql
--
-- Script de creacion de la base de datos y tablas.
-- Uso: Ejecutar una sola vez en MySQL/MariaDB para
--      inicializar el esquema del proyecto.
--
-- Como ejecutar:
--   Opcion 1 (phpMyAdmin): Copiar y pegar en la pestana SQL
--   Opcion 2 (terminal):   mysql -u root < api/database/schema.sql
--   Opcion 3 (MySQL CLI):  source C:/xampp/.../api/database/schema.sql
--
-- Charset utf8mb4:
--   utf8mb4 soporta TODOS los caracteres Unicode, incluyendo emojis.
--   utf8 de MySQL solo soporta hasta 3 bytes (no emojis).
--   utf8mb4_unicode_ci = comparaciones case-insensitive (a = A)
--   https://dev.mysql.com/doc/refman/8.0/en/charset-unicode-utf8mb4.html
-- ==========================================================

CREATE DATABASE IF NOT EXISTS login_app
    DEFAULT CHARACTER SET utf8mb4
    DEFAULT COLLATE utf8mb4_unicode_ci;

USE login_app;

-- ============================================================
-- Tabla: users
-- Almacena los usuarios registrados en la aplicacion.
--
-- Columnas:
--   id            -> Identificador unico auto-incremental (PK)
--                    UNSIGNED = solo numeros positivos (0 a 4,294,967,295)
--   email         -> Email del usuario. UNIQUE evita duplicados a nivel BD.
--                    VARCHAR(255) es el estandar para emails (RFC 5321)
--   password_hash -> Hash bcrypt del password (NUNCA el password en texto plano)
--                    VARCHAR(255) porque bcrypt genera ~60 chars pero otros
--                    algoritmos futuros podrian generar mas
--   created_at    -> Fecha de creacion automatica (CURRENT_TIMESTAMP)
--   last_login    -> Ultima vez que inicio sesion (NULL si nunca ha entrado)
--
-- Engine InnoDB:
--   Soporta transacciones, foreign keys, y row-level locking.
--   Es el engine por defecto en MySQL 5.5+
--   https://dev.mysql.com/doc/refman/8.0/en/innodb-introduction.html
--
-- Relacionado con:
--   src/Model/User.php -> findByEmail(), updateLastLogin(), create()
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login DATETIME NULL DEFAULT NULL
) ENGINE=InnoDB;

-- ============================================================
-- Tabla: login_attempts
-- Registra cada intento de login (exitoso o fallido).
-- Se usa para:
--   1. Auditoria: saber quien intento entrar y cuando
--   2. Rate limiting: contar intentos fallidos recientes
--   3. Seguridad: detectar ataques de fuerza bruta
--
-- ip_address es VARCHAR(45) porque IPv6 puede tener hasta 45 caracteres
-- Ejemplo IPv4: "192.168.1.1" (15 chars)
-- Ejemplo IPv6: "2001:0db8:85a3:0000:0000:8a2e:0370:7334" (39 chars)
--
-- Indices (optimizan las queries de RateLimiter):
--   idx_email_attempted: buscar intentos por email en un rango de tiempo
--     Query: SELECT COUNT(*) WHERE email = ? AND attempted_at > ?
--   idx_ip_attempted: buscar intentos por IP en un rango de tiempo
--     Query: SELECT COUNT(*) WHERE ip_address = ? AND attempted_at > ?
--
-- Relacionado con:
--   src/Model/LoginAttempt.php    -> record(), countRecentByEmail(), countRecentByIp()
--   src/Service/RateLimiter.php   -> usa los conteos para bloquear
--   src/Service/AuthService.php   -> registra cada intento via loginAttemptModel
-- ============================================================
CREATE TABLE IF NOT EXISTS login_attempts (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    success TINYINT(1) NOT NULL DEFAULT 0,
    attempted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_email_attempted (email, attempted_at),
    INDEX idx_ip_attempted (ip_address, attempted_at)
) ENGINE=InnoDB;

-- ============================================================
-- Tabla: jwt_blacklist
-- Almacena tokens JWT revocados (logout real).
-- Se guarda el hash SHA-256 del token, no el token completo.
-- expires_at permite limpiar tokens viejos que ya expiraron naturalmente.
--
-- Sin esta tabla, hacer logout solo borra la cookie pero el token
-- sigue siendo valido hasta que expire (1 hora por defecto).
-- Con esta tabla, getCurrentUser() verifica si el token fue revocado.
--
-- Columnas:
--   token_hash     -> SHA-256 del token (64 chars hex). Se guarda el hash
--                     y no el token original por seguridad. Si alguien
--                     accede a la BD, no puede usar los tokens directamente.
--   expires_at     -> Cuando expira el JWT. Permite hacer cleanup automatico:
--                     DELETE WHERE expires_at < NOW() (tokens que ya expiraron
--                     naturalmente no necesitan seguir en la blacklist)
--   blacklisted_at -> Cuando se hizo el logout (auditoria)
--
-- Relacionado con:
--   src/Model/TokenBlacklist.php  -> add(), isBlacklisted(), cleanup()
--   src/Service/AuthService.php   -> logout() agrega, getCurrentUser() verifica
-- ============================================================
CREATE TABLE IF NOT EXISTS jwt_blacklist (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at DATETIME NOT NULL,
    blacklisted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_token_hash (token_hash),
    INDEX idx_expires_at (expires_at)
) ENGINE=InnoDB;



-- ============================================================
-- DATOS INICIALES (solo para desarrollo)
-- ============================================================
-- Usuario de prueba para probar el login sin tener que registrarse.
-- Password: "12345678"
-- Hash generado con: password_hash('12345678', PASSWORD_BCRYPT, ['cost' => 12])
--
-- IMPORTANTE: En produccion, eliminar este INSERT.
-- Los usuarios deben registrarse via POST /api/auth/register
-- ============================================================
INSERT INTO users (email, password_hash) VALUES (
    'admin@test.com',
    '$2y$12$LJ3m4ystYKMn2MzVRiJMkOEVXBMOKBGnRqXddKVsGNUhGmJVhP6oG'
);
