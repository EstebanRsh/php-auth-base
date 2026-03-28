<?php
/**
 * Archivo: app.php
 * Ubicacion: api/config/app.php
 *
 * Constantes globales de configuracion de la aplicacion.
 * Lee los valores desde el archivo .env usando la funcion env().
 *
 * En desarrollo: los valores vienen del .env local
 * En produccion: los valores vienen del .env del servidor
 *
 * Relacionado con:
 *   - config/env.php            -> carga las variables de entorno
 *   - .env                      -> archivo con los valores reales
 *   - src/Service/JwtService.php -> usa JWT_SECRET y JWT_EXPIRATION
 *   - src/Service/AuthService.php -> usa COOKIE_SECURE (via isProduction)
 *   - public/index.php           -> carga este archivo al iniciar
 */

declare(strict_types=1);

// JWT: clave secreta y tiempo de expiracion
define('JWT_SECRET', env('JWT_SECRET', 'FALTA_CONFIGURAR_JWT_SECRET'));
define('JWT_EXPIRATION', (int) env('JWT_EXPIRATION', '3600'));

// Cookie segura: automaticamente true en produccion, false en desarrollo
// En produccion (HTTPS) la cookie solo viaja por conexiones cifradas
// En desarrollo (HTTP) se permite sin cifrado (XAMPP no tiene HTTPS)
define('COOKIE_SECURE', isProduction());


// Rate Limiting: proteccion contra fuerza bruta
// MAX_LOGIN_ATTEMPTS: maximo de intentos fallidos por email antes de bloquear
// LOCKOUT_MINUTES: ventana de tiempo en minutos (se reinicia despues de este tiempo)
// MAX_IP_ATTEMPTS: maximo de intentos fallidos por IP (detecta ataques distribuidos)
define('MAX_LOGIN_ATTEMPTS', 5);
define('LOCKOUT_MINUTES', 15);
define('MAX_IP_ATTEMPTS', 20);
