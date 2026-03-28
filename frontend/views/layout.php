<?php
/**
 * Archivo: layout.php
 * Ubicacion: frontend/views/layout.php
 *
 * Layout base HTML5. Todas las vistas se renderizan dentro de este layout.
 * Recibe dos variables:
 *   - $title: titulo de la pagina
 *   - $content: HTML del contenido (generado por login.php o dashboard.php)
 *
 * Funcion de PHP utilizada:
 *   - htmlspecialchars: https://www.php.net/manual/es/function.htmlspecialchars.php
 *     Convierte caracteres especiales a entidades HTML para prevenir XSS.
 *     Ejemplo: <script> se convierte en &lt;script&gt;
 *
 * Relacionado con:
 *   - views/login.php     -> genera $content para el formulario
 *   - views/dashboard.php -> genera $content para el panel
 *   - public/index.php    -> incluye este layout
 *   - public/css/style.css -> estilos
 */


// === Content Security Policy (CSP) con Nonce ===
// CSP le dice al navegador: "solo ejecuta scripts/estilos que YO autorice".
// https://developer.mozilla.org/es/docs/Web/HTTP/Headers/Content-Security-Policy
//
// El "nonce" (number used once) es un ID aleatorio que se genera en CADA request.
// Solo los <script nonce="abc123"> con el nonce correcto se ejecutan.
// Si un atacante inyecta <script>alert('hack')</script>, NO tiene el nonce
// y el navegador lo bloquea.
//
// bin2hex(random_bytes(16)) genera 32 caracteres hexadecimales aleatorios
// https://www.php.net/manual/es/function.random-bytes.php
$cspNonce = bin2hex(random_bytes(16));

// Directivas CSP:
//   default-src 'self'         -> por defecto, solo cargar recursos del mismo dominio
//   script-src 'nonce-...'     -> scripts: solo los que tengan nuestro nonce
//   style-src 'self'           -> estilos: solo archivos CSS de nuestro dominio
//   img-src 'self'             -> imagenes: solo de nuestro dominio
//   font-src 'self'            -> fuentes: solo de nuestro dominio
//   connect-src 'self'         -> fetch/XHR: solo a nuestro dominio (API)
//   frame-src 'none'           -> iframes: no permitir ninguno
//   object-src 'none'          -> plugins (Flash, Java): no permitir ninguno
//   base-uri 'self'            -> <base href>: solo nuestro dominio
//   form-action 'self'         -> formularios: solo enviar a nuestro dominio
header("Content-Security-Policy: default-src 'self'; script-src 'nonce-{$cspNonce}'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'self'; form-action 'self'");

// Evitar que el navegador guarde paginas en cache
// Sin esto, al presionar "atras" despues de logout, el navegador
// muestra la pagina cacheada con los datos del usuario anterior.
// https://developer.mozilla.org/es/docs/Web/HTTP/Headers/Cache-Control
//
// no-store:        no guardar la respuesta en ningun cache
// no-cache:        siempre revalidar con el servidor antes de usar cache
// must-revalidate: si el cache expira, DEBE revalidar (no usar version vieja)
header('Cache-Control: no-store, no-cache, must-revalidate');

// Pragma: no-cache es lo mismo pero para HTTP/1.0 (compatibilidad)
// https://developer.mozilla.org/es/docs/Web/HTTP/Headers/Pragma
header('Pragma: no-cache');

// Expires: 0 le dice al navegador que la pagina ya expiro
// Asi nunca usara una version cacheada
// https://developer.mozilla.org/es/docs/Web/HTTP/Headers/Expires
header('Expires: 0');
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= htmlspecialchars($title) ?></title>
    <link rel="stylesheet" href="/proyectos/Base/Login/frontend/public/css/style.css">
</head>
<body>
    <main class="container">
        <?= $content ?>
    </main>
</body>
</html>
