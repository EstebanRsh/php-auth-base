<?php
/**
 * Archivo: CsrfService.php
 * Ubicacion: api/src/Service/CsrfService.php
 *
 * Genera y valida tokens CSRF usando el patron "Double-Submit Cookie".
 *
 * Como funciona:
 *   1. El servidor genera un token aleatorio y lo guarda en una cookie
 *   2. La cookie NO es HttpOnly (JavaScript puede leerla)
 *   3. El frontend lee la cookie y envia su valor en el header X-CSRF-Token
 *   4. El servidor compara cookie vs header con hash_equals()
 *
 * Por que funciona:
 *   Un atacante en otro dominio puede hacer que el navegador envie
 *   la cookie (ataque CSRF), pero NO puede leer su valor (Same-Origin Policy).
 *   Por eso no puede poner el valor correcto en el header X-CSRF-Token.
 *
 * Funciones de PHP utilizadas:
 *   - random_bytes:  https://www.php.net/manual/es/function.random-bytes.php
 *     Genera bytes aleatorios criptograficamente seguros
 *   - bin2hex:       https://www.php.net/manual/es/function.bin2hex.php
 *     Convierte bytes binarios a string hexadecimal
 *   - hash_equals:   https://www.php.net/manual/es/function.hash-equals.php
 *     Compara strings en tiempo constante (evita timing attacks)
 *
 * Relacionado con:
 *   - Controller/AuthController.php -> valida CSRF en POST requests
 *   - frontend/views/login.php      -> envia X-CSRF-Token en fetch()
 *   - frontend/views/dashboard.php  -> envia X-CSRF-Token en logout
 */

declare(strict_types=1);

class CsrfService
{
    /**
     * Genera un token CSRF aleatorio y lo guarda en una cookie.
     *
     * random_bytes(32) genera 32 bytes aleatorios (256 bits de entropia).
     * bin2hex() los convierte a un string de 64 caracteres hexadecimales.
     *
     * La cookie:
     *   - NO es HttpOnly: JavaScript necesita leerla para enviarla en el header
     *   - SI es SameSite=Strict: solo se envia en requests del mismo dominio
     *   - Expira con la sesion del navegador (expires = 0)
     *
     * @return string El token generado (64 caracteres hex)
     */
    public function generateToken(): string
    {
        $token = bin2hex(random_bytes(32));

        setcookie('csrf_token', $token, [
            'expires'  => 0,        // expira al cerrar el navegador
            'path'     => '/',
            'httponly'  => false,    // JS debe poder leerla
            'secure'   => COOKIE_SECURE,
            'samesite' => 'Strict',
        ]);

        return $token;
    }

    /**
     * Valida que el token CSRF del header coincida con el de la cookie.
     *
     * Compara dos valores:
     *   - $_COOKIE['csrf_token']: lo que el navegador envia automaticamente
     *   - $_SERVER['HTTP_X_CSRF_TOKEN']: lo que el frontend pone manualmente en el header
     *
     * Si ambos coinciden, el request es legitimo (vino de nuestro frontend).
     * Si no coinciden o faltan, es un posible ataque CSRF.
     *
     * $_SERVER['HTTP_X_CSRF_TOKEN'] es como PHP recibe el header X-CSRF-Token:
     *   - Agrega el prefijo HTTP_
     *   - Convierte guiones a guiones bajos
     *   - Lo pone en mayusculas
     *   Ejemplo: X-CSRF-Token -> HTTP_X_CSRF_TOKEN
     *
     * @return bool true si es valido, false si es sospechoso
     */
    public function validateRequest(): bool
    {
        $cookieToken = $_COOKIE['csrf_token'] ?? null;
        $headerToken = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? null;

        // Si falta alguno, no es valido
        if ($cookieToken === null || $headerToken === null) {
            return false;
        }

        // Comparacion en tiempo constante (evita timing attacks)
        return hash_equals($cookieToken, $headerToken);
    }
}
