<?php
/**
 * Archivo: JwtService.php
 * Ubicacion: api/src/Service/JwtService.php
 *
 * Genera y valida tokens JWT (JSON Web Tokens) usando HMAC SHA-256.
 * Implementacion pura sin librerias externas.
 *
 * Un JWT tiene 3 partes separadas por puntos:
 *   header.payload.signature
 *
 * Funciones de PHP utilizadas:
 *   - base64_encode/decode: https://www.php.net/manual/es/function.base64-encode.php
 *   - strtr:               https://www.php.net/manual/es/function.strtr.php
 *   - rtrim:               https://www.php.net/manual/es/function.rtrim.php
 *   - hash_hmac:           https://www.php.net/manual/es/function.hash-hmac.php
 *   - hash_equals:         https://www.php.net/manual/es/function.hash-equals.php
 *   - json_encode/decode:  https://www.php.net/manual/es/function.json-encode.php
 *   - time:                https://www.php.net/manual/es/function.time.php
 *   - explode:             https://www.php.net/manual/es/function.explode.php
 *
 * Relacionado con:
 *   - config/app.php             -> JWT_SECRET y JWT_EXPIRATION
 *   - Service/AuthService.php    -> llama a generate() en login exitoso
 *   - Controller/AuthController.php -> llama a validate() en rutas protegidas
 */

declare(strict_types=1);

class JwtService
{
    /**
     * Codifica un string a base64url (variante segura para URLs).
     *
     * Base64 normal usa los caracteres + / =
     * Pero en URLs y cookies esos caracteres causan problemas.
     * Base64url los reemplaza:
     *   + se convierte en -
     *   / se convierte en _
     *   = se elimina (es solo padding, no es necesario)
     *
     * Paso 1: base64_encode($data)      -> "SGVsbG8r/w=="
     * Paso 2: strtr(..., '+/', '-_')     -> "SGVsbG8r_w=="
     * Paso 3: rtrim(..., '=')           -> "SGVsbG8r_w"
     */
    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * Decodifica un string de base64url a su valor original.
     * Es el proceso inverso de base64UrlEncode.
     *
     * Paso 1: Calcular cuanto padding (=) falta para que sea multiplo de 4
     * Paso 2: Agregar el padding
     * Paso 3: strtr(..., '-_', '+/')  -> revertir los reemplazos
     * Paso 4: base64_decode(...)      -> decodificar
     */
    private static function base64UrlDecode(string $data): string
    {
        $padding = 4 - (strlen($data) % 4);
        if ($padding !== 4) {
            $data .= str_repeat('=', $padding);
        }

        return base64_decode(strtr($data, '-_', '+/'));
    }

    /**
     * Genera un JWT firmado.
     *
     * Ejemplo de resultado:
     *   eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjF9.firma_aqui
     *   |____header____|    |__payload__|  |_signature_|
     *
     * @param array $payload Datos a incluir (sub, email, etc.)
     * @return string Token JWT completo (header.payload.signature)
     */
    public static function generate(array $payload): string
    {
        // Paso 1: Crear el header
        // Indica que algoritmo se usa (HS256) y que tipo de token es (JWT)
        // Se convierte a JSON y luego a base64url
        $header = self::base64UrlEncode(json_encode([
            'alg' => 'HS256',
            'typ' => 'JWT'
        ]));

        // Paso 2: Agregar timestamps al payload
        // iat (issued at) = cuando se creo el token
        // exp (expiration) = cuando expira (iat + JWT_EXPIRATION segundos)
        $payload['iat'] = time();
        $payload['exp'] = time() + JWT_EXPIRATION;

        // Paso 3: Codificar el payload a JSON y luego a base64url
        $payloadEncoded = self::base64UrlEncode(json_encode($payload));

        // Paso 4: Crear la firma
        // Se toma "header.payload" y se firma con HMAC SHA-256 usando JWT_SECRET
        // El parametro true retorna bytes binarios (mas compacto que hexadecimal)
        // Luego se codifica a base64url
        $signature = self::base64UrlEncode(
            hash_hmac('sha256', "{$header}.{$payloadEncoded}", JWT_SECRET, true)
        );

        // Paso 5: Unir las 3 partes con puntos
        return "{$header}.{$payloadEncoded}.{$signature}";
    }

    /**
     * Valida un JWT y retorna su payload si es valido.
     *
     * @param string $token Token JWT completo
     * @return array|null Payload decodificado o null si es invalido
     */
    public static function validate(string $token): ?array
    {
        // Paso 1: Separar el token por los puntos
        // Debe tener exactamente 3 partes: header, payload, signature
        $parts = explode('.', $token);

        if (count($parts) !== 3) {
            return null;
        }

        [$header, $payload, $signature] = $parts;

        // Paso 2: Recalcular la firma usando header.payload + JWT_SECRET
        // Si alguien modifico el payload, la firma no va a coincidir
        $expectedSignature = self::base64UrlEncode(
            hash_hmac('sha256', "{$header}.{$payload}", JWT_SECRET, true)
        );

        // Paso 3: Comparar la firma recibida con la esperada
        // hash_equals() compara en tiempo constante para evitar timing attacks
        // (con === un atacante podria medir el tiempo para adivinar la firma)
        if (!hash_equals($expectedSignature, $signature)) {
            return null;
        }

        // Paso 4: Decodificar el payload (base64url -> JSON -> array)
        $data = json_decode(self::base64UrlDecode($payload), true);

        // Paso 5: Verificar que el token no haya expirado
        // Si exp es menor que el tiempo actual, el token ya no es valido
        if (!isset($data['exp']) || $data['exp'] < time()) {
            return null;
        }

        // Paso 6: Retornar el payload (sub, email, iat, exp)
        return $data;
    }
}
