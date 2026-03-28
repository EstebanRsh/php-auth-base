<?php
/**
 * Archivo: RateLimiter.php
 * Ubicacion: api/src/Service/RateLimiter.php
 *
 * Limita la cantidad de intentos de login para prevenir ataques de fuerza bruta.
 *
 * Dos niveles de proteccion:
 *   1. Por email: si un email tiene muchos intentos fallidos, se bloquea ese email.
 *      Protege contra: atacante que prueba muchos passwords en una cuenta.
 *   2. Por IP: si una IP tiene muchos intentos fallidos, se bloquea esa IP.
 *      Protege contra: atacante que prueba muchos emails desde la misma maquina.
 *
 * Cuando se bloquea, retorna HTTP 429 (Too Many Requests) con el tiempo
 * de espera en el header Retry-After.
 *
 * Funciones de PHP utilizadas:
 *   - max: https://www.php.net/manual/es/function.max.php
 *     Retorna el mayor de dos valores. Lo usamos para que retryAfter
 *     nunca sea negativo.
 *
 * Relacionado con:
 *   - Model/LoginAttempt.php       -> consulta los intentos recientes
 *   - Controller/AuthController.php -> llama a check() antes del login
 *   - config/app.php               -> MAX_LOGIN_ATTEMPTS, LOCKOUT_MINUTES, MAX_IP_ATTEMPTS
 */

declare(strict_types=1);

class RateLimiter
{
    private LoginAttempt $loginAttemptModel;

    public function __construct(LoginAttempt $loginAttemptModel)
    {
        $this->loginAttemptModel = $loginAttemptModel;
    }

    /**
     * Verifica si un intento de login esta permitido.
     *
     * Consulta la tabla login_attempts para contar intentos fallidos
     * recientes por email y por IP. Si alguno supera el limite, bloquea.
     *
     * @param string $email Email que se intenta usar
     * @param string $ip    IP del cliente
     * @return array ['allowed' => bool, 'retryAfter' => int|null, 'reason' => string|null]
     *   - allowed: true si puede intentar, false si esta bloqueado
     *   - retryAfter: segundos que debe esperar (para el header Retry-After)
     *   - reason: motivo del bloqueo (para el mensaje de error)
     */
    public function check(string $email, string $ip): array
    {
        // Paso 1: Contar intentos fallidos recientes por email
        $emailAttempts = $this->loginAttemptModel->countRecentByEmail(
            $email,
            LOCKOUT_MINUTES
        );

        // Paso 2: Si supera el limite por email, bloquear
        if ($emailAttempts >= MAX_LOGIN_ATTEMPTS) {
            return [
                'allowed'    => false,
                'retryAfter' => LOCKOUT_MINUTES * 60, // minutos a segundos
                'reason'     => 'Demasiados intentos fallidos. Intenta de nuevo en '
                                . LOCKOUT_MINUTES . ' minutos',
            ];
        }

        // Paso 3: Contar intentos fallidos recientes por IP
        $ipAttempts = $this->loginAttemptModel->countRecentByIp(
            $ip,
            LOCKOUT_MINUTES
        );

        // Paso 4: Si supera el limite por IP, bloquear
        if ($ipAttempts >= MAX_IP_ATTEMPTS) {
            return [
                'allowed'    => false,
                'retryAfter' => LOCKOUT_MINUTES * 60,
                'reason'     => 'Demasiados intentos desde esta direccion IP',
            ];
        }

        // Paso 5: Todo OK, permitir el intento
        return [
            'allowed'    => true,
            'retryAfter' => null,
            'reason'     => null,
        ];
    }
}
