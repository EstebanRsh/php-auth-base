<?php
/**
 * Archivo: LoginAttempt.php
 * Ubicacion: api/src/Model/LoginAttempt.php
 *
 * Modelo para la tabla login_attempts.
 * Registra y consulta los intentos de login.
 *
 * Sigue el mismo patron que User.php:
 *   - Recibe PDO por inyeccion de dependencias
 *   - Solo hace queries (no logica de negocio)
 *   - Usa prepared statements (prevencion de SQL Injection)
 *
 * Funciones de PHP utilizadas:
 *   - PDO::prepare:   https://www.php.net/manual/es/pdo.prepare.php
 *   - PDOStatement::execute: https://www.php.net/manual/es/pdostatement.execute.php
 *   - PDOStatement::fetchColumn: https://www.php.net/manual/es/pdostatement.fetchcolumn.php
 *     Retorna el valor de una sola columna (ideal para COUNT)
 *
 * Relacionado con:
 *   - Service/AuthService.php  -> llama a record() despues de cada login
 *   - Service/RateLimiter.php  -> llama a countRecent*() para verificar limites (Paso 3)
 *   - database/schema.sql      -> definicion de la tabla login_attempts
 */

declare(strict_types=1);

class LoginAttempt
{
    private PDO $db;

    public function __construct(PDO $db)
    {
        $this->db = $db;
    }

    /**
     * Registra un intento de login en la BD.
     *
     * Se llama SIEMPRE despues de un intento, sea exitoso o fallido.
     * Esto permite auditar y contar intentos para rate limiting.
     *
     * @param string $email   Email que se intento usar
     * @param string $ip      IP del cliente (de $_SERVER['REMOTE_ADDR'])
     * @param bool   $success true si el login fue exitoso, false si fallo
     */
    public function record(string $email, string $ip, bool $success): void
    {
        $stmt = $this->db->prepare(
            'INSERT INTO login_attempts (email, ip_address, success) VALUES (?, ?, ?)'
        );

        // (int) $success convierte true a 1 y false a 0
        // porque la columna es TINYINT(1), no BOOLEAN
        $stmt->execute([$email, $ip, (int) $success]);
    }

    /**
     * Cuenta los intentos fallidos recientes para un email.
     *
     * Ejemplo: "cuantas veces fallaron con admin@test.com en los ultimos 15 minutos?"
     *
     * DATE_SUB(NOW(), INTERVAL ? MINUTE) calcula:
     *   si ahora es 10:30, con 15 minutos -> 10:15
     *   solo cuenta intentos desde las 10:15
     *
     * @param string $email   Email a consultar
     * @param int    $minutes Ventana de tiempo en minutos
     * @return int Numero de intentos fallidos
     */
    public function countRecentByEmail(string $email, int $minutes): int
    {
        $stmt = $this->db->prepare(
            'SELECT COUNT(*) FROM login_attempts
             WHERE email = ?
             AND success = 0
             AND attempted_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)'
        );

        $stmt->execute([$email, $minutes]);

        // fetchColumn() retorna el valor de la primera columna (el COUNT)
        return (int) $stmt->fetchColumn();
    }

    /**
     * Cuenta los intentos fallidos recientes para una IP.
     *
     * Similar a countRecentByEmail pero agrupa por IP.
     * Esto detecta ataques distribuidos donde un atacante
     * prueba muchos emails diferentes desde la misma IP.
     *
     * @param string $ip      IP a consultar
     * @param int    $minutes Ventana de tiempo en minutos
     * @return int Numero de intentos fallidos
     */
    public function countRecentByIp(string $ip, int $minutes): int
    {
        $stmt = $this->db->prepare(
            'SELECT COUNT(*) FROM login_attempts
             WHERE ip_address = ?
             AND success = 0
             AND attempted_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)'
        );

        $stmt->execute([$ip, $minutes]);

        return (int) $stmt->fetchColumn();
    }
}
