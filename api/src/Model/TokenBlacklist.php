<?php
/**
 * Archivo: TokenBlacklist.php
 * Ubicacion: api/src/Model/TokenBlacklist.php
 *
 * Modelo para la tabla jwt_blacklist.
 * Gestiona tokens JWT revocados para invalidar sesiones realmente.
 *
 * Por que guardar el hash y no el token completo?
 *   - Un JWT puede medir 200+ caracteres. El hash SHA-256 siempre mide 64.
 *   - Si alguien accede a la BD, no puede reconstruir el JWT desde el hash.
 *   - La busqueda por hash (VARCHAR 64, UNIQUE) es mas rapida.
 *
 * Funciones de PHP utilizadas:
 *   - hash: https://www.php.net/manual/es/function.hash.php
 *     Genera un hash. hash('sha256', $data) produce un string de 64 caracteres hex.
 *
 * Relacionado con:
 *   - Service/AuthService.php -> llama a add() en logout, isBlacklisted() en getCurrentUser
 *   - database/schema.sql     -> definicion de la tabla jwt_blacklist
 */

declare(strict_types=1);

class TokenBlacklist
{
    private PDO $db;

    public function __construct(PDO $db)
    {
        $this->db = $db;
    }

    /**
     * Agrega un token a la blacklist.
     *
     * Se llama durante el logout. El token queda marcado como revocado
     * y getCurrentUser() lo rechazara aunque la firma sea valida.
     *
     * @param string $token     El JWT completo (se hashea internamente)
     * @param int    $expiresAt Timestamp Unix de cuando expira el JWT
     */
    public function add(string $token, int $expiresAt): void
    {
        // Hashear el token con SHA-256
        // Nunca guardamos el token en texto plano en la BD
        $tokenHash = hash('sha256', $token);

        // Convertir timestamp Unix a formato MySQL DATETIME
        // date('Y-m-d H:i:s', 1700000000) -> "2023-11-14 22:13:20"
        $expiresAtFormatted = date('Y-m-d H:i:s', $expiresAt);

        $stmt = $this->db->prepare(
            'INSERT IGNORE INTO jwt_blacklist (token_hash, expires_at) VALUES (?, ?)'
        );

        // INSERT IGNORE: si el token ya esta en la blacklist, no da error
        // (puede pasar si el usuario hace logout dos veces rapido)
        $stmt->execute([$tokenHash, $expiresAtFormatted]);
    }

    /**
     * Verifica si un token esta en la blacklist.
     *
     * Se llama cada vez que getCurrentUser() valida un token.
     * Si retorna true, el token fue revocado y no debe aceptarse.
     *
     * @param string $token El JWT completo (se hashea internamente)
     * @return bool true si esta revocado, false si es valido
     */
    public function isBlacklisted(string $token): bool
    {
        $tokenHash = hash('sha256', $token);

        $stmt = $this->db->prepare(
            'SELECT COUNT(*) FROM jwt_blacklist WHERE token_hash = ?'
        );

        $stmt->execute([$tokenHash]);

        return (int) $stmt->fetchColumn() > 0;
    }

    /**
     * Elimina tokens expirados de la blacklist.
     *
     * Los tokens que ya expiraron naturalmente no necesitan estar
     * en la blacklist (JwtService::validate() ya los rechaza por exp).
     * Esto evita que la tabla crezca indefinidamente.
     *
     * Se puede llamar periodicamente (ej: 1 de cada 100 requests).
     *
     * @return int Numero de registros eliminados
     */
    public function cleanup(): int
    {
        $stmt = $this->db->prepare(
            'DELETE FROM jwt_blacklist WHERE expires_at < NOW()'
        );

        $stmt->execute();

        // rowCount() retorna cuantas filas se eliminaron
        return $stmt->rowCount();
    }
}
