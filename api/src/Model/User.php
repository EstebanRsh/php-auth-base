<?php
/**
 * Archivo: User.php
 * Ubicacion: api/src/Model/User.php
 *
 * Modelo de usuario. Se encarga UNICAMENTE de las queries a la
 * tabla "users" en la base de datos usando PDO.
 *
 * Este archivo NO contiene logica de negocio (eso va en AuthService).
 * Solo lee y escribe datos en la BD.
 *
 * Funciones de PHP utilizadas:
 *   - PDO::prepare:          https://www.php.net/manual/es/pdo.prepare.php
 *   - PDOStatement::execute: https://www.php.net/manual/es/pdostatement.execute.php
 *   - PDOStatement::fetch:   https://www.php.net/manual/es/pdostatement.fetch.php
 *
 * Relacionado con:
 *   - config/database.php     -> getConnection() le da la conexion PDO
 *   - Service/AuthService.php -> llama a findByEmail() y updateLastLogin()
 *   - database/schema.sql     -> estructura de la tabla "users"
 */

declare(strict_types=1);

class User
{
    private PDO $db;

    /**
     * Constructor: recibe la conexion PDO.
     * No la crea el, se la pasan desde afuera (inyeccion de dependencias).
     * Esto permite reutilizar la misma conexion y facilita los tests.
     */
    public function __construct(PDO $db)
    {
        $this->db = $db;
    }

    /**
     * Busca un usuario por su email.
     *
     * Usa prepared statement (?) para evitar SQL injection.
     * Nunca hagas: "WHERE email = '$email'" (vulnerable).
     * Siempre usa: "WHERE email = ?" + execute([$email]).
     *
     * PDO separa la query de los datos:
     *   1. prepare() -> envia la query al motor de BD (sin datos)
     *   2. execute() -> envia los datos por separado
     *   El motor de BD NUNCA mezcla los datos con la query,
     *   asi es imposible inyectar SQL.
     *
     * @param string $email Email a buscar
     * @return array|false Datos del usuario o false si no existe
     */
    public function findByEmail(string $email): array|false
    {
        $stmt = $this->db->prepare(
            'SELECT id, email, password_hash, created_at, last_login
             FROM users
             WHERE email = ?'
        );

        $stmt->execute([$email]);

        // fetch() retorna un array asociativo con los datos
        // o false si no encontro ninguna fila
        return $stmt->fetch();
    }

    /**
     * Actualiza la fecha del ultimo inicio de sesion.
     * Se llama cuando el login es exitoso.
     *
     * NOW() es una funcion de MySQL que retorna la fecha/hora actual
     * del servidor de base de datos.
     *
     * @param int $userId ID del usuario
     * @return void
     */
    public function updateLastLogin(int $userId): void
    {
        $stmt = $this->db->prepare(
            'UPDATE users SET last_login = NOW() WHERE id = ?'
        );

        $stmt->execute([$userId]);
        
    }
        /**
     * Verifica si un email ya esta registrado.
     *
     * Se usa antes de registrar un usuario nuevo para evitar duplicados.
     * La BD tiene un UNIQUE en email, pero es mejor verificar antes
     * para dar un mensaje de error claro.
     *
     * @param string $email Email a verificar
     * @return bool true si ya existe, false si esta disponible
     */
    public function emailExists(string $email): bool
    {
        $stmt = $this->db->prepare(
            'SELECT COUNT(*) FROM users WHERE email = ?'
        );

        $stmt->execute([$email]);

        return (int) $stmt->fetchColumn() > 0;
    }

    /**
     * Crea un nuevo usuario en la BD.
     *
     * lastInsertId() retorna el ID autogenerado por AUTO_INCREMENT.
     * https://www.php.net/manual/es/pdo.lastinsertid.php
     *
     * @param string $email        Email del nuevo usuario
     * @param string $passwordHash Hash bcrypt del password
     * @return int ID del usuario creado
     */
    public function create(string $email, string $passwordHash): int
    {
        $stmt = $this->db->prepare(
            'INSERT INTO users (email, password_hash) VALUES (?, ?)'
        );

        $stmt->execute([$email, $passwordHash]);

        return (int) $this->db->lastInsertId();
    }
}
