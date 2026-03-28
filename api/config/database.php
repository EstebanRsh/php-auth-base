<?php
/**
 * Archivo: database.php
 * Ubicacion: api/config/database.php
 *
 * Crea y retorna la conexion a la base de datos usando PDO.
 * Los datos de conexion se leen desde el archivo .env
 *
 * PDO (PHP Data Objects):
 *   https://www.php.net/manual/es/book.pdo.php
 *   Es la forma moderna y segura de conectarse a bases de datos en PHP.
 *   Soporta prepared statements que previenen SQL Injection.
 *
 * Funciones de PHP utilizadas:
 *   - env():  Funcion propia definida en config/env.php
 *     Lee variables de entorno desde el archivo .env
 *
 * Opciones PDO explicadas:
 *   - ERRMODE_EXCEPTION: si hay un error SQL, lanza una excepcion
 *     (en vez de fallar silenciosamente)
 *   - FETCH_ASSOC: los resultados se retornan como array asociativo
 *     (['email' => 'x'] en vez de [0 => 'x', 'email' => 'x'])
 *   - EMULATE_PREPARES false: usa prepared statements REALES del motor MySQL
 *     (mas seguro que los emulados por PHP)
 *
 * Relacionado con:
 *   - config/env.php       -> provee la funcion env()
 *   - .env                 -> contiene DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD
 *   - src/Model/User.php   -> recibe el PDO y ejecuta queries
 *   - public/index.php     -> llama a getConnection()
 */

declare(strict_types=1);

function getConnection(): PDO
{
    // Leer credenciales desde el .env
    $host     = env('DB_HOST', '127.0.0.1');
    $port     = env('DB_PORT', '3306');
    $dbname   = env('DB_NAME', 'login_app');
    $user     = env('DB_USER', 'root');
    $password = env('DB_PASSWORD', '');

    // DSN (Data Source Name): string de conexion que PDO necesita
    $dsn = "mysql:host={$host};port={$port};dbname={$dbname};charset=utf8mb4";

    return new PDO($dsn, $user, $password, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]);
}
