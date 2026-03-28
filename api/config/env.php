<?php
/**
 * Archivo: env.php
 * Ubicacion: api/config/env.php
 *
 * Carga las variables de entorno desde el archivo .env
 * Es la version PHP puro de lo que hace la libreria vlucas/phpdotenv.
 *
 * Como funciona:
 *   1. Busca el archivo .env en la raiz de api/
 *   2. Lee cada linea y extrae clave=valor
 *   3. Las guarda en $_ENV y putenv() para que esten disponibles globalmente
 *   4. Provee la funcion env() para leerlas de forma segura
 *
 * Funciones de PHP utilizadas:
 *   - file_exists:    https://www.php.net/manual/es/function.file-exists.php
 *   - file:           https://www.php.net/manual/es/function.file.php
 *     Lee un archivo y retorna un array donde cada elemento es una linea
 *   - putenv:         https://www.php.net/manual/es/function.putenv.php
 *     Define una variable de entorno del sistema
 *   - getenv:         https://www.php.net/manual/es/function.getenv.php
 *     Lee una variable de entorno del sistema
 *   - trim:           https://www.php.net/manual/es/function.trim.php
 *   - strpos:         https://www.php.net/manual/es/function.strpos.php
 *
 * Relacionado con:
 *   - .env            -> archivo con las variables (NO se sube al repo)
 *   - .env.example    -> template de ejemplo (SI se sube al repo)
 *   - config/app.php  -> usa env() para definir las constantes
 *   - config/database.php -> usa env() para la conexion
 *   - public/index.php -> carga este archivo primero
 */

declare(strict_types=1);

/**
 * Carga un archivo .env y registra sus variables.
 *
 * Formato soportado:
 *   CLAVE=valor
 *   # comentarios (se ignoran)
 *   lineas vacias (se ignoran)
 *
 * @param string $path Ruta al archivo .env
 */
function loadEnv(string $path): void
{
    // Paso 1: Verificar que el archivo existe
    if (!file_exists($path)) {
        return;
    }

    // Paso 2: Leer todas las lineas del archivo
    // file() retorna un array: ['APP_ENV=development\n', 'JWT_SECRET=abc\n', ...]
    // FILE_IGNORE_NEW_LINES elimina el \n al final de cada linea
    // FILE_SKIP_EMPTY_LINES ignora lineas vacias
    $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);

    foreach ($lines as $line) {
        // Paso 3: Ignorar comentarios (lineas que empiezan con #)
        $line = trim($line);
        if ($line === '' || $line[0] === '#') {
            continue;
        }

        // Paso 4: Separar clave y valor por el primer signo =
        // strpos busca la posicion del primer =
        $equalPos = strpos($line, '=');
        if ($equalPos === false) {
            continue;
        }

        // Paso 5: Extraer clave y valor
        // substr($line, 0, $equalPos) = todo antes del =
        // substr($line, $equalPos + 1) = todo despues del =
        $key   = trim(substr($line, 0, $equalPos));
        $value = trim(substr($line, $equalPos + 1));

        // Paso 6: Eliminar comillas si las tiene ("valor" o 'valor')
        if (strlen($value) >= 2) {
            $first = $value[0];
            $last  = $value[strlen($value) - 1];
            if (($first === '"' && $last === '"') || ($first === "'" && $last === "'")) {
                $value = substr($value, 1, -1);
            }
        }

        // Paso 7: Registrar la variable en el entorno de PHP
        // putenv() la hace disponible via getenv()
        // $_ENV la hace disponible como superglobal
        putenv("{$key}={$value}");
        $_ENV[$key] = $value;
    }
}

/**
 * Lee una variable de entorno.
 *
 * Busca primero en getenv() (variables del sistema + .env cargadas),
 * y si no existe retorna el valor por defecto.
 *
 * Ejemplo de uso:
 *   env('JWT_SECRET')              -> 'cAmBiA_eStA...'
 *   env('NO_EXISTE', 'valor_por_defecto') -> 'valor_por_defecto'
 *
 * @param string $key     Nombre de la variable
 * @param string $default Valor por defecto si no existe
 * @return string
 */
function env(string $key, string $default = ''): string
{
    $value = getenv($key);

    // getenv() retorna false si la variable no existe
    if ($value === false) {
        return $default;
    }

    return $value;
}

/**
 * Verifica si el entorno actual es produccion.
 *
 * @return bool
 */
function isProduction(): bool
{
    return env('APP_ENV') === 'production';
}

// ============================================================
// CARGAR EL .env AUTOMATICAMENTE
// ============================================================
// dirname(__DIR__) = carpeta api/ (un nivel arriba de config/)
loadEnv(dirname(__DIR__) . '/.env');
