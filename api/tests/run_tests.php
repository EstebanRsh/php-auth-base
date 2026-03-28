<?php
/**
 * Archivo: run_tests.php
 * Ubicacion: api/tests/run_tests.php
 *
 * Test runner minimo en PHP puro. Reemplaza PHPUnit para el MVP.
 * Ejecuta todos los archivos *Test.php y reporta resultados.
 *
 * Como ejecutar:
 *   php api/tests/run_tests.php
 *
 * Funciones de PHP utilizadas:
 *   - glob:          https://www.php.net/manual/es/function.glob.php
 *     Busca archivos que coincidan con un patron (ej: *Test.php)
 *   - hrtime:        https://www.php.net/manual/es/function.hrtime.php
 *     Mide el tiempo de ejecucion con precision de nanosegundos
 *   - basename:      https://www.php.net/manual/es/function.basename.php
 *     Extrae el nombre del archivo de una ruta completa
 *   - error_reporting: https://www.php.net/manual/es/function.error-reporting.php
 *     Controla que tipo de errores se muestran
 *   - php_uname:     https://www.php.net/manual/es/function.php-uname.php
 *     Informacion del sistema operativo
 *
 * Colores ANSI (codigos de escape para la terminal):
 *   \033[32m = verde    (tests que pasan)
 *   \033[31m = rojo     (tests que fallan)
 *   \033[33m = amarillo (advertencias, titulos)
 *   \033[36m = cyan     (informacion)
 *   \033[1m  = negrita
 *   \033[0m  = resetear color (volver al default)
 *   Documentacion: https://en.wikipedia.org/wiki/ANSI_escape_code
 *
 * Relacionado con:
 *   - tests/ValidatorTest.php   -> se ejecuta desde aqui
 *   - tests/JwtServiceTest.php  -> se ejecuta desde aqui
 *   - tests/AuthServiceTest.php -> se ejecuta desde aqui
 */

declare(strict_types=1);

// ============================================================
// SUPRIMIR WARNINGS DE HEADERS
// ============================================================
// En terminal no existe un navegador, asi que setcookie() genera warnings.
// Los suprimimos porque no afectan la logica de los tests.
// E_ALL & ~E_WARNING = mostrar todos los errores EXCEPTO warnings
error_reporting(E_ALL & ~E_WARNING);

// ============================================================
// COLORES PARA LA TERMINAL
// ============================================================
// Estos codigos ANSI funcionan en la mayoria de terminales modernas:
// PowerShell, CMD (Windows 10+), Terminal de Mac, Linux
//
// Cada codigo empieza con \033[ (escape) y termina con m
// \033[0m resetea al color default

$colors = [
    'green'   => "\033[32m",
    'red'     => "\033[31m",
    'yellow'  => "\033[33m",
    'cyan'    => "\033[36m",
    'bold'    => "\033[1m",
    'dim'     => "\033[2m",
    'reset'   => "\033[0m",
];

// ============================================================
// MOTOR DE TESTS
// ============================================================

$totalTests  = 0;
$passedTests = 0;
$failedTests = 0;
$failures    = [];

/**
 * Ejecuta un test individual.
 *
 * Si la funcion no lanza excepcion, el test pasa (check verde).
 * Si lanza excepcion, el test falla (X roja).
 */
function test(string $description, callable $testFn): void
{
    global $totalTests, $passedTests, $failedTests, $failures, $colors;

    $totalTests++;

    try {
        $testFn();
        $passedTests++;
        echo "  {$colors['green']}PASS{$colors['reset']}  {$description}\n";
    } catch (\Throwable $e) {
        $failedTests++;
        $failures[] = [
            'test'    => $description,
            'message' => $e->getMessage(),
            'file'    => basename($e->getFile()),
            'line'    => $e->getLine(),
        ];
        echo "  {$colors['red']}FAIL{$colors['reset']}  {$description}\n";
        echo "  {$colors['dim']}      -> {$e->getMessage()}{$colors['reset']}\n";
    }
}

/**
 * Verifica que un valor sea true.
 */
function assert_true(bool $condition, string $message = 'Se esperaba true'): void
{
    if (!$condition) {
        throw new \RuntimeException($message);
    }
}

/**
 * Verifica que dos valores sean iguales (===).
 */
function assert_equals(mixed $expected, mixed $actual, string $message = ''): void
{
    if ($expected !== $actual) {
        $msg = $message ?: "Se esperaba " . var_export($expected, true)
            . " pero se obtuvo " . var_export($actual, true);
        throw new \RuntimeException($msg);
    }
}

/**
 * Verifica que un valor sea null.
 */
function assert_null(mixed $actual, string $message = 'Se esperaba null'): void
{
    if ($actual !== null) {
        throw new \RuntimeException($message);
    }
}

/**
 * Verifica que un valor NO sea null.
 */
function assert_not_null(mixed $actual, string $message = 'No se esperaba null'): void
{
    if ($actual === null) {
        throw new \RuntimeException($message);
    }
}

/**
 * Verifica que un array tenga una clave especifica.
 */
function assert_array_has_key(string $key, array $array, string $message = ''): void
{
    if (!array_key_exists($key, $array)) {
        $msg = $message ?: "Se esperaba la clave '{$key}' en el array";
        throw new \RuntimeException($msg);
    }
}

// ============================================================
// CARGAR DEPENDENCIAS
// ============================================================
$basePath = dirname(__DIR__);
require $basePath . '/config/env.php';
require $basePath . '/config/app.php';
require $basePath . '/src/Validation/Validator.php';
require $basePath . '/src/Service/JwtService.php';
require $basePath . '/src/Model/User.php';
require $basePath . '/src/Model/LoginAttempt.php';
require $basePath . '/src/Model/TokenBlacklist.php';
require $basePath . '/src/Service/AuthService.php';
require $basePath . '/src/Service/RateLimiter.php';
require $basePath . '/src/Service/CsrfService.php';
require $basePath . '/src/Service/RegisterService.php';

// ============================================================
// EJECUTAR TESTS
// ============================================================
echo "\n";
echo "  {$colors['bold']}{$colors['cyan']}============================================{$colors['reset']}\n";
echo "  {$colors['bold']}  LOGIN APP - Tests Unitarios{$colors['reset']}\n";
echo "  {$colors['cyan']}============================================{$colors['reset']}\n";
echo "  {$colors['dim']}  PHP " . PHP_VERSION . " | " . PHP_OS . "{$colors['reset']}\n";

$startTime = hrtime(true);

$testFiles = glob(__DIR__ . '/*Test.php');

foreach ($testFiles as $file) {
    echo "\n  {$colors['yellow']}" . basename($file) . "{$colors['reset']}\n\n";
    require $file;
}

$endTime  = hrtime(true);
$duration = ($endTime - $startTime) / 1_000_000;

// ============================================================
// REPORTE FINAL
// ============================================================
echo "\n";
echo "  {$colors['bold']}{$colors['cyan']}============================================{$colors['reset']}\n";

if ($failedTests === 0) {
    // Todo paso: banner verde
    echo "  {$colors['bold']}{$colors['green']}  TODOS LOS TESTS PASARON{$colors['reset']}\n";
} else {
    // Hubo fallas: banner rojo
    echo "  {$colors['bold']}{$colors['red']}  HAY TESTS FALLIDOS{$colors['reset']}\n";
}

echo "  {$colors['cyan']}============================================{$colors['reset']}\n\n";
echo "  {$colors['green']}Pasaron:  {$passedTests}{$colors['reset']}\n";
echo "  {$colors['red']}Fallaron: {$failedTests}{$colors['reset']}\n";
echo "  {$colors['cyan']}Total:    {$totalTests}{$colors['reset']}\n";
echo "  {$colors['dim']}Tiempo:   " . round($duration, 2) . " ms{$colors['reset']}\n";

if ($failedTests > 0) {
    echo "\n  {$colors['red']}{$colors['bold']}Tests Fallidos:{$colors['reset']}\n\n";
    foreach ($failures as $i => $f) {
        echo "  {$colors['red']}" . ($i + 1) . ") {$f['test']}{$colors['reset']}\n";
        echo "  {$colors['dim']}   {$f['message']}\n";
        echo "     {$f['file']}:{$f['line']}{$colors['reset']}\n\n";
    }
    exit(1);
}

echo "\n";
exit(0);
