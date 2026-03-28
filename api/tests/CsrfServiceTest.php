<?php
/**
 * Archivo: CsrfServiceTest.php
 * Ubicacion: api/tests/CsrfServiceTest.php
 *
 * Tests unitarios para la clase CsrfService.
 * Simula $_COOKIE y $_SERVER para probar la validacion CSRF.
 *
 * Relacionado con:
 *   - src/Service/CsrfService.php -> la clase que estamos testeando
 *   - tests/run_tests.php         -> ejecuta este archivo
 */

declare(strict_types=1);

// ============================================================
// TESTS DE CSRF
// ============================================================

test('CSRF valida cuando cookie y header coinciden', function () {
    $csrfService = new CsrfService();

    // Simular que la cookie y el header tienen el mismo valor
    $_COOKIE['csrf_token'] = 'abc123tokencsrf';
    $_SERVER['HTTP_X_CSRF_TOKEN'] = 'abc123tokencsrf';

    $result = $csrfService->validateRequest();

    assert_true($result, 'Cookie y header iguales deben ser validos');

    // Limpiar
    unset($_COOKIE['csrf_token'], $_SERVER['HTTP_X_CSRF_TOKEN']);
});

test('CSRF falla cuando cookie y header no coinciden', function () {
    $csrfService = new CsrfService();

    $_COOKIE['csrf_token'] = 'token_real';
    $_SERVER['HTTP_X_CSRF_TOKEN'] = 'token_falso';

    $result = $csrfService->validateRequest();

    assert_true(!$result, 'Cookie y header diferentes deben fallar');

    unset($_COOKIE['csrf_token'], $_SERVER['HTTP_X_CSRF_TOKEN']);
});

test('CSRF falla cuando no hay cookie', function () {
    $csrfService = new CsrfService();

    unset($_COOKIE['csrf_token']);
    $_SERVER['HTTP_X_CSRF_TOKEN'] = 'algun_token';

    $result = $csrfService->validateRequest();

    assert_true(!$result, 'Sin cookie CSRF debe fallar');

    unset($_SERVER['HTTP_X_CSRF_TOKEN']);
});

test('CSRF falla cuando no hay header', function () {
    $csrfService = new CsrfService();

    $_COOKIE['csrf_token'] = 'algun_token';
    unset($_SERVER['HTTP_X_CSRF_TOKEN']);

    $result = $csrfService->validateRequest();

    assert_true(!$result, 'Sin header X-CSRF-Token debe fallar');

    unset($_COOKIE['csrf_token']);
});

test('CSRF falla cuando ambos estan vacios', function () {
    $csrfService = new CsrfService();

    unset($_COOKIE['csrf_token'], $_SERVER['HTTP_X_CSRF_TOKEN']);

    $result = $csrfService->validateRequest();

    assert_true(!$result, 'Sin cookie ni header debe fallar');
});
