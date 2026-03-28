<?php
/**
 * Archivo: RateLimiterTest.php
 * Ubicacion: api/tests/RateLimiterTest.php
 *
 * Tests unitarios para la clase RateLimiter.
 * Usa FakeLoginAttempt (definido en AuthServiceTest.php) para simular
 * diferentes cantidades de intentos fallidos.
 *
 * Relacionado con:
 *   - src/Service/RateLimiter.php   -> la clase que estamos testeando
 *   - tests/AuthServiceTest.php     -> define FakeLoginAttempt
 *   - tests/run_tests.php           -> ejecuta este archivo
 */

declare(strict_types=1);

// ============================================================
// TESTS DE RATE LIMITING
// ============================================================

test('Permite login cuando no hay intentos fallidos previos', function () {
    $fakeLoginAttempt = new FakeLoginAttempt();
    // fakeEmailCount = 0 (default), fakeIpCount = 0 (default)
    $rateLimiter = new RateLimiter($fakeLoginAttempt);

    $result = $rateLimiter->check('admin@test.com', '127.0.0.1');

    assert_true($result['allowed'], 'Sin intentos previos, debe permitir');
    assert_null($result['retryAfter']);
    assert_null($result['reason']);
});

test('Permite login con intentos fallidos por debajo del limite', function () {
    $fakeLoginAttempt = new FakeLoginAttempt();
    $fakeLoginAttempt->fakeEmailCount = 4; // limite es 5
    $rateLimiter = new RateLimiter($fakeLoginAttempt);

    $result = $rateLimiter->check('admin@test.com', '127.0.0.1');

    assert_true($result['allowed'], 'Con 4 intentos (limite 5), debe permitir');
});

test('Bloquea login cuando email alcanza el limite', function () {
    $fakeLoginAttempt = new FakeLoginAttempt();
    $fakeLoginAttempt->fakeEmailCount = 5; // exactamente el limite
    $rateLimiter = new RateLimiter($fakeLoginAttempt);

    $result = $rateLimiter->check('admin@test.com', '127.0.0.1');

    assert_true(!$result['allowed'], 'Con 5 intentos (limite 5), debe bloquear');
    assert_not_null($result['retryAfter'], 'Debe indicar tiempo de espera');
    assert_not_null($result['reason'], 'Debe indicar motivo del bloqueo');
});

test('Bloquea login cuando email supera el limite', function () {
    $fakeLoginAttempt = new FakeLoginAttempt();
    $fakeLoginAttempt->fakeEmailCount = 10; // muy por encima del limite
    $rateLimiter = new RateLimiter($fakeLoginAttempt);

    $result = $rateLimiter->check('admin@test.com', '127.0.0.1');

    assert_true(!$result['allowed'], 'Con 10 intentos, debe bloquear');
});

test('Bloquea login cuando IP alcanza el limite', function () {
    $fakeLoginAttempt = new FakeLoginAttempt();
    $fakeLoginAttempt->fakeEmailCount = 0; // email OK
    $fakeLoginAttempt->fakeIpCount = 20;   // IP en el limite
    $rateLimiter = new RateLimiter($fakeLoginAttempt);

    $result = $rateLimiter->check('admin@test.com', '192.168.1.100');

    assert_true(!$result['allowed'], 'IP con 20 intentos debe ser bloqueada');
});

test('retryAfter es LOCKOUT_MINUTES convertido a segundos', function () {
    $fakeLoginAttempt = new FakeLoginAttempt();
    $fakeLoginAttempt->fakeEmailCount = 5;
    $rateLimiter = new RateLimiter($fakeLoginAttempt);

    $result = $rateLimiter->check('admin@test.com', '127.0.0.1');

    // LOCKOUT_MINUTES = 15, * 60 = 900 segundos
    assert_equals(LOCKOUT_MINUTES * 60, $result['retryAfter'],
        'retryAfter debe ser LOCKOUT_MINUTES * 60');
});

test('Email se verifica antes que IP', function () {
    // Si ambos estan en el limite, el mensaje debe ser sobre el email
    // (porque se verifica primero)
    $fakeLoginAttempt = new FakeLoginAttempt();
    $fakeLoginAttempt->fakeEmailCount = 5;
    $fakeLoginAttempt->fakeIpCount = 20;
    $rateLimiter = new RateLimiter($fakeLoginAttempt);

    $result = $rateLimiter->check('admin@test.com', '127.0.0.1');

    assert_true(!$result['allowed'], 'Debe estar bloqueado');
    // El reason debe mencionar "intentos fallidos" (mensaje de bloqueo por email)
    assert_true(
        str_contains($result['reason'], 'intentos fallidos'),
        'El motivo debe ser por intentos del email, no por IP'
    );
});
