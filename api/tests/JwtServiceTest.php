<?php
/**
 * Archivo: JwtServiceTest.php
 * Ubicacion: api/tests/JwtServiceTest.php
 *
 * Tests unitarios para la clase JwtService.
 * Verifica que la generacion y validacion de JWT funcione correctamente:
 *   - Generar un token con payload valido
 *   - Validar un token correcto y extraer su payload
 *   - Rechazar tokens expirados
 *   - Rechazar tokens manipulados (firma invalida)
 *   - Rechazar tokens con formato incorrecto
 *
 * Funciones de PHP utilizadas:
 *   - explode:       https://www.php.net/manual/es/function.explode.php
 *     Divide un string en partes usando un separador
 *   - substr_count:  https://www.php.net/manual/es/function.substr_count.php
 *     Cuenta cuantas veces aparece un substring en un string
 *   - is_array:      https://www.php.net/manual/es/function.is-array.php
 *     Verifica si una variable es un array
 *   - sleep:         https://www.php.net/manual/es/function.sleep.php
 *     Pausa la ejecucion N segundos (para probar expiracion)
 *
 * Relacionado con:
 *   - src/Service/JwtService.php -> la clase que estamos testeando
 *   - config/app.php            -> JWT_SECRET y JWT_EXPIRATION
 *   - tests/run_tests.php       -> ejecuta este archivo
 */

declare(strict_types=1);

// ============================================================
// TESTS DE GENERACION
// ============================================================

test('Genera un token JWT con formato correcto (3 partes separadas por punto)', function () {
    // Preparar: datos del usuario para incluir en el token
    $payload = ['sub' => 1, 'email' => 'admin@test.com'];

    // Ejecutar: generar el token
    $token = JwtService::generate($payload);

    // Verificar: el token debe tener exactamente 2 puntos (3 partes)
    // Formato: header.payload.signature
    assert_equals(2, substr_count($token, '.'), 'El token debe tener 3 partes separadas por puntos');
});

test('El token generado contiene los datos del payload', function () {
    $payload = ['sub' => 1, 'email' => 'admin@test.com'];

    $token = JwtService::generate($payload);

    // Validar el token y extraer el payload
    $decoded = JwtService::validate($token);

    assert_not_null($decoded, 'El token recien generado debe ser valido');
    assert_equals(1, $decoded['sub'], 'El sub debe ser 1');
    assert_equals('admin@test.com', $decoded['email'], 'El email debe coincidir');
});

test('El token generado incluye iat (issued at)', function () {
    $payload = ['sub' => 1, 'email' => 'admin@test.com'];

    $token = JwtService::generate($payload);
    $decoded = JwtService::validate($token);

    // iat = timestamp de cuando se creo el token
    assert_array_has_key('iat', $decoded, 'El payload debe incluir iat');
    // iat debe ser un timestamp cercano al tiempo actual (tolerancia de 5 segundos)
    assert_true(
        abs(time() - $decoded['iat']) < 5,
        'iat debe ser cercano al tiempo actual'
    );
});

test('El token generado incluye exp (expiration)', function () {
    $payload = ['sub' => 1, 'email' => 'admin@test.com'];

    $token = JwtService::generate($payload);
    $decoded = JwtService::validate($token);

    // exp = timestamp de cuando expira (iat + JWT_EXPIRATION)
    assert_array_has_key('exp', $decoded, 'El payload debe incluir exp');
    assert_true(
        $decoded['exp'] > time(),
        'exp debe estar en el futuro'
    );
    // exp debe ser aproximadamente iat + JWT_EXPIRATION (3600 segundos)
    assert_true(
        abs($decoded['exp'] - $decoded['iat'] - JWT_EXPIRATION) < 5,
        'exp debe ser iat + JWT_EXPIRATION'
    );
});

// ============================================================
// TESTS DE VALIDACION EXITOSA
// ============================================================

test('Valida correctamente un token recien generado', function () {
    $payload = ['sub' => 42, 'email' => 'user@mail.com'];

    $token = JwtService::generate($payload);
    $decoded = JwtService::validate($token);

    assert_not_null($decoded, 'Token recien generado debe ser valido');
    assert_equals(42, $decoded['sub']);
    assert_equals('user@mail.com', $decoded['email']);
});

// ============================================================
// TESTS DE RECHAZO (SEGURIDAD)
// ============================================================

test('Rechaza un token con firma manipulada', function () {
    $payload = ['sub' => 1, 'email' => 'admin@test.com'];
    $token = JwtService::generate($payload);

    // Separar el token en sus 3 partes
    $parts = explode('.', $token);

    // Modificar la firma (ultima parte): cambiar el ultimo caracter
    // Esto simula que alguien intento alterar el token
    $parts[2] = $parts[2] . 'MANIPULADO';

    // Rearmar el token con la firma alterada
    $manipulatedToken = implode('.', $parts);

    $result = JwtService::validate($manipulatedToken);

    assert_null($result, 'Token con firma manipulada debe ser rechazado');
});

test('Rechaza un token con payload manipulado', function () {
    $payload = ['sub' => 1, 'email' => 'admin@test.com'];
    $token = JwtService::generate($payload);

    // Separar las 3 partes
    $parts = explode('.', $token);

    // Crear un payload falso (intentar escalar privilegios cambiando el sub)
    // base64url encode de un JSON con sub diferente
    $fakePayload = rtrim(strtr(base64_encode(json_encode([
        'sub'   => 999,
        'email' => 'hacker@evil.com',
        'iat'   => time(),
        'exp'   => time() + 3600,
    ])), '+/', '-_'), '=');

    // Reemplazar el payload pero mantener la firma original
    $parts[1] = $fakePayload;
    $manipulatedToken = implode('.', $parts);

    $result = JwtService::validate($manipulatedToken);

    assert_null($result, 'Token con payload manipulado debe ser rechazado');
});

test('Rechaza un token con formato incorrecto (sin puntos)', function () {
    $result = JwtService::validate('esto-no-es-un-jwt');

    assert_null($result, 'String sin puntos debe ser rechazado');
});

test('Rechaza un token con solo 2 partes', function () {
    $result = JwtService::validate('parte1.parte2');

    assert_null($result, 'Token con solo 2 partes debe ser rechazado');
});

test('Rechaza un token con 4 partes', function () {
    $result = JwtService::validate('parte1.parte2.parte3.parte4');

    assert_null($result, 'Token con 4 partes debe ser rechazado');
});

test('Rechaza un string vacio', function () {
    $result = JwtService::validate('');

    assert_null($result, 'String vacio debe ser rechazado');
});

test('Rechaza un token expirado', function () {
    // Crear un payload con expiracion en el pasado
    // Para esto, generamos el token manualmente simulando que ya expiro
    $header = rtrim(strtr(base64_encode(json_encode([
        'alg' => 'HS256',
        'typ' => 'JWT',
    ])), '+/', '-_'), '=');

    $payload = rtrim(strtr(base64_encode(json_encode([
        'sub'   => 1,
        'email' => 'admin@test.com',
        'iat'   => time() - 7200,  // hace 2 horas
        'exp'   => time() - 3600,  // expiro hace 1 hora
    ])), '+/', '-_'), '=');

    // Firmar correctamente (misma logica que JwtService)
    $signature = rtrim(strtr(base64_encode(
        hash_hmac('sha256', "{$header}.{$payload}", JWT_SECRET, true)
    ), '+/', '-_'), '=');

    $expiredToken = "{$header}.{$payload}.{$signature}";

    $result = JwtService::validate($expiredToken);

    assert_null($result, 'Token expirado debe ser rechazado');
});

// ============================================================
// TESTS DE CONSISTENCIA
// ============================================================

test('Dos tokens generados con el mismo payload son diferentes (por iat/exp)', function () {
    $payload = ['sub' => 1, 'email' => 'admin@test.com'];

    $token1 = JwtService::generate($payload);
    // Esperar 1 segundo para que el timestamp cambie
    sleep(1);
    $token2 = JwtService::generate($payload);

    // Deben ser diferentes porque iat y exp cambian con el tiempo
    assert_true($token1 !== $token2, 'Dos tokens generados en momentos diferentes deben ser distintos');
});

test('Un token generado con secret X no valida con secret Y', function () {
    // Este test verifica que el secret es fundamental para la firma
    $payload = ['sub' => 1, 'email' => 'admin@test.com'];

    // Generar token con el secret actual (JWT_SECRET)
    $token = JwtService::generate($payload);

    // Separar las partes
    $parts = explode('.', $token);

    // Recalcular la firma con un secret DIFERENTE
    $wrongSignature = rtrim(strtr(base64_encode(
        hash_hmac('sha256', "{$parts[0]}.{$parts[1]}", 'SECRET_INCORRECTO_12345678901234', true)
    ), '+/', '-_'), '=');

    // Rearmar el token con la firma incorrecta
    $wrongToken = "{$parts[0]}.{$parts[1]}.{$wrongSignature}";

    $result = JwtService::validate($wrongToken);

    assert_null($result, 'Token firmado con otro secret debe ser rechazado');
});
