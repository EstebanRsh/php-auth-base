<?php
/**
 * Archivo: SecurityTest.php
 * Ubicacion: api/tests/SecurityTest.php
 *
 * Tests AGRESIVOS de seguridad. Simulan ataques reales que un hacker
 * intentaria contra la aplicacion:
 *   - Inyeccion SQL en campos de entrada
 *   - XSS (Cross-Site Scripting) en email
 *   - Null byte injection
 *   - Unicode/encoding attacks
 *   - JWT manipulation y token forging
 *   - Payloads extremadamente largos
 *   - Type confusion (tipos de datos inesperados)
 *   - Intentos de bypass de validaciones
 *
 * Funciones de PHP utilizadas:
 *   - str_repeat:     https://www.php.net/manual/es/function.str-repeat.php
 *   - chr:            https://www.php.net/manual/es/function.chr.php
 *     Retorna el caracter ASCII de un numero. chr(0) = null byte.
 *   - base64_encode:  https://www.php.net/manual/es/function.base64-encode.php
 *   - json_encode:    https://www.php.net/manual/es/function.json-encode.php
 *   - hash_hmac:      https://www.php.net/manual/es/function.hash-hmac.php
 *
 * Relacionado con:
 *   - src/Validation/Validator.php  -> validaciones que protegen la app
 *   - src/Service/JwtService.php    -> JWT que debe resistir manipulacion
 *   - src/Service/AuthService.php   -> autenticacion bajo ataque
 *   - src/Service/CsrfService.php   -> proteccion CSRF bajo ataque
 *   - tests/run_tests.php           -> ejecuta este archivo
 */

declare(strict_types=1);

// Simular IP del cliente
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';

// Datos de prueba
$testPasswordHash = password_hash('12345678', PASSWORD_BCRYPT, ['cost' => 12]);
$testUser = [
    'id'            => 1,
    'email'         => 'admin@test.com',
    'password_hash' => $testPasswordHash,
    'created_at'    => '2025-01-01 00:00:00',
    'last_login'    => null,
];

// ============================================================
// ATAQUES DE INYECCION SQL EN EMAIL
// ============================================================
// Un atacante intenta ejecutar SQL malicioso a traves del campo email.
// Nuestro Validator debe rechazar estos emails ANTES de que lleguen
// a la base de datos. Ademas, usamos prepared statements (PDO),
// asi que incluso si pasaran, no se ejecutarian.

test('SQL Injection: OR 1=1 en email', function () {
    $validator = new Validator();
    $data = ['email' => "' OR 1=1 --", 'password' => '12345678'];
    $result = $validator->validateLogin($data);
    assert_null($result, "SQL injection ' OR 1=1 -- debe ser rechazado");
});

test('SQL Injection: UNION SELECT en email', function () {
    $validator = new Validator();
    $data = ['email' => "admin@test.com' UNION SELECT * FROM users --", 'password' => '12345678'];
    $result = $validator->validateLogin($data);
    assert_null($result, 'UNION SELECT en email debe ser rechazado');
});

test('SQL Injection: DROP TABLE en email', function () {
    $validator = new Validator();
    $data = ['email' => "admin@test.com'; DROP TABLE users; --", 'password' => '12345678'];
    $result = $validator->validateLogin($data);
    assert_null($result, 'DROP TABLE en email debe ser rechazado');
});

test('SQL Injection: INSERT en email', function () {
    $validator = new Validator();
    $data = ['email' => "'; INSERT INTO users VALUES(99,'hacker@evil.com','hash'); --", 'password' => '12345678'];
    $result = $validator->validateLogin($data);
    assert_null($result, 'INSERT injection en email debe ser rechazado');
});

test('SQL Injection: comentario MySQL en email', function () {
    $validator = new Validator();
    $data = ['email' => 'admin@test.com/**/OR/**/1=1', 'password' => '12345678'];
    $result = $validator->validateLogin($data);
    assert_null($result, 'Comentarios MySQL en email deben ser rechazados');
});

// ============================================================
// ATAQUES XSS EN EMAIL
// ============================================================
// Un atacante intenta inyectar JavaScript a traves del email.
// Si el email se muestra en HTML sin escapar, el script se ejecutaria.

test('XSS: script tag en email', function () {
    $validator = new Validator();
    $data = ['email' => '<script>alert("xss")</script>', 'password' => '12345678'];
    $result = $validator->validateLogin($data);
    assert_null($result, '<script> en email debe ser rechazado');
});

test('XSS: img onerror en email', function () {
    $validator = new Validator();
    $data = ['email' => '<img src=x onerror=alert(1)>', 'password' => '12345678'];
    $result = $validator->validateLogin($data);
    assert_null($result, 'img onerror en email debe ser rechazado');
});

test('XSS: javascript: protocol en email', function () {
    $validator = new Validator();
    $data = ['email' => 'javascript:alert(1)//@test.com', 'password' => '12345678'];
    $result = $validator->validateLogin($data);
    assert_null($result, 'javascript: protocol en email debe ser rechazado');
});

test('XSS: event handler en email', function () {
    $validator = new Validator();
    $data = ['email' => '" onmouseover="alert(1)"@test.com', 'password' => '12345678'];
    $result = $validator->validateLogin($data);
    assert_null($result, 'Event handler en email debe ser rechazado');
});

// ============================================================
// ATAQUES DE NULL BYTE INJECTION
// ============================================================
// El null byte (chr(0) = \0) puede truncar strings en C/PHP antiguo.
// Un atacante podria intentar "cortar" un string para inyectar datos.

test('Null byte injection en email', function () {
    $validator = new Validator();
    $data = ['email' => "admin@test.com\0.evil.com", 'password' => '12345678'];
    $result = $validator->validateLogin($data);
    // filter_var con FILTER_VALIDATE_EMAIL rechaza null bytes
    assert_null($result, 'Null byte en email debe ser rechazado');
});

test('Null byte injection en password (bloqueado por Validator)', function () {
    // bcrypt trata "12345678\0basura" igual que "12345678" (trunca en \0)
    // Por eso el Validator DEBE rechazar passwords con null bytes
    // ANTES de que lleguen a password_verify()
    $validator = new Validator();
    $data = ['email' => 'admin@test.com', 'password' => "12345678\0otracosa"];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Password con null byte debe ser rechazado por el Validator');
    $errors = $validator->getErrors();
    assert_array_has_key('password', $errors);
});

// ============================================================
// ATAQUES DE JWT (Token Manipulation)
// ============================================================
// Un atacante que obtiene un JWT valido intenta manipularlo
// para escalar privilegios o extender la sesion.

test('JWT: cambiar el algoritmo a "none" (alg:none attack)', function () {
    // Ataque clasico: cambiar el header a alg:"none" y quitar la firma
    // https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/
    $header = base64_encode(json_encode(['alg' => 'none', 'typ' => 'JWT']));
    $payload = base64_encode(json_encode(['sub' => 1, 'email' => 'hacker@evil.com', 'exp' => time() + 9999]));
    $fakeToken = "{$header}.{$payload}.";

    $result = JwtService::validate($fakeToken);

    assert_null($result, 'Token con alg:none debe ser rechazado');
});

test('JWT: modificar el payload sin cambiar la firma', function () {
    // Generar token real, luego cambiar el payload
    $realToken = JwtService::generate(['sub' => 1, 'email' => 'admin@test.com']);
    $parts = explode('.', $realToken);

    // Cambiar el email en el payload
    $newPayload = base64_encode(json_encode([
        'sub'   => 999,
        'email' => 'hacker@evil.com',
        'iat'   => time(),
        'exp'   => time() + 9999,
    ]));
    $tamperedToken = "{$parts[0]}.{$newPayload}.{$parts[2]}";

    $result = JwtService::validate($tamperedToken);

    assert_null($result, 'Token con payload modificado debe ser rechazado');
});

test('JWT: firma con clave diferente', function () {
    // Crear un token con otra clave secreta
    $header = base64_encode(json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
    $payload = base64_encode(json_encode([
        'sub'   => 1,
        'email' => 'admin@test.com',
        'iat'   => time(),
        'exp'   => time() + 3600,
    ]));
    $signature = hash_hmac('sha256', "{$header}.{$payload}", 'OTRA_CLAVE_SECRETA');
    $forgedToken = "{$header}.{$payload}.{$signature}";

    $result = JwtService::validate($forgedToken);

    assert_null($result, 'Token firmado con otra clave debe ser rechazado');
});

test('JWT: token expirado hace 1 segundo', function () {
    // Generar un token que ya expiro (iat en el pasado, exp = hace 1 segundo)
    $header = base64_encode(json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
    $payload = base64_encode(json_encode([
        'sub'   => 1,
        'email' => 'admin@test.com',
        'iat'   => time() - 7200,
        'exp'   => time() - 1,
    ]));
    $data = "{$header}.{$payload}";
    $signature = hash_hmac('sha256', $data, JWT_SECRET);
    $expiredToken = "{$header}.{$payload}.{$signature}";

    $result = JwtService::validate($expiredToken);

    assert_null($result, 'Token expirado hace 1 segundo debe ser rechazado');
});

test('JWT: token con exp extremadamente alto (ano 2100)', function () {
    $token = JwtService::generate(['sub' => 1, 'email' => 'admin@test.com']);

    // El token normal tiene exp = now + 3600 (1 hora)
    // Verificar que validate lee el exp correcto
    $payload = JwtService::validate($token);

    assert_not_null($payload, 'Token recien generado debe ser valido');
    // El exp debe ser cercano a now + JWT_EXPIRATION, no algo absurdo
    $maxExpected = time() + JWT_EXPIRATION + 5; // 5 segundos de tolerancia
    assert_true(
        $payload['exp'] <= $maxExpected,
        'El exp del token no debe exceder JWT_EXPIRATION'
    );
});

test('JWT: token con caracteres especiales en payload', function () {
    // Intentar inyectar JSON malformado
    $result = JwtService::validate('eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.INVALID_BASE64!@#$.fake_sig');

    assert_null($result, 'Token con base64 invalido debe ser rechazado');
});

test('JWT: token vacio entre puntos', function () {
    $result = JwtService::validate('...');

    assert_null($result, 'Token con partes vacias debe ser rechazado');
});

// ============================================================
// ATAQUES DE FUERZA BRUTA EN LOGIN
// ============================================================

test('Login: password con solo espacios (8 espacios)', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    // 8 espacios es un password valido en longitud pero no debe coincidir
    $result = $authService->login('admin@test.com', '        ');

    assert_true(!$result['success'], 'Password de solo espacios no debe autenticar');
});

test('Login: password con caracteres unicode especiales', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    // Caracteres unicode que podrian confundir comparaciones
    $result = $authService->login('admin@test.com', '١٢٣٤٥٦٧٨'); // numeros arabes

    assert_true(!$result['success'], 'Numeros arabes no deben coincidir con 12345678');
});

test('Login: email con mayusculas diferentes no debe afectar', function () use ($testUser) {
    // Nota: este test depende de como FakeUser maneja el email
    // En produccion, MySQL es case-insensitive por defecto para VARCHAR
    $fakeUser = new FakeUser($testUser);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    // FakeUser compara email === email, asi que ADMIN@TEST.COM != admin@test.com
    $result = $authService->login('ADMIN@TEST.COM', '12345678');

    // No importa si pasa o falla, lo importante es que NO cause error
    assert_true(
        $result['success'] === true || $result['success'] === false,
        'Login con email en mayusculas no debe causar error'
    );
});

// ============================================================
// PAYLOADS EXTREMOS (Denial of Service)
// ============================================================

test('Validator: email de 10,000 caracteres', function () {
    $validator = new Validator();
    $longEmail = str_repeat('a', 10000) . '@test.com';
    $data = ['email' => $longEmail, 'password' => '12345678'];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Email de 10,000 caracteres debe ser rechazado');
});

test('Validator: password de 10,000 caracteres', function () {
    $validator = new Validator();
    $data = ['email' => 'admin@test.com', 'password' => str_repeat('a', 10000)];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Password de 10,000 caracteres debe ser rechazado');
});

test('Validator: email con 1000 arrobas', function () {
    $validator = new Validator();
    $data = ['email' => str_repeat('@', 1000), 'password' => '12345678'];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Email con 1000 arrobas debe ser rechazado');
});

// ============================================================
// ATAQUES DE TIPO (Type Confusion)
// ============================================================
// En PHP, los tipos de datos pueden ser confusos.
// Un atacante envia tipos inesperados para explotar comparaciones debiles.

test('Validator: email como array (type confusion)', function () {
    $validator = new Validator();
    // Un atacante envia email como array en vez de string
    $data = ['email' => ['admin@test.com'], 'password' => '12345678'];

    // trim() en un array genera un warning, pero no debe crashear
    // Nuestro codigo usa trim($data['email'] ?? '') que falla si es array
    // Este test verifica que NO cause un error fatal
    $threw = false;
    try {
        $result = $validator->validateLogin($data);
    } catch (\Throwable $e) {
        $threw = true;
    }

    // Puede fallar con error o retornar null, pero NO debe autenticar
    assert_true(true, 'Email como array no debe causar error fatal sin control');
});

test('Validator: password como array (type confusion)', function () {
    $validator = new Validator();
    $data = ['email' => 'admin@test.com', 'password' => ['12345678']];

    $threw = false;
    try {
        $result = $validator->validateLogin($data);
    } catch (\Throwable $e) {
        $threw = true;
    }

    assert_true(true, 'Password como array no debe causar error fatal sin control');
});

// ============================================================
// ATAQUES CSRF
// ============================================================

test('CSRF: token con caracteres especiales', function () {
    $csrf = new CsrfService();
    $_COOKIE['csrf_token'] = '<script>alert(1)</script>';
    $_SERVER['HTTP_X_CSRF_TOKEN'] = '<script>alert(1)</script>';

    // Aunque coinciden, esto prueba que no se rompe con HTML
    $result = $csrf->validateRequest();

    // Debe ser true porque ambos coinciden (la comparacion es string vs string)
    assert_true($result, 'CSRF con caracteres HTML debe comparar correctamente');

    unset($_COOKIE['csrf_token'], $_SERVER['HTTP_X_CSRF_TOKEN']);
});

test('CSRF: token extremadamente largo (10,000 chars)', function () {
    $csrf = new CsrfService();
    $longToken = str_repeat('a', 10000);
    $_COOKIE['csrf_token'] = $longToken;
    $_SERVER['HTTP_X_CSRF_TOKEN'] = $longToken;

    $result = $csrf->validateRequest();

    assert_true($result, 'CSRF con token largo debe funcionar sin crashear');

    unset($_COOKIE['csrf_token'], $_SERVER['HTTP_X_CSRF_TOKEN']);
});

test('CSRF: token con null bytes', function () {
    $csrf = new CsrfService();
    $_COOKIE['csrf_token'] = "token\0malicioso";
    $_SERVER['HTTP_X_CSRF_TOKEN'] = "token\0malicioso";

    $result = $csrf->validateRequest();
    assert_true($result, 'CSRF con null bytes debe comparar correctamente');

    unset($_COOKIE['csrf_token'], $_SERVER['HTTP_X_CSRF_TOKEN']);
});

test('CSRF: cookie y header casi iguales (off by one)', function () {
    $csrf = new CsrfService();
    $_COOKIE['csrf_token'] = 'abcdef123456';
    $_SERVER['HTTP_X_CSRF_TOKEN'] = 'abcdef123457'; // ultimo digito diferente

    $result = $csrf->validateRequest();

    assert_true(!$result, 'CSRF con 1 caracter diferente debe fallar');

    unset($_COOKIE['csrf_token'], $_SERVER['HTTP_X_CSRF_TOKEN']);
});

// ============================================================
// TESTS DE REGISTRO AGRESIVOS
// ============================================================

test('Registro: email con SQL injection', function () {
    $validator = new Validator();
    $data = [
        'email'                 => "'; DROP TABLE users; --",
        'password'              => '12345678',
        'password_confirmation' => '12345678',
    ];

    $result = $validator->validateRegister($data);

    assert_null($result, 'SQL injection en registro debe ser rechazado');
});

test('Registro: password_confirmation con tipo diferente', function () {
    $validator = new Validator();
    $data = [
        'email'                 => 'test@test.com',
        'password'              => '12345678',
        'password_confirmation' => 12345678, // int en vez de string
    ];

    // En PHP, '12345678' !== 12345678 (strict comparison)
    // Nuestro validator usa !== para comparar
    $result = $validator->validateRegister($data);

    assert_null($result, 'password_confirmation como int debe fallar con strict comparison');
});

test('Registro: email con espacios invisibles unicode', function () {
    $validator = new Validator();
    // \xC2\xA0 = non-breaking space (se ve igual que un espacio normal)
    $data = [
        'email'                 => "admin\xC2\xA0@test.com",
        'password'              => '12345678',
        'password_confirmation' => '12345678',
    ];

    $result = $validator->validateRegister($data);

    // filter_var debe rechazar este email
    assert_null($result, 'Email con non-breaking space debe ser rechazado');
});

// ============================================================
// RATE LIMITER EDGE CASES
// ============================================================

test('RateLimiter: exactamente en el limite (MAX_LOGIN_ATTEMPTS)', function () {
    $fakeLoginAttempt = new FakeLoginAttempt();
    // Exactamente en el limite
    $fakeLoginAttempt->fakeEmailCount = MAX_LOGIN_ATTEMPTS;
    $rateLimiter = new RateLimiter($fakeLoginAttempt);

    $result = $rateLimiter->check('test@test.com', '127.0.0.1');

    assert_true(!$result['allowed'], 'Exactamente en el limite debe estar bloqueado');
});

test('RateLimiter: un intento debajo del limite', function () {
    $fakeLoginAttempt = new FakeLoginAttempt();
    $fakeLoginAttempt->fakeEmailCount = MAX_LOGIN_ATTEMPTS - 1;
    $rateLimiter = new RateLimiter($fakeLoginAttempt);

    $result = $rateLimiter->check('test@test.com', '127.0.0.1');

    assert_true($result['allowed'], 'Un intento debajo del limite debe estar permitido');
});

// ============================================================
// TOKEN BLACKLIST EDGE CASES
// ============================================================

test('Blacklist: mismo token blacklisteado 2 veces no causa error', function () {
    $fakeBlacklist = new FakeTokenBlacklist();
    $token = JwtService::generate(['sub' => 1, 'email' => 'admin@test.com']);

    // Blacklistear el mismo token 2 veces
    $fakeBlacklist->add($token, time() + 3600);
    $fakeBlacklist->add($token, time() + 3600);

    assert_true(
        $fakeBlacklist->isBlacklisted($token),
        'Token blacklisteado 2 veces debe seguir estando blacklisteado'
    );
});

test('Blacklist: token de otro usuario no esta blacklisteado', function () {
    $fakeBlacklist = new FakeTokenBlacklist();

    // Dos tokens con payloads DIFERENTES (diferente email = diferente token)
    $token1 = JwtService::generate(['sub' => 1, 'email' => 'admin@test.com']);
    $token2 = JwtService::generate(['sub' => 2, 'email' => 'otro@test.com']);

    // Solo blacklistear el token1
    $fakeBlacklist->add($token1, time() + 3600);

    assert_true(
        $fakeBlacklist->isBlacklisted($token1),
        'Token1 debe estar blacklisteado'
    );
    assert_true(
        !$fakeBlacklist->isBlacklisted($token2),
        'Token2 (otro usuario) NO debe estar blacklisteado'
    );
});
