<?php
/**
 * Archivo: AuthServiceTest.php
 * Ubicacion: api/tests/AuthServiceTest.php
 *
 * Tests unitarios para la clase AuthService.
 * Como AuthService depende del Model User (que necesita la BD),
 * creamos un "FakeUser" que simula las respuestas de la BD.
 * Asi probamos la logica de negocio SIN tocar la base de datos real.
 *
 * Concepto: Mock/Stub/Fake
 *   En testing, un "fake" es un objeto que reemplaza a otro real.
 *   FakeUser reemplaza a User: tiene los mismos metodos pero retorna
 *   datos predefinidos en vez de hacer queries a MySQL.
 *
 * Funciones de PHP utilizadas:
 *   - password_hash:  https://www.php.net/manual/es/function.password-hash.php
 *     Genera un hash bcrypt del password. Lo usamos para crear datos de prueba.
 *   - class_exists:   https://www.php.net/manual/es/function.class-exists.php
 *     Verifica si una clase ya fue definida (para no redeclararla)
 *
 * Relacionado con:
 *   - src/Service/AuthService.php -> la clase que estamos testeando
 *   - src/Model/User.php         -> la clase que estamos simulando con FakeUser
 *   - src/Service/JwtService.php  -> AuthService la usa internamente
 *   - tests/run_tests.php         -> ejecuta este archivo
 */

declare(strict_types=1);

// Simular IP del cliente para los tests
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';


// ============================================================
// FAKE USER MODEL (reemplaza al Model real sin tocar la BD)
// ============================================================

// class_exists evita el error "Cannot declare class FakeUser" si
// el archivo se carga mas de una vez
if (!class_exists('FakeUser')) {
    /**
     * Simula la clase User pero sin base de datos.
     *
     * En vez de hacer SELECT a MySQL, retorna datos predefinidos.
     * Tiene los mismos metodos que User (findByEmail, updateLastLogin)
     * para que AuthService no note la diferencia.
     *
     * Esto es posible porque AuthService recibe User por inyeccion
     * de dependencias (en el constructor). No le importa SI es el
     * User real o un FakeUser, mientras tenga los mismos metodos.
     */
    class FakeUser extends User
    {
        /**
         * Datos del usuario "en la BD".
         * Si es null, findByEmail retorna false (usuario no encontrado).
         */
        private array|null $fakeUserData;

        /**
         * Registra si se llamo a updateLastLogin y con que userId.
         * Esto nos permite verificar que AuthService actualiza el last_login.
         */
        public int|null $lastLoginUpdatedForId = null;

        /**
         * Constructor: no llama al padre (que necesita PDO).
         * Recibe los datos falsos que findByEmail debe retornar.
         */
        public function __construct(?array $userData)
        {
            // NO llamamos a parent::__construct($pdo)
            // porque no tenemos ni necesitamos una conexion a BD
            $this->fakeUserData = $userData;
        }

        /**
         * Simula buscar un usuario por email.
         * Retorna los datos falsos o false si no hay datos configurados.
         */
        public function findByEmail(string $email): array|false
        {
            if ($this->fakeUserData === null) {
                return false;
            }

            // Solo retorna datos si el email coincide
            if ($this->fakeUserData['email'] === $email) {
                return $this->fakeUserData;
            }

            return false;
        }

        /**
         * Simula actualizar el last_login.
         * En vez de hacer UPDATE en la BD, guarda el ID para verificar despues.
         */
        public function updateLastLogin(int $userId): void
        {
            $this->lastLoginUpdatedForId = $userId;
        }
    }
}

if (!class_exists('FakeLoginAttempt')) {
    /**
     * Simula la clase LoginAttempt sin base de datos.
     * Registra las llamadas en memoria para poder verificarlas en los tests.
     */
    class FakeLoginAttempt extends LoginAttempt
    {
        /** @var array Guarda todos los intentos registrados */
        public array $recordedAttempts = [];

        /** @var int Valor que retorna countRecentByEmail */
        public int $fakeEmailCount = 0;

        /** @var int Valor que retorna countRecentByIp */
        public int $fakeIpCount = 0;

        public function __construct()
        {
            // NO llamamos a parent::__construct($pdo)
        }

        public function record(string $email, string $ip, bool $success): void
        {
            $this->recordedAttempts[] = [
                'email'   => $email,
                'ip'      => $ip,
                'success' => $success,
            ];
        }

        public function countRecentByEmail(string $email, int $minutes): int
        {
            return $this->fakeEmailCount;
        }

        public function countRecentByIp(string $ip, int $minutes): int
        {
            return $this->fakeIpCount;
        }
    }
}
if (!class_exists('FakeTokenBlacklist')) {
    /**
     * Simula la clase TokenBlacklist sin base de datos.
     * Guarda tokens blacklisteados en un array en memoria.
     */
    class FakeTokenBlacklist extends TokenBlacklist
    {
        /** @var array Tokens blacklisteados (sus hashes) */
        public array $blacklistedTokens = [];

        public function __construct()
        {
            // NO llamamos a parent::__construct($pdo)
        }

        public function add(string $token, int $expiresAt): void
        {
            $this->blacklistedTokens[] = hash('sha256', $token);
        }

        public function isBlacklisted(string $token): bool
        {
            return in_array(hash('sha256', $token), $this->blacklistedTokens);
        }

        public function cleanup(): int
        {
            return 0;
        }
    }
}



// ============================================================
// DATOS DE PRUEBA
// ============================================================

// Crear un hash bcrypt real del password "12345678"
// Este es el mismo proceso que se usa al registrar un usuario
$testPasswordHash = password_hash('12345678', PASSWORD_BCRYPT, ['cost' => 12]);

// Datos del usuario de prueba (simula una fila de la BD)
$testUser = [
    'id'            => 1,
    'email'         => 'admin@test.com',
    'password_hash' => $testPasswordHash,
    'created_at'    => '2025-01-01 00:00:00',
    'last_login'    => null,
];

// ============================================================
// TESTS DE LOGIN EXITOSO
// ============================================================

test('Login exitoso con credenciales correctas', function () use ($testUser) {
    // Preparar: crear FakeUser con datos del usuario
    $fakeUser = new FakeUser($testUser);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    // Ejecutar: intentar login con email y password correctos
    $result = $authService->login('admin@test.com', '12345678');

    // Verificar: debe ser exitoso
    assert_true($result['success'], 'Login con credenciales correctas debe ser exitoso');
    assert_equals('Login exitoso', $result['message']);
    assert_not_null($result['user'], 'Debe retornar datos del usuario');
    assert_equals(1, $result['user']['id']);
    assert_equals('admin@test.com', $result['user']['email']);
});

test('Login exitoso no retorna el password_hash', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    $result = $authService->login('admin@test.com', '12345678');

    // SEGURIDAD: el password_hash NUNCA debe exponerse en la respuesta
    assert_true(
        !isset($result['user']['password_hash']),
        'El password_hash no debe estar en la respuesta'
    );
});

test('Login exitoso actualiza last_login', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    $authService->login('admin@test.com', '12345678');

    // Verificar que se llamo a updateLastLogin con el ID correcto
    assert_equals(
        1,
        $fakeUser->lastLoginUpdatedForId,
        'Debe actualizar last_login con el ID del usuario'
    );
});

// ============================================================
// TESTS DE LOGIN FALLIDO
// ============================================================

test('Login falla con email que no existe', function () {
    // FakeUser con null = no hay usuario en la BD
    $fakeUser = new FakeUser(null);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    $result = $authService->login('noexiste@test.com', '12345678');

    assert_true(!$result['success'], 'Login con email inexistente debe fallar');
    assert_equals('Credenciales invalidas', $result['message']);
    assert_null($result['user'], 'No debe retornar datos de usuario');
});

test('Login falla con password incorrecto', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    $result = $authService->login('admin@test.com', 'password_incorrecto');

    assert_true(!$result['success'], 'Login con password incorrecto debe fallar');
    assert_equals('Credenciales invalidas', $result['message']);
    assert_null($result['user']);
});

test('Mensaje de error es identico para email inexistente y password incorrecto', function () use ($testUser) {
    // SEGURIDAD: ambos errores deben mostrar el MISMO mensaje
    // Si fueran diferentes, un atacante podria descubrir que emails existen

    // Caso 1: email no existe
    $fakeNoUser = new FakeUser(null);
    $authService1 = new AuthService($fakeNoUser, new FakeLoginAttempt(), new FakeTokenBlacklist());
    $result1 = $authService1->login('noexiste@test.com', '12345678');

    // Caso 2: email existe pero password incorrecto
    $fakeUser = new FakeUser($testUser);
    $authService2 = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());
    $result2 = $authService2->login('admin@test.com', 'password_incorrecto');

    // Ambos mensajes deben ser EXACTAMENTE iguales
    assert_equals(
        $result1['message'],
        $result2['message'],
        'Los mensajes de error deben ser identicos para evitar enumeracion de usuarios'
    );
});

test('Login fallido no actualiza last_login', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    // Login con password incorrecto
    $authService->login('admin@test.com', 'password_incorrecto');

    // No debe haber llamado a updateLastLogin
    assert_null(
        $fakeUser->lastLoginUpdatedForId,
        'No debe actualizar last_login si el login falla'
    );
});

// ============================================================
// TESTS DE getCurrentUser
// ============================================================

test('getCurrentUser retorna null si no hay cookie JWT', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    // Asegurar que no hay cookie JWT
    unset($_COOKIE['jwt']);

    $result = $authService->getCurrentUser();

    assert_null($result, 'Sin cookie JWT debe retornar null');
});

test('getCurrentUser retorna null con token invalido', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    // Simular una cookie con token invalido
    $_COOKIE['jwt'] = 'token.invalido.falso';

    $result = $authService->getCurrentUser();

    assert_null($result, 'Token invalido debe retornar null');

    // Limpiar
    unset($_COOKIE['jwt']);
});

test('getCurrentUser retorna datos con token valido', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), new FakeTokenBlacklist());

    // Generar un token valido (como lo haria un login exitoso)
    $token = JwtService::generate(['sub' => 1, 'email' => 'admin@test.com']);

    // Simular que el navegador envia la cookie
    $_COOKIE['jwt'] = $token;

    $result = $authService->getCurrentUser();

    assert_not_null($result, 'Token valido debe retornar datos del usuario');
    assert_equals(1, $result['id']);
    assert_equals('admin@test.com', $result['email']);

    // Limpiar
    unset($_COOKIE['jwt']);
});


// ============================================================
// TESTS DE LOGIN ATTEMPT LOGGING
// ============================================================

test('Login exitoso registra el intento como exitoso', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $fakeLoginAttempt = new FakeLoginAttempt();
    $authService = new AuthService($fakeUser, $fakeLoginAttempt, new FakeTokenBlacklist());

    $authService->login('admin@test.com', '12345678');

    // Debe haber registrado exactamente 1 intento
    assert_equals(1, count($fakeLoginAttempt->recordedAttempts), 'Debe registrar 1 intento');
    // El intento debe ser exitoso
    assert_true($fakeLoginAttempt->recordedAttempts[0]['success'], 'Debe ser exitoso');
    assert_equals('admin@test.com', $fakeLoginAttempt->recordedAttempts[0]['email']);
});

test('Login fallido registra el intento como fallido', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $fakeLoginAttempt = new FakeLoginAttempt();
    $authService = new AuthService($fakeUser, $fakeLoginAttempt, new FakeTokenBlacklist());

    $authService->login('admin@test.com', 'password_incorrecto');

    assert_equals(1, count($fakeLoginAttempt->recordedAttempts), 'Debe registrar 1 intento');
    assert_true(!$fakeLoginAttempt->recordedAttempts[0]['success'], 'Debe ser fallido');
});

test('Login con email inexistente registra el intento', function () {
    $fakeUser = new FakeUser(null);
    $fakeLoginAttempt = new FakeLoginAttempt();
    $authService = new AuthService($fakeUser, $fakeLoginAttempt, new FakeTokenBlacklist());

    $authService->login('noexiste@test.com', '12345678');

    assert_equals(1, count($fakeLoginAttempt->recordedAttempts), 'Debe registrar el intento');
    assert_true(!$fakeLoginAttempt->recordedAttempts[0]['success'], 'Debe ser fallido');
    assert_equals('noexiste@test.com', $fakeLoginAttempt->recordedAttempts[0]['email']);
});

// ============================================================
// TESTS DE TOKEN BLACKLIST
// ============================================================

test('Logout blacklistea el token', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $fakeTokenBlacklist = new FakeTokenBlacklist();
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), $fakeTokenBlacklist);

    // Simular un token en la cookie (como si el usuario hubiera hecho login)
    $token = JwtService::generate(['sub' => 1, 'email' => 'admin@test.com']);
    $_COOKIE['jwt'] = $token;

    // Hacer logout
    $authService->logout();

    // El token debe estar en la blacklist
    assert_true(
        $fakeTokenBlacklist->isBlacklisted($token),
        'El token debe quedar blacklisteado despues del logout'
    );

    // Limpiar
    unset($_COOKIE['jwt']);
});

test('getCurrentUser rechaza token blacklisteado', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $fakeTokenBlacklist = new FakeTokenBlacklist();
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), $fakeTokenBlacklist);

    // Generar token y blacklistearlo
    $token = JwtService::generate(['sub' => 1, 'email' => 'admin@test.com']);
    $fakeTokenBlacklist->add($token, time() + 3600);

    // Simular que el navegador envia el token blacklisteado
    $_COOKIE['jwt'] = $token;

    $result = $authService->getCurrentUser();

    // Debe retornar null aunque el token sea valido (firma OK, no expirado)
    assert_null($result, 'Token blacklisteado debe ser rechazado por getCurrentUser');

    // Limpiar
    unset($_COOKIE['jwt']);
});

test('Logout sin cookie no falla', function () use ($testUser) {
    $fakeUser = new FakeUser($testUser);
    $fakeTokenBlacklist = new FakeTokenBlacklist();
    $authService = new AuthService($fakeUser, new FakeLoginAttempt(), $fakeTokenBlacklist);

    // Asegurar que no hay cookie
    unset($_COOKIE['jwt']);

    // No debe lanzar error
    $authService->logout();

    // La blacklist debe estar vacia (no habia token que blacklistear)
    assert_equals(0, count($fakeTokenBlacklist->blacklistedTokens),
        'Sin cookie, no debe blacklistear nada');
});
