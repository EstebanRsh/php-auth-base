<?php
/**
 * Archivo: RegisterServiceTest.php
 * Ubicacion: api/tests/RegisterServiceTest.php
 *
 * Tests unitarios para la clase RegisterService.
 * Usa FakeUser (definido en AuthServiceTest.php) extendido con
 * los metodos nuevos (emailExists, create).
 *
 * Relacionado con:
 *   - src/Service/RegisterService.php -> la clase que estamos testeando
 *   - tests/AuthServiceTest.php       -> define FakeUser base
 *   - tests/run_tests.php             -> ejecuta este archivo
 */

declare(strict_types=1);

// ============================================================
// FAKE USER PARA REGISTRO (extiende FakeUser con metodos nuevos)
// ============================================================

if (!class_exists('FakeUserForRegister')) {
    class FakeUserForRegister extends User
    {
        /** @var bool Simula si el email ya existe */
        public bool $fakeEmailExists = false;

        /** @var int ID que retorna create() */
        public int $fakeCreatedId = 1;

        /** @var array|null Datos del ultimo create() */
        public ?array $lastCreated = null;

        public function __construct()
        {
            // NO llamamos a parent::__construct($pdo)
        }

        public function emailExists(string $email): bool
        {
            return $this->fakeEmailExists;
        }

        public function create(string $email, string $passwordHash): int
        {
            $this->lastCreated = [
                'email'         => $email,
                'password_hash' => $passwordHash,
            ];
            return $this->fakeCreatedId;
        }

        public function findByEmail(string $email): array|false
        {
            return false;
        }

        public function updateLastLogin(int $userId): void
        {
        }
    }
}

// ============================================================
// TESTS DE REGISTRO
// ============================================================

test('Registro exitoso con datos validos', function () {
    $fakeUser = new FakeUserForRegister();
    $fakeUser->fakeEmailExists = false;
    $fakeUser->fakeCreatedId = 42;
    $registerService = new RegisterService($fakeUser);

    $result = $registerService->register('nuevo@test.com', 'password123');

    assert_true($result['success'], 'Registro debe ser exitoso');
    assert_equals('Usuario registrado exitosamente', $result['message']);
    assert_equals(42, $result['user']['id']);
    assert_equals('nuevo@test.com', $result['user']['email']);
});

test('Registro falla si el email ya existe', function () {
    $fakeUser = new FakeUserForRegister();
    $fakeUser->fakeEmailExists = true;
    $registerService = new RegisterService($fakeUser);

    $result = $registerService->register('admin@test.com', 'password123');

    assert_true(!$result['success'], 'Registro con email existente debe fallar');
    assert_equals('El email ya esta registrado', $result['message']);
    assert_null($result['user']);
});

test('Registro hashea el password con bcrypt', function () {
    $fakeUser = new FakeUserForRegister();
    $registerService = new RegisterService($fakeUser);

    $registerService->register('nuevo@test.com', 'mipassword123');

    // Verificar que se guardo un hash, no el password en texto plano
    assert_not_null($fakeUser->lastCreated, 'Debe haber creado un usuario');
    assert_true(
        $fakeUser->lastCreated['password_hash'] !== 'mipassword123',
        'El password NO debe guardarse en texto plano'
    );
    // Verificar que es un hash bcrypt valido (empieza con $2y$)
    assert_true(
        str_starts_with($fakeUser->lastCreated['password_hash'], '$2y$'),
        'El hash debe ser bcrypt (empezar con $2y$)'
    );
});

test('Registro no retorna el password_hash', function () {
    $fakeUser = new FakeUserForRegister();
    $registerService = new RegisterService($fakeUser);

    $result = $registerService->register('nuevo@test.com', 'password123');

    assert_true(
        !isset($result['user']['password_hash']),
        'La respuesta no debe contener el password_hash'
    );
});

test('Validacion de registro rechaza passwords que no coinciden', function () {
    $validator = new Validator();

    $result = $validator->validateRegister([
        'email'                 => 'test@test.com',
        'password'              => 'password123',
        'password_confirmation' => 'diferente123',
    ]);

    assert_null($result, 'Passwords diferentes deben fallar');
    $errors = $validator->getErrors();
    assert_array_has_key('password_confirmation', $errors);
});

test('Validacion de registro acepta passwords que coinciden', function () {
    $validator = new Validator();

    $result = $validator->validateRegister([
        'email'                 => 'test@test.com',
        'password'              => 'password123',
        'password_confirmation' => 'password123',
    ]);

    assert_not_null($result, 'Passwords iguales deben pasar');
    assert_equals('test@test.com', $result['email']);
});
