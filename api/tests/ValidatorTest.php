<?php
/**
 * Archivo: ValidatorTest.php
 * Ubicacion: api/tests/ValidatorTest.php
 *
 * Tests unitarios para la clase Validator.
 * Verifica que las reglas de validacion funcionen correctamente:
 *   - Email: requerido, formato valido, max 255 caracteres
 *   - Password: requerido, min 8, max 72 caracteres
 *
 * Funciones de PHP utilizadas:
 *   - str_repeat: https://www.php.net/manual/es/function.str-repeat.php
 *     Repite un string N veces. Ejemplo: str_repeat('a', 5) = "aaaaa"
 *     Lo usamos para generar strings largos (ej: email de 256 caracteres)
 *
 * Relacionado con:
 *   - src/Validation/Validator.php -> la clase que estamos testeando
 *   - tests/run_tests.php         -> ejecuta este archivo
 */

declare(strict_types=1);

// ============================================================
// TESTS DE EMAIL
// ============================================================

test('Email valido pasa la validacion', function () {
    // Preparar: crear un Validator nuevo y datos validos
    $validator = new Validator();
    $data = ['email' => 'admin@test.com', 'password' => '12345678'];

    // Ejecutar: validar los datos
    $result = $validator->validateLogin($data);

    // Verificar: debe retornar un array (no null)
    assert_not_null($result, 'Datos validos deberian retornar un array');
    assert_equals('admin@test.com', $result['email']);
});

test('Email vacio retorna error', function () {
    $validator = new Validator();
    $data = ['email' => '', 'password' => '12345678'];

    $result = $validator->validateLogin($data);

    // Debe retornar null (hay errores)
    assert_null($result, 'Email vacio deberia fallar');

    // Verificar que el error es sobre el email
    $errors = $validator->getErrors();
    assert_array_has_key('email', $errors);
    assert_equals('El email es obligatorio', $errors['email']);
});

test('Email sin campo retorna error', function () {
    $validator = new Validator();
    // No incluimos la clave 'email' en el array
    $data = ['password' => '12345678'];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Email faltante deberia fallar');
    $errors = $validator->getErrors();
    assert_array_has_key('email', $errors);
});

test('Email con formato invalido retorna error', function () {
    $validator = new Validator();
    $data = ['email' => 'esto-no-es-email', 'password' => '12345678'];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Email invalido deberia fallar');
    $errors = $validator->getErrors();
    assert_array_has_key('email', $errors);
    assert_equals('El formato del email no es valido', $errors['email']);
});

test('Email sin arroba retorna error', function () {
    $validator = new Validator();
    $data = ['email' => 'admintest.com', 'password' => '12345678'];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Email sin @ deberia fallar');
});

test('Email sin dominio retorna error', function () {
    $validator = new Validator();
    $data = ['email' => 'admin@', 'password' => '12345678'];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Email sin dominio deberia fallar');
});

test('Email mayor a 255 caracteres retorna error', function () {
    $validator = new Validator();
    // str_repeat('a', 250) genera "aaa...a" (250 letras)
    // + "@test.com" (9 caracteres) = 259 caracteres total
    $longEmail = str_repeat('a', 250) . '@test.com';
    $data = ['email' => $longEmail, 'password' => '12345678'];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Email de 259 caracteres deberia fallar');
    $errors = $validator->getErrors();
    assert_equals('El email no puede superar 255 caracteres', $errors['email']);
});

test('Email con espacios se limpia con trim', function () {
    $validator = new Validator();
    // Espacios al inicio y al final
    $data = ['email' => '  admin@test.com  ', 'password' => '12345678'];

    $result = $validator->validateLogin($data);

    // trim() deberia limpiar los espacios y el email deberia ser valido
    assert_not_null($result, 'Email con espacios deberia pasar despues de trim');
    assert_equals('admin@test.com', $result['email']);
});

// ============================================================
// TESTS DE PASSWORD
// ============================================================

test('Password valido pasa la validacion', function () {
    $validator = new Validator();
    $data = ['email' => 'admin@test.com', 'password' => '12345678'];

    $result = $validator->validateLogin($data);

    assert_not_null($result, 'Password valido deberia pasar');
    assert_equals('12345678', $result['password']);
});

test('Password vacio retorna error', function () {
    $validator = new Validator();
    $data = ['email' => 'admin@test.com', 'password' => ''];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Password vacio deberia fallar');
    $errors = $validator->getErrors();
    assert_array_has_key('password', $errors);
    assert_equals('El password es obligatorio', $errors['password']);
});

test('Password sin campo retorna error', function () {
    $validator = new Validator();
    $data = ['email' => 'admin@test.com'];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Password faltante deberia fallar');
    $errors = $validator->getErrors();
    assert_array_has_key('password', $errors);
});

test('Password menor a 8 caracteres retorna error', function () {
    $validator = new Validator();
    $data = ['email' => 'admin@test.com', 'password' => '1234567']; // 7 chars

    $result = $validator->validateLogin($data);

    assert_null($result, 'Password de 7 caracteres deberia fallar');
    $errors = $validator->getErrors();
    assert_equals('El password debe tener al menos 8 caracteres', $errors['password']);
});

test('Password de exactamente 8 caracteres pasa', function () {
    $validator = new Validator();
    $data = ['email' => 'admin@test.com', 'password' => '12345678']; // 8 chars exactos

    $result = $validator->validateLogin($data);

    assert_not_null($result, 'Password de 8 caracteres deberia pasar');
});

test('Password de exactamente 72 caracteres pasa', function () {
    $validator = new Validator();
    // str_repeat('a', 72) genera un string de exactamente 72 caracteres
    $data = ['email' => 'admin@test.com', 'password' => str_repeat('a', 72)];

    $result = $validator->validateLogin($data);

    assert_not_null($result, 'Password de 72 caracteres deberia pasar');
});

test('Password mayor a 72 caracteres retorna error', function () {
    $validator = new Validator();
    $data = ['email' => 'admin@test.com', 'password' => str_repeat('a', 73)]; // 73 chars

    $result = $validator->validateLogin($data);

    assert_null($result, 'Password de 73 caracteres deberia fallar');
    $errors = $validator->getErrors();
    assert_equals('El password no puede superar 72 caracteres', $errors['password']);
});

test('Password no se le aplica trim (espacios son validos)', function () {
    $validator = new Validator();
    // Password con espacios: "  123456  " (10 chars incluyendo espacios)
    $data = ['email' => 'admin@test.com', 'password' => '  123456  '];

    $result = $validator->validateLogin($data);

    // Debe pasar porque tiene 10 caracteres (>= 8) y no hacemos trim al password
    assert_not_null($result, 'Password con espacios deberia pasar');
    assert_equals('  123456  ', $result['password']);
});

// ============================================================
// TESTS DE AMBOS CAMPOS
// ============================================================

test('Email y password vacios retorna ambos errores', function () {
    $validator = new Validator();
    $data = ['email' => '', 'password' => ''];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Ambos vacios deberian fallar');
    $errors = $validator->getErrors();
    // Deben existir errores para ambos campos
    assert_array_has_key('email', $errors);
    assert_array_has_key('password', $errors);
});

test('Array completamente vacio retorna errores', function () {
    $validator = new Validator();
    $data = [];

    $result = $validator->validateLogin($data);

    assert_null($result, 'Array vacio deberia fallar');
    $errors = $validator->getErrors();
    assert_array_has_key('email', $errors);
    assert_array_has_key('password', $errors);
});

test('Validator se reinicia entre validaciones', function () {
    $validator = new Validator();

    // Primera validacion: falla
    $validator->validateLogin(['email' => '', 'password' => '']);
    $erroresPrimera = $validator->getErrors();

    // Segunda validacion: pasa
    $result = $validator->validateLogin(['email' => 'admin@test.com', 'password' => '12345678']);
    $erroresSegunda = $validator->getErrors();

    // Los errores de la primera no deben contaminar la segunda
    assert_true(count($erroresPrimera) > 0, 'Primera validacion deberia tener errores');
    assert_true(count($erroresSegunda) === 0, 'Segunda validacion no deberia tener errores');
    assert_not_null($result, 'Segunda validacion deberia pasar');
});
