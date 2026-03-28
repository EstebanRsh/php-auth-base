<?php
/**
 * Archivo: Validator.php
 * Ubicacion: api/src/Validation/Validator.php
 *
 * Valida y sanitiza los datos de entrada del usuario.
 * Es la primera linea de defensa: antes de tocar la BD
 * o cualquier logica, los datos deben pasar por aqui.
 *
 * Regla de oro: NUNCA confiar en datos del usuario.
 * Todo lo que viene del cliente puede estar manipulado.
 *
 * Funciones de PHP utilizadas:
 *   - filter_var:    https://www.php.net/manual/es/function.filter-var.php
 *   - trim:          https://www.php.net/manual/es/function.trim.php
 *   - strlen:        https://www.php.net/manual/es/function.strlen.php
 *   - empty:         https://www.php.net/manual/es/function.empty.php
 *
 * Filtros de validacion:
 *   - FILTER_VALIDATE_EMAIL: https://www.php.net/manual/es/filter.filters.validate.php
 *   - FILTER_SANITIZE_EMAIL: https://www.php.net/manual/es/filter.filters.sanitize.php
 *
 * Relacionado con:
 *   - Controller/AuthController.php -> llama a validateLogin() antes de procesar
 *   - Service/AuthService.php       -> recibe datos ya validados
 */

declare(strict_types=1);

class Validator
{
    /**
     * Array donde se acumulan los errores encontrados.
     * Si despues de validar esta vacio, los datos son validos.
     */
    private array $errors = [];

    /**
     * Valida los datos de login (email + password).
     *
     * Retorna un array con los datos limpios si son validos,
     * o null si hay errores (consultables con getErrors()).
     *
     * @param array $data Datos crudos del request (['email' => '...', 'password' => '...'])
     * @return array|null Datos sanitizados o null si hay errores
     */
    public function validateLogin(array $data): ?array
    {
        // Reiniciar errores de validaciones anteriores
        $this->errors = [];

        // Paso 1: Extraer y limpiar el email
        // trim() elimina espacios al inicio y final (" user@mail.com " -> "user@mail.com")
        // ?? '' significa: si no existe la clave 'email', usar string vacio
        $email = trim($data['email'] ?? '');

        // Paso 2: Extraer el password (sin trim, los espacios pueden ser intencionales)
        $password = $data['password'] ?? '';

        // Paso 3: Validar email
        $this->validateEmail($email);

        // Paso 4: Validar password
        $this->validatePassword($password);

        // Paso 5: Si hay errores, retornar null
        if (!empty($this->errors)) {
            return null;
        }

        // Paso 6: Retornar datos limpios
        // FILTER_SANITIZE_EMAIL elimina caracteres que no son validos en un email
        // Es una capa extra de limpieza despues de validar el formato
        return [
            'email'    => filter_var($email, FILTER_SANITIZE_EMAIL),
            'password' => $password,
        ];
    }
    /**
     * Valida los datos de registro (email + password + confirmacion).
     *
     * Similar a validateLogin pero agrega:
     *   - Confirmacion de password (deben coincidir)
     *
     * @param array $data Datos del request
     * @return array|null Datos sanitizados o null si hay errores
     */
    public function validateRegister(array $data): ?array
    {
        // Reiniciar errores
        $this->errors = [];

        $email = trim($data['email'] ?? '');
        $password = $data['password'] ?? '';
        $passwordConfirmation = $data['password_confirmation'] ?? '';

        // Validar email y password con las mismas reglas del login
        $this->validateEmail($email);
        $this->validatePassword($password);

        // Validar que las passwords coincidan
        if ($password !== $passwordConfirmation) {
            $this->errors['password_confirmation'] = 'Las passwords no coinciden';
        }

        if (!empty($this->errors)) {
            return null;
        }

        return [
            'email'    => filter_var($email, FILTER_SANITIZE_EMAIL),
            'password' => $password,
        ];
    }

    /**
     * Valida el campo email.
     *
     * Reglas:
     *   1. No puede estar vacio
     *   2. No puede superar 255 caracteres (limite de la columna en BD)
     *   3. Debe tener formato de email valido (x@x.x)
     *
     * filter_var con FILTER_VALIDATE_EMAIL verifica el formato segun RFC 822.
     * Ejemplos validos: user@mail.com, a@b.co
     * Ejemplos invalidos: user@, @mail.com, user mail.com
     */
    private function validateEmail(string $email): void
    {
        if ($email === '') {
            $this->errors['email'] = 'El email es obligatorio';
            return;
        }

        if (strlen($email) > 255) {
            $this->errors['email'] = 'El email no puede superar 255 caracteres';
            return;
        }

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $this->errors['email'] = 'El formato del email no es valido';
        }
    }

    /**
     * Valida el campo password.
     *
     * Reglas:
     *   1. No puede estar vacio
     *   2. Minimo 8 caracteres
     *   3. Maximo 72 caracteres (limite de bcrypt)
     *
     * bcrypt ignora todo despues del caracter 72. Si alguien pone un
     * password de 100 caracteres, bcrypt solo hashea los primeros 72.
     * Eso es confuso y potencialmente inseguro, asi que lo limitamos.
     */
    private function validatePassword(string $password): void
    {
        if ($password === '') {
            $this->errors['password'] = 'El password es obligatorio';
            return;
        }

        // SEGURIDAD: rechazar passwords con null bytes (\0)
        // bcrypt usa strings de C que terminan en \0, asi que
        // "12345678\0basura" se hashea igual que "12345678".
        // Un atacante podria explotar esto para bypasear la autenticacion.
        // str_contains: https://www.php.net/manual/es/function.str-contains.php
        if (str_contains($password, "\0")) {
            $this->errors['password'] = 'El password contiene caracteres no permitidos';
            return;
        }

        if (strlen($password) < 8) {
            $this->errors['password'] = 'El password debe tener al menos 8 caracteres';
            return;
        }

        if (strlen($password) > 72) {
            $this->errors['password'] = 'El password no puede superar 72 caracteres';
        }
    }

    /**
     * Retorna los errores de la ultima validacion.
     *
     * @return array Ejemplo: ['email' => 'El email es obligatorio', 'password' => '...']
     */
    public function getErrors(): array
    {
        return $this->errors;
    }
}
