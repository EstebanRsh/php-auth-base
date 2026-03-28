<?php
/**
 * Archivo: RegisterService.php
 * Ubicacion: api/src/Service/RegisterService.php
 *
 * Logica de negocio del registro de usuarios.
 * Coordina la verificacion de email duplicado, el hash del password,
 * y la creacion del usuario en la BD.
 *
 * Funciones de PHP utilizadas:
 *   - password_hash: https://www.php.net/manual/es/function.password-hash.php
 *     Genera un hash bcrypt del password. NUNCA guardes passwords en texto plano.
 *
 * Relacionado con:
 *   - Model/User.php                  -> emailExists(), create()
 *   - Controller/RegisterController.php -> llama a register()
 *   - Validation/Validator.php         -> valida los datos antes de llegar aqui
 */

declare(strict_types=1);

class RegisterService
{
    private User $userModel;

    public function __construct(User $userModel)
    {
        $this->userModel = $userModel;
    }

    /**
     * Registra un nuevo usuario.
     *
     * Flujo:
     *   1. Verificar que el email no exista
     *   2. Hashear el password con bcrypt
     *   3. Crear el usuario en la BD
     *
     * SEGURIDAD: el password se hashea con bcrypt cost=12.
     * Nunca se guarda en texto plano. Ni siquiera un admin
     * deberia poder ver los passwords de los usuarios.
     *
     * @param string $email    Email ya validado
     * @param string $password Password en texto plano (se hashea aqui)
     * @return array ['success' => bool, 'message' => string, 'user' => array|null]
     */
    public function register(string $email, string $password): array
    {
        // Paso 1: Verificar que el email no este registrado
        if ($this->userModel->emailExists($email)) {
            return [
                'success' => false,
                'message' => 'El email ya esta registrado',
                'user'    => null,
            ];
        }

        // Paso 2: Hashear el password
        // PASSWORD_BCRYPT + cost 12 = seguro y razonablemente rapido
        // Cada hash tarda ~250ms, lo que frena ataques de fuerza bruta
        $passwordHash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);

        // Paso 3: Crear el usuario en la BD
        $userId = $this->userModel->create($email, $passwordHash);

        // Paso 4: Retornar exito
        return [
            'success' => true,
            'message' => 'Usuario registrado exitosamente',
            'user'    => [
                'id'    => $userId,
                'email' => $email,
            ],
        ];
    }
}
