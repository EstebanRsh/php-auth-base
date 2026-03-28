<?php

/**
 * Archivo: AuthService.php
 * Ubicacion: api/src/Service/AuthService.php
 *
 * Logica de negocio de autenticacion.
 * Este archivo es el "cerebro" del login. Coordina las demas capas:
 *   1. Usa User (Model) para buscar en la BD
 *   2. Usa password_verify() para comparar passwords
 *   3. Usa JwtService para generar el token
 *
 * Este archivo NO lee el request (eso lo hace el Controller).
 * Este archivo NO hace queries directas (eso lo hace el Model).
 *
 * Funciones de PHP utilizadas:
 *   - password_verify:      https://www.php.net/manual/es/function.password-verify.php
 *   - password_needs_rehash: https://www.php.net/manual/es/function.password-needs-rehash.php
 *   - setcookie:            https://www.php.net/manual/es/function.setcookie.php
 *
 * Relacionado con:
 *   - Model/User.php              -> busca usuario y actualiza last_login
 *   - Service/JwtService.php      -> genera y valida tokens JWT
 *   - Controller/AuthController.php -> llama a login(), logout(), getCurrentUser()
 *   - config/app.php              -> JWT_EXPIRATION para la cookie
 */

declare(strict_types=1);

class AuthService
{
    private User $userModel;
    private LoginAttempt $loginAttemptModel;
    private TokenBlacklist $tokenBlacklist;

    /**
     * Constructor: recibe los 3 modelos necesarios.
     * Todos se inyectan desde index.php.
     */
    public function __construct(User $userModel, LoginAttempt $loginAttemptModel, TokenBlacklist $tokenBlacklist)
    {
        $this->userModel = $userModel;
        $this->loginAttemptModel = $loginAttemptModel;
        $this->tokenBlacklist = $tokenBlacklist;
    }


    /**
     * Intenta autenticar a un usuario con email y password.
     *
     * Flujo:
     *   1. Buscar usuario por email
     *   2. Verificar password
     *   3. Actualizar last_login
     *   4. Generar JWT
     *   5. Setear cookie
     *
     * SEGURIDAD: si el email no existe, retorna el MISMO mensaje generico
     * que si el password es incorrecto. Esto evita que un atacante
     * descubra que emails estan registrados (enumeracion de usuarios).
     *
     * @param string $email Email ya validado por el Validator
     * @param string $password Password en texto plano
     * @return array ['success' => bool, 'message' => string, 'user' => array|null]
     */
    public function login(string $email, string $password): array
    {
        // Paso 1: Buscar el usuario en la BD por email
        $user = $this->userModel->findByEmail($email);

        // Paso 2: Si no existe, retornar error generico
        // NO decir "el email no existe" (eso revela informacion al atacante)
        if ($user === false) {
            $this->loginAttemptModel->record($email, $this->getClientIp(), false);
            return [
                'success' => false,
                'message' => 'Credenciales invalidas',
                'user'    => null,
            ];
        }

        // Paso 3: Verificar el password
        // password_verify() toma el password en texto plano y el hash de la BD,
        // aplica el mismo algoritmo (bcrypt) y compara los resultados.
        // Nunca compares passwords con === , siempre usa password_verify().
        if (!password_verify($password, $user['password_hash'])) {
            $this->loginAttemptModel->record($email, $this->getClientIp(), false);
            return [
                'success' => false,
                'message' => 'Credenciales invalidas',
                'user'    => null,
            ];
        }

        // Paso 3.5: Registrar el intento exitoso
        $this->loginAttemptModel->record($email, $this->getClientIp(), true);


        // Paso 4: Actualizar la fecha del ultimo login en la BD
        $this->userModel->updateLastLogin((int) $user['id']);

        // Paso 5: Generar el JWT con los datos del usuario
        // sub (subject) = id del usuario (estandar JWT)
        // email = para tenerlo disponible sin consultar la BD
        $token = JwtService::generate([
            'sub'   => $user['id'],
            'email' => $user['email'],
        ]);

        // Paso 6: Guardar el JWT en una cookie segura
        // La cookie es el "transporte" del token entre el navegador y el servidor
        $this->setTokenCookie($token);

        // Paso 7: Retornar exito con los datos del usuario (sin el password_hash)
        return [
            'success' => true,
            'message' => 'Login exitoso',
            'user'    => [
                'id'    => $user['id'],
                'email' => $user['email'],
            ],
        ];
    }
    /**
     * Obtiene la IP del cliente.
     *
     * $_SERVER['REMOTE_ADDR'] contiene la IP de quien hizo el request.
     * https://www.php.net/manual/es/reserved.variables.server.php
     *
     * @return string IP del cliente o 'unknown' si no esta disponible
     */
    private function getClientIp(): string
    {
        return $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    }

    /**
     * Cierra la sesion: blacklistea el JWT y elimina la cookie.
     *
     * Ahora el logout es REAL:
     *   1. Lee el token de la cookie
     *   2. Lo agrega a la blacklist en la BD
     *   3. Borra la cookie del navegador
     *
     * Aunque alguien haya copiado el token, ya no podra usarlo
     * porque getCurrentUser() verifica la blacklist.
     */
    public function logout(): void
    {
        // Paso 1: Leer el token actual de la cookie
        $token = $_COOKIE['jwt'] ?? null;

        if ($token !== null) {
            // Paso 2: Validar el token para obtener su fecha de expiracion
            $payload = JwtService::validate($token);

            if ($payload !== null) {
                // Paso 3: Agregar a la blacklist con su fecha de expiracion
                // Cuando expire, cleanup() lo eliminara automaticamente
                $this->tokenBlacklist->add($token, $payload['exp']);
            }
        }

        // Paso 4: Borrar la cookie JWT del navegador
        setcookie('jwt', '', [
            'expires'  => time() - 3600,
            'path'     => '/',
            'httponly'  => true,
            'secure'   => COOKIE_SECURE,
            'samesite' => 'Strict',
        ]);

        // Paso 5: Borrar la cookie CSRF tambien
        // No es un riesgo de seguridad dejarla, pero queda mas limpio.
        // Al hacer login de nuevo, se genera una nueva de todos modos.
        setcookie('csrf_token', '', [
            'expires'  => time() - 3600,
            'path'     => '/',
            'httponly'  => false,   // false porque JavaScript necesita leerla
            'secure'   => COOKIE_SECURE,
            'samesite' => 'Strict',
        ]);
    }


        /**
     * Obtiene los datos del usuario actual a partir del JWT en la cookie.
     *
     * Flujo:
     *   1. Leer la cookie 'jwt'
     *   2. Validar el token (firma + expiracion)
     *   3. Verificar que NO este en la blacklist
     *   4. Retornar los datos del payload
     *
     * @return array|null Datos del usuario o null si no hay sesion valida
     */
    public function getCurrentUser(): ?array
    {
        // Paso 1: Verificar si existe la cookie 'jwt'
        $token = $_COOKIE['jwt'] ?? null;

        if ($token === null) {
            return null;
        }

        // Paso 2: Validar el JWT (firma correcta + no expirado)
        $payload = JwtService::validate($token);

        if ($payload === null) {
            return null;
        }

        // Paso 3: Verificar que el token NO este en la blacklist
        // Si el usuario hizo logout, el token esta revocado
        if ($this->tokenBlacklist->isBlacklisted($token)) {
            return null;
        }

        // Paso 4: Retornar los datos del usuario desde el payload
        return [
            'id'    => $payload['sub'],
            'email' => $payload['email'],
        ];
    }


    /**
     * Setea la cookie HTTP con el token JWT.
     *
     * Opciones de seguridad de la cookie:
     *   - expires:  cuando expira (mismo tiempo que el JWT)
     *   - path:     '/' para que se envie en todas las rutas
     *   - httponly:  true = JavaScript NO puede leer esta cookie (protege contra XSS)
     *   - samesite: 'Strict' = solo se envia en requests del mismo dominio (protege contra CSRF)
     *
     * @param string $token Token JWT generado
     */
    private function setTokenCookie(string $token): void
    {
        setcookie('jwt', $token, [
            'expires'  => time() + JWT_EXPIRATION,
            'path'     => '/',
            'httponly'  => true,
            'secure'   => COOKIE_SECURE,
            'samesite' => 'Strict',
        ]);
    }
}
