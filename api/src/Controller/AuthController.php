<?php

/**
 * Archivo: AuthController.php
 * Ubicacion: api/src/Controller/AuthController.php
 *
 * Controlador de autenticacion. Es la "puerta de entrada" de la API.
 * Recibe los requests HTTP, delega la logica al Service,
 * y retorna respuestas JSON con el codigo HTTP adecuado.
 *
 * Este archivo NO contiene logica de negocio (eso va en AuthService).
 * Este archivo NO hace queries a la BD (eso va en User Model).
 * Solo se encarga de:
 *   1. Leer los datos del request
 *   2. Llamar al Validator y/o AuthService
 *   3. Responder con JSON + codigo HTTP
 *
 * Funciones de PHP utilizadas:
 *   - file_get_contents('php://input'): https://www.php.net/manual/es/wrappers.php.php
 *   - json_decode:          https://www.php.net/manual/es/function.json-decode.php
 *   - json_encode:          https://www.php.net/manual/es/function.json-encode.php
 *   - http_response_code:   https://www.php.net/manual/es/function.http-response-code.php
 *   - header:               https://www.php.net/manual/es/function.header.php
 *
 * Relacionado con:
 *   - Service/AuthService.php    -> delega login(), logout(), getCurrentUser()
 *   - Validation/Validator.php   -> valida datos antes de pasarlos al Service
 *   - src/Router.php             -> el Router llama a los metodos de este Controller
 *   - public/index.php           -> donde se instancia y se conecta con el Router
 */

declare(strict_types=1);

class AuthController
{
    private AuthService $authService;
    private Validator $validator;
    private RateLimiter $rateLimiter;
    private CsrfService $csrfService;

    public function __construct(
        AuthService $authService,
        Validator $validator,
        RateLimiter $rateLimiter,
        CsrfService $csrfService
    ) {
        $this->authService = $authService;
        $this->validator = $validator;
        $this->rateLimiter = $rateLimiter;
        $this->csrfService = $csrfService;
    }


    /**
     * POST /api/auth/login
     *
     * Flujo:
     *   1. Leer el body JSON del request
     *   2. Validar los datos (email + password)
     *   3. Intentar login via AuthService
     *   4. Responder con JSON
     */
    public function login(): void
    {
        // CSRF: verificar que el request viene de nuestro frontend
        if (!$this->csrfService->validateRequest()) {
            $this->jsonResponse(403, [
                'status'  => 'error',
                'message' => 'Token CSRF invalido',
            ]);
            return;
        }

        // Paso 1: Leer el body del request
        // php://input es un stream de solo lectura que contiene el body crudo
        // del request. A diferencia de $_POST, funciona con JSON.
        // $_POST solo funciona con formularios (application/x-www-form-urlencoded)
        $json = file_get_contents('php://input');


        // Paso 2: Decodificar el JSON a un array PHP
        // El segundo parametro 'true' convierte objetos JSON a arrays asociativos
        // Si el JSON es invalido, json_decode retorna null
        $data = json_decode($json, true);

        if ($data === null) {
            $this->jsonResponse(400, [
                'status'  => 'error',
                'message' => 'JSON invalido',
            ]);
            return;
        }

        // Paso 3: Validar los datos con el Validator
        $validated = $this->validator->validateLogin($data);

        // Si la validacion falla, retornar los errores con codigo 400 (Bad Request)
        if ($validated === null) {
            $this->jsonResponse(400, [
                'status' => 'error',
                'errors' => $this->validator->getErrors(),
            ]);
            return;
        }
        // Rate Limiting: verificar si el email/IP esta bloqueado
        // Se hace DESPUES de validar porque necesitamos el email limpio
        // pero ANTES de intentar el login para no gastar recursos
        $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
        $rateCheck = $this->rateLimiter->check($validated['email'], $ip);

        if (!$rateCheck['allowed']) {
            // HTTP 429 = Too Many Requests
            // Retry-After: le dice al cliente cuantos segundos esperar
            header('Retry-After: ' . $rateCheck['retryAfter']);
            $this->jsonResponse(429, [
                'success' => false,
                'message' => $rateCheck['reason'],
            ]);
            return;
        }

        // Paso 4: Intentar login con datos ya validados
        $result = $this->authService->login($validated['email'], $validated['password']);

        // Paso 5: Responder segun el resultado
        if ($result['success']) {
            // 200 OK - Login exitoso
            $this->jsonResponse(200, [
                'status' => 'success',
                'data'   => $result['user'],
            ]);
        } else {
            // 401 Unauthorized - Credenciales invalidas
            $this->jsonResponse(401, [
                'status'  => 'error',
                'message' => $result['message'],
            ]);
        }
    }

    /**
     * POST /api/auth/logout
     *
     * Elimina la cookie JWT y responde con confirmacion.
     */
    public function logout(): void
    {
                // CSRF: verificar que el request viene de nuestro frontend
        if (!$this->csrfService->validateRequest()) {
            $this->jsonResponse(403, [
                'status'  => 'error',
                'message' => 'Token CSRF invalido',
            ]);
            return;
        }

        $this->authService->logout();

        $this->jsonResponse(200, [
            'status'  => 'success',
            'message' => 'Sesion cerrada',
        ]);
    }

    /**
     * GET /api/auth/me
     *
     * Retorna los datos del usuario autenticado.
     * Si no hay JWT valido, retorna 401.
     */
    public function me(): void
    {
        $user = $this->authService->getCurrentUser();

        if ($user === null) {
            // 401 Unauthorized - No hay sesion valida
            $this->jsonResponse(401, [
                'status'  => 'error',
                'message' => 'No autenticado',
            ]);
            return;
        }

        // 200 OK - Retornar datos del usuario
        $this->jsonResponse(200, [
            'status' => 'success',
            'data'   => $user,
        ]);
    }
        /**
     * GET /api/auth/csrf
     *
     * Genera un nuevo token CSRF y lo setea como cookie.
     * El frontend debe llamar a esta ruta antes de hacer POST.
     */
    public function csrf(): void
    {
        $token = $this->csrfService->generateToken();

        $this->jsonResponse(200, [
            'status' => 'success',
            'message' => 'Token CSRF generado',
        ]);
    }


    /**
     * Helper para enviar respuestas JSON.
     *
     * Siempre hace 3 cosas:
     *   1. Setea el Content-Type a application/json
     *   2. Setea el codigo HTTP (200, 400, 401, etc.)
     *   3. Imprime el JSON
     *
     * X-Content-Type-Options: nosniff le dice al navegador
     * "no intentes adivinar el tipo de contenido, confía en el Content-Type".
     * Sin esto, un navegador podria interpretar JSON como HTML (peligroso).
     *
     * @param int $code Codigo HTTP de respuesta
     * @param array $data Datos a convertir a JSON
     */
    private function jsonResponse(int $code, array $data): void
    {
        http_response_code($code);
        header('Content-Type: application/json; charset=utf-8');
        header('X-Content-Type-Options: nosniff');
        // Evitar que la pagina se cargue dentro de un iframe (protege contra clickjacking)
        // https://developer.mozilla.org/es/docs/Web/HTTP/Headers/X-Frame-Options
        header('X-Frame-Options: DENY');

        // Activa el filtro XSS del navegador y bloquea la pagina si detecta un ataque
        // https://developer.mozilla.org/es/docs/Web/HTTP/Headers/X-XSS-Protection
        header('X-XSS-Protection: 1; mode=block');

        // Controla que informacion se envia en el header Referer al navegar a otro sitio
        // strict-origin-when-cross-origin: envia solo el origen (no la URL completa)
        // https://developer.mozilla.org/es/docs/Web/HTTP/Headers/Referrer-Policy
        header('Referrer-Policy: strict-origin-when-cross-origin');

        // Desactiva APIs del navegador que no usamos (camara, microfono, geolocalizacion)
        // https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy
        header('Permissions-Policy: camera=(), microphone=(), geolocation=()');

        // Content Security Policy para respuestas JSON de la API
        // default-src 'none' = no permitir NADA (ni scripts, ni estilos, ni imagenes)
        // Las respuestas JSON no necesitan cargar ningun recurso del navegador.
        // Si alguien intenta inyectar HTML/JS en la respuesta, el navegador lo bloquea.
        // https://developer.mozilla.org/es/docs/Web/HTTP/Headers/Content-Security-Policy
        header("Content-Security-Policy: default-src 'none'");

        echo json_encode($data);
    }
}
