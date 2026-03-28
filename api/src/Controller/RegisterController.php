<?php
/**
 * Archivo: RegisterController.php
 * Ubicacion: api/src/Controller/RegisterController.php
 *
 * Controlador de registro de usuarios.
 * Separado de AuthController porque es una responsabilidad diferente.
 *
 * Relacionado con:
 *   - Service/RegisterService.php -> delega register()
 *   - Validation/Validator.php    -> valida datos con validateRegister()
 *   - Service/RateLimiter.php     -> previene registros masivos
 *   - Service/CsrfService.php     -> valida token CSRF
 *   - public/index.php            -> registra la ruta POST /api/auth/register
 */

declare(strict_types=1);

class RegisterController
{
    private RegisterService $registerService;
    private Validator $validator;
    private CsrfService $csrfService;

    public function __construct(
        RegisterService $registerService,
        Validator $validator,
        CsrfService $csrfService
    ) {
        $this->registerService = $registerService;
        $this->validator = $validator;
        $this->csrfService = $csrfService;
    }

    /**
     * POST /api/auth/register
     *
     * Flujo:
     *   1. Validar CSRF
     *   2. Leer y decodificar JSON
     *   3. Validar datos (email, password, confirmacion)
     *   4. Registrar usuario via RegisterService
     *   5. Responder con JSON
     */
    public function register(): void
    {
        // Paso 1: Validar CSRF
        if (!$this->csrfService->validateRequest()) {
            $this->jsonResponse(403, [
                'status'  => 'error',
                'message' => 'Token CSRF invalido',
            ]);
            return;
        }

        // Paso 2: Leer el JSON
        $json = file_get_contents('php://input');
        $data = json_decode($json, true);

        if ($data === null) {
            $this->jsonResponse(400, [
                'status'  => 'error',
                'message' => 'JSON invalido',
            ]);
            return;
        }

        // Paso 3: Validar datos
        $validated = $this->validator->validateRegister($data);

        if ($validated === null) {
            $this->jsonResponse(400, [
                'status' => 'error',
                'errors' => $this->validator->getErrors(),
            ]);
            return;
        }

        // Paso 4: Registrar usuario
        $result = $this->registerService->register($validated['email'], $validated['password']);

        // Paso 5: Responder
        if ($result['success']) {
            // 201 Created - Recurso creado exitosamente
            $this->jsonResponse(201, [
                'status' => 'success',
                'data'   => $result['user'],
            ]);
        } else {
            // 409 Conflict - El email ya existe
            $this->jsonResponse(409, [
                'status'  => 'error',
                'message' => $result['message'],
            ]);
        }
    }

    /**
     * Helper para enviar respuestas JSON (misma logica que AuthController).
     */
    private function jsonResponse(int $code, array $data): void
    {
        http_response_code($code);
        header('Content-Type: application/json; charset=utf-8');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('X-XSS-Protection: 1; mode=block');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Permissions-Policy: camera=(), microphone=(), geolocation=()');

        // Content Security Policy para respuestas JSON de la API
        // default-src 'none' = no permitir NADA (ni scripts, ni estilos, ni imagenes)
        // https://developer.mozilla.org/es/docs/Web/HTTP/Headers/Content-Security-Policy
        header("Content-Security-Policy: default-src 'none'");

        echo json_encode($data);
    }
}
