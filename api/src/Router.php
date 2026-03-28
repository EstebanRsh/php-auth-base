<?php
/**
 * Archivo: Router.php
 * Ubicacion: api/src/Router.php
 *
 * Router minimo que mapea URLs + metodos HTTP a funciones callback.
 * Decide QUE codigo ejecutar segun la URL del request.
 *
 * Soporta un basePath para proyectos que no estan en la raiz del servidor.
 * Ejemplo: si el proyecto esta en /proyectos/Base/Login/api/public,
 * el Router recorta esa parte y solo compara la ruta relativa.
 *
 * Funciones de PHP utilizadas:
 *   - parse_url:           https://www.php.net/manual/es/function.parse-url.php
 *   - strtoupper:          https://www.php.net/manual/es/function.strtoupper.php
 *   - http_response_code:  https://www.php.net/manual/es/function.http-response-code.php
 *   - header:              https://www.php.net/manual/es/function.header.php
 *   - substr:              https://www.php.net/manual/es/function.substr.php
 *   - str_starts_with:     https://www.php.net/manual/es/function.str-starts-with.php
 *   - $_SERVER:            https://www.php.net/manual/es/reserved.variables.server.php
 *
 * Relacionado con:
 *   - public/index.php            -> crea el Router y registra las rutas
 *   - Controller/AuthController.php -> los callbacks llaman al controller
 */

declare(strict_types=1);

class Router
{
    /**
     * Array donde se guardan todas las rutas registradas.
     */
    private array $routes = [];

    /**
     * Prefijo base de la URL que se debe recortar.
     * Ejemplo: '/proyectos/Base/Login/api/public'
     */
    private string $basePath;

    /**
     * Constructor: recibe el basePath del proyecto.
     *
     * @param string $basePath Prefijo de la URL a recortar (sin / al final)
     */
    public function __construct(string $basePath = '')
    {
        // Quitar / del final si lo tiene, para evitar doble barra
        $this->basePath = rtrim($basePath, '/');
    }

    /**
     * Registra una ruta GET.
     */
    public function get(string $path, callable $callback): void
    {
        $this->routes['GET'][$path] = $callback;
    }

    /**
     * Registra una ruta POST.
     */
    public function post(string $path, callable $callback): void
    {
        $this->routes['POST'][$path] = $callback;
    }

    /**
     * Resuelve el request actual: busca la ruta que coincida y la ejecuta.
     *
     * Flujo:
     *   1. Obtener metodo HTTP y URL del request
     *   2. Recortar el basePath de la URL
     *   3. Buscar la ruta en las registradas
     *   4. Ejecutar el callback o retornar 404
     */
    public function resolve(): void
    {
        // Paso 1: Obtener metodo y path
        $method = strtoupper($_SERVER['REQUEST_METHOD']);
        $path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

        // Paso 2: Recortar el basePath
        // Ejemplo: '/proyectos/Base/Login/api/public/api/auth/login'
        //   basePath = '/proyectos/Base/Login/api/public'
        //   resultado = '/api/auth/login'
        if ($this->basePath !== '' && str_starts_with($path, $this->basePath)) {
            $path = substr($path, strlen($this->basePath));
        }

        // Si queda vacio (ej: accedieron a la raiz), usar /
        if ($path === '' || $path === false) {
            $path = '/';
        }

        // Paso 3: Buscar la ruta registrada
        $callback = $this->routes[$method][$path] ?? null;

        // Paso 4: Si no existe, retornar 404
        if ($callback === null) {
            http_response_code(404);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode([
                'status'  => 'error',
                'message' => 'Ruta no encontrada',
            ]);
            return;
        }

        // Paso 5: Ejecutar el callback
        call_user_func($callback);
    }
}
