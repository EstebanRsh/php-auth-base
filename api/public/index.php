<?php

/**
 * Archivo: index.php
 * Ubicacion: api/public/index.php
 *
 * Front Controller: punto de entrada unico de la API.
 * TODOS los requests HTTP pasan por este archivo (gracias al .htaccess).
 *
 * Aqui se hace el "cableado" de la aplicacion:
 *   1. Cargar archivos de configuracion
 *   2. Cargar las clases (require manual, sin Composer)
 *   3. Instanciar las dependencias en orden
 *   4. Registrar las rutas en el Router
 *   5. Resolver el request
 *
 * Relacionado con:
 *   - .htaccess -> redirige todos los requests aqui
 *   - Todos los archivos del proyecto -> se cargan desde aqui
 */

declare(strict_types=1);

// Ocultar la version de PHP en los headers de respuesta
header_remove('X-Powered-By');

// ============================================================
// 1. CARGAR CONFIGURACION
// ============================================================
// 1. CARGAR CONFIGURACION
$basePath = dirname(__DIR__);

require $basePath . '/config/env.php';
require $basePath . '/config/app.php';
require $basePath . '/config/database.php';


// ============================================================
// 2. CARGAR CLASES
// ============================================================
require $basePath . '/src/Router.php';
require $basePath . '/src/Validation/Validator.php';
require $basePath . '/src/Model/User.php';
require $basePath . '/src/Model/LoginAttempt.php';
require $basePath . '/src/Model/TokenBlacklist.php';

require $basePath . '/src/Service/JwtService.php';
require $basePath . '/src/Service/AuthService.php';
require $basePath . '/src/Service/RateLimiter.php';
require $basePath . '/src/Service/CsrfService.php';
require $basePath . '/src/Controller/AuthController.php';
require $basePath . '/src/Service/RegisterService.php';
require $basePath . '/src/Controller/RegisterController.php';

// ============================================================
// 3. INSTANCIAR DEPENDENCIAS
// ============================================================
$db = getConnection();
$userModel = new User($db);
$loginAttemptModel = new LoginAttempt($db);
$tokenBlacklist = new TokenBlacklist($db);
$authService = new AuthService($userModel, $loginAttemptModel, $tokenBlacklist);
$validator = new Validator();
$rateLimiter = new RateLimiter($loginAttemptModel);
$csrfService = new CsrfService();
$authController = new AuthController($authService, $validator, $rateLimiter, $csrfService);
$registerService = new RegisterService($userModel);
$registerController = new RegisterController($registerService, $validator, $csrfService);


// ============================================================
// 4. REGISTRAR RUTAS
// ============================================================
// BASE_PATH: como el proyecto no esta en la raiz del servidor,
// le decimos al Router cual es el prefijo de la URL que debe ignorar.
// Ejemplo: /proyectos/Base/Login/api/public/api/auth/login
//          |___________ basePath ___________|_____ ruta ____|
$router = new Router('/proyectos/Base/Login/api/public');

$router->post('/api/auth/login',  [$authController, 'login']);
$router->post('/api/auth/logout', [$authController, 'logout']);
$router->get('/api/auth/me',      [$authController, 'me']);
$router->get('/api/auth/csrf',    [$authController, 'csrf']);
$router->post('/api/auth/register', [$registerController, 'register']);


// ============================================================
// 5. RESOLVER EL REQUEST
// ============================================================
$router->resolve();
