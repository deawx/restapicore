<?php

declare(strict_types=1);

namespace Core;

use Closure;
use InvalidArgumentException;
use RuntimeException;
use Whoops\Run;
use Whoops\Handler\PrettyPageHandler;

/**
 * Route - Handles routing in the application
 */
final class Route {
    /** @var RouteDefinition[] */
    private static array $routes = [];
    private static string $prefix = '';
    /** @var callable|null */
    private static $middleware = null;
    private static bool $routesCached = false;
    private static string $cacheFile = '';

    /**
     * Set cache file path
     *
     * @param string $path
     * @return void
     */
    public static function setCacheFile(string $path): void {
        self::$cacheFile = $path;
    }

    /**
     * Get cache file path
     *
     * @return string
     */
    public static function getCacheFile(): string {
        return self::$cacheFile ?: (__DIR__ . '/../cache/routes.php');
    }

    /**
     * Add a new GET route
     *
     * @param string $path Route path (e.g., /users/{id})
     * @param string|Closure $controller Controller (e.g., UserController@method) or Closure
     * @param string|null $prefix Optional prefix
     * @throws InvalidArgumentException If controller is invalid
     */
    public static function get(string $path, $controller, ?string $prefix = null): void {
        if (!is_string($controller) && !$controller instanceof Closure) {
            throw new InvalidArgumentException('Argument #2 ($controller) must be of type string or Closure');
        }
        self::$routes[] = new RouteDefinition('GET', self::prefixPath($path, $prefix), $controller, self::$middleware);
    }

    /**
     * Add a new POST route
     *
     * @param string $path Route path
     * @param string|Closure $controller Controller or Closure
     * @param string|null $prefix Optional prefix
     */
    public static function post(string $path, $controller, ?string $prefix = null): void {
        self::$routes[] = new RouteDefinition('POST', self::prefixPath($path, $prefix), $controller, self::$middleware);
    }

    /**
     * Add a new PUT route
     *
     * @param string $path Route path
     * @param string|Closure $controller Controller or Closure
     * @param string|null $prefix Optional prefix
     */
    public static function put(string $path, $controller, ?string $prefix = null): void {
        self::$routes[] = new RouteDefinition('PUT', self::prefixPath($path, $prefix), $controller, self::$middleware);
    }

    /**
     * Add a new DELETE route
     *
     * @param string $path Route path
     * @param string|Closure $controller Controller or Closure
     * @param string|null $prefix Optional prefix
     */
    public static function delete(string $path, $controller, ?string $prefix = null): void {
        self::$routes[] = new RouteDefinition('DELETE', self::prefixPath($path, $prefix), $controller, self::$middleware);
    }

    /**
     * Add a new route for any HTTP method
     *
     * @param string $path Route path
     * @param string|Closure $controller Controller or Closure
     * @param string|null $prefix Optional prefix
     */
    public static function any(string $path, $controller, ?string $prefix = null): void {
        self::$routes[] = new RouteDefinition('ANY', self::prefixPath($path, $prefix), $controller, self::$middleware);
    }

    /**
     * Add a new OPTIONS route
     *
     * @param string $path Route path
     * @param string|Closure $controller Controller or Closure
     * @param string|null $prefix Optional prefix
     */
    public static function options(string $path, $controller, ?string $prefix = null): void {
        self::$routes[] = new RouteDefinition('OPTIONS', self::prefixPath($path, $prefix), $controller, self::$middleware);
    }

    /**
     * Add a new PATCH route
     *
     * @param string $path Route path
     * @param string|Closure $controller Controller or Closure
     * @param string|null $prefix Optional prefix
     */
    public static function patch(string $path, $controller, ?string $prefix = null): void {
        self::$routes[] = new RouteDefinition('PATCH', self::prefixPath($path, $prefix), $controller, self::$middleware);
    }

    /**
     * Define a route group with prefix and middleware
     *
     * @param string $prefix Prefix for the group
     * @param callable|array $options Callback or array with middleware and callback
     * @throws InvalidArgumentException If options are invalid
     */
    public static function group(string $prefix, $options): void {
        $previousPrefix = self::$prefix;
        $previousMiddleware = self::$middleware;
        self::setPrefix(self::prefixPath($prefix));
        if (is_array($options) && isset($options['middleware'])) {
            if (!is_callable($options['middleware'])) {
                throw new InvalidArgumentException('Middleware must be callable');
            }
            self::$middleware = $options['middleware'];
            if (isset($options[0]) && is_callable($options[0])) {
                $options[0]();
            } else {
                throw new InvalidArgumentException('Options array must contain a callable at index 0');
            }
        } elseif (is_callable($options)) {
            $options();
        } else {
            throw new InvalidArgumentException('Options must be callable or array with middleware and callable');
        }
        self::$prefix = $previousPrefix;
        self::$middleware = $previousMiddleware;
    }

    /**
     * Run route matching and execute controller
     *
     * @throws RuntimeException If middleware or controller fails
     */
    public static function run(): void {
        // Setup Whoops for development
        $whoops = null;
        if (($_ENV['APP_ENV'] ?? 'production') !== 'production') {
            $whoops = new Run();
            $whoops->pushHandler(new PrettyPageHandler());
            $whoops->register();
        }
        // Start session and set security headers
        Security::secureSession();
        Security::setSecurityHeaders();
        // Handle CORS for API routes
        if (str_starts_with($_SERVER['REQUEST_URI'] ?? '/', '/api/')) {
            $allowedOrigins = explode(',', $_ENV['CORS_ALLOWED_ORIGINS'] ?? '');
            $allowedOrigins = !empty($allowedOrigins) ? $allowedOrigins : [$_SERVER['HTTP_ORIGIN'] ?? '*'];
            Cors::origin($allowedOrigins)
                ->methods(['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH'])
                ->headers(['Content-Type', 'Authorization', 'X-Requested-With', 'X-CSRF-Token'])
                ->credentials(true)
                ->maxAge(3600)
                ->setHeaders();
            if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
                Cors::handlePreflight();
                exit;
            }
        }
        $requestMethod = Security::sanitizeString($_SERVER['REQUEST_METHOD'] ?? 'GET');
        $requestUri = Security::sanitizeString(parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?? '/');
        $requestUri = rtrim($requestUri, '/');
        // Load cached routes
        $cacheFile = self::getCacheFile();
        if (!self::$routesCached && file_exists($cacheFile)) {
            $cachedRoutes = include $cacheFile;
            if (is_array($cachedRoutes) && !empty($cachedRoutes)) {
                self::$routes = $cachedRoutes;
                self::$routesCached = true;
            } else {
                error_log("Invalid routes cache file: " . $cacheFile);
            }
        }
        $matchedRoute = null;
        foreach (self::$routes as $route) {
            if ($route->match($requestMethod, $requestUri)) {
                $matchedRoute = $route;
                if (empty($route->getParams())) {
                    break; // Exact match
                }
            }
        }
        if ($matchedRoute === null) {
            (new Response())->error("Route not found: {$requestMethod} {$requestUri}", 404);
            exit;
        }
        try {
            // Apply middleware
            if ($middleware = $matchedRoute->getMiddleware()) {
                call_user_func($middleware, $matchedRoute);
            }
            // Verify CSRF for non-GET requests
            if (!in_array($requestMethod, ['GET', 'HEAD', 'OPTIONS'], true)) {
                $token = $_POST['_csrf'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
                $token = Security::sanitizeString($token);
                if (!Security::verifyCsrfToken($token)) {
                    (new Response())->error('Invalid CSRF token', 403);
                    exit;
                }
            }
            // Rate limiting
            if ($matchedRoute->getPath() !== '/api/login') {
                RateLimiter::handle(
                    (int)($_ENV['RATE_LIMIT'] ?? 100),
                    (int)($_ENV['RATE_WINDOW'] ?? 3600)
                );
            }
            $matchedRoute->execute();
        } catch (\Throwable $e) {
            $errorMessage = Security::sanitizeString("Route execution failed: {$e->getMessage()} at {$e->getFile()}:{$e->getLine()}");
            error_log($errorMessage);
            (new Response())->error($e->getMessage(), $e->getCode() ?: 500);
            if (($_ENV['APP_ENV'] ?? 'production') !== 'production' && $whoops) {
                $whoops->handleException($e);
            }
            exit;
        }
    }

    /**
     * Cache routes to improve performance
     *
     * @throws RuntimeException If cache directory is not writable
     */
    public static function cacheRoutes(): void {
        $cacheFile = self::getCacheFile();
        $cacheDir = dirname($cacheFile);
        if (!is_dir($cacheDir)) {
            if (!mkdir($cacheDir, 0755, true)) {
                $errorMessage = Security::sanitizeString("Failed to create cache directory: {$cacheDir}");
                error_log($errorMessage);
                throw new RuntimeException($errorMessage);
            }
        }
        if (!is_writable($cacheDir)) {
            $errorMessage = Security::sanitizeString("Cache directory is not writable: {$cacheDir}");
            error_log($errorMessage);
            throw new RuntimeException($errorMessage);
        }
        $export = var_export(self::$routes, true);
        if (file_put_contents($cacheFile, "<?php return {$export};") === false) {
            $errorMessage = Security::sanitizeString("Failed to write routes cache: {$cacheFile}");
            error_log($errorMessage);
            throw new RuntimeException($errorMessage);
        }
        self::$routesCached = true;
    }

    /**
     * Get all routes
     *
     * @return RouteDefinition[]
     */
    public static function getRoutes(): array {
        return self::$routes;
    }

    /**
     * Set routes
     *
     * @param RouteDefinition[] $routes
     */
    public static function setRoutes(array $routes): void {
        self::$routes = $routes;
    }

    /**
     * Set prefix
     *
     * @param string $prefix
     */
    public static function setPrefix(string $prefix): void {
        self::$prefix = rtrim($prefix, '/') . '/';
    }

    /**
     * Get prefix
     *
     * @return string
     */
    public static function getPrefix(): string {
        return self::$prefix;
    }

    /**
     * Prepend prefix to path
     *
     * @param string $path
     * @param string|null $prefix
     * @return string Prefixed path
     */
    public static function prefixPath(string $path, ?string $prefix = null): string {
        $prefix = $prefix ?? self::$prefix;
        if ($path === '/') {
            return rtrim($prefix, '/');
        }
        return rtrim($prefix, '/') . '/' . ltrim($path, '/');
    }
}
