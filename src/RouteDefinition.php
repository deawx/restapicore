<?php

declare(strict_types=1);

namespace Core;

use Closure;
use RuntimeException;

/**
 * RouteDefinition - คลาสสำหรับกำหนดและจัดการเส้นทาง
 */
class RouteDefinition {
    private string $method;
    private string $path;
    private $controller;
    /** @var callable|null */
    private $middleware;
    private array $params = [];
    private static array $pathRegexCache = [];

    /**
     * @param string $method HTTP method (GET, POST, etc.)
     * @param string $path Route path (เช่น /users/{id})
     * @param string|Closure $controller Controller (เช่น UserController@method) หรือ Closure
     * @param callable|null $middleware Middleware สำหรับ route
     */
    public function __construct(string $method, string $path, $controller, $middleware = null) {
        if (!is_string($controller) && !$controller instanceof Closure) {
            throw new \InvalidArgumentException('Controller must be string or Closure');
        }
        if ($middleware !== null && !is_callable($middleware)) {
            throw new \InvalidArgumentException('Middleware must be callable or null');
        }
        $this->method = strtoupper($method);
        $this->path = rtrim($path, '/');
        $this->controller = $controller;
        $this->middleware = $middleware;

        // Cache regex for path
        if (count(self::$pathRegexCache) > 100) {
            self::$pathRegexCache = array_slice(self::$pathRegexCache, -50, null, true);
        }
        if (!isset(self::$pathRegexCache[$path])) {
            self::$pathRegexCache[$path] = $this->generatePathRegex($path);
        }
    }

    /**
     * สร้าง regex สำหรับ path
     *
     * @param string $path
     * @return string
     * @throws InvalidArgumentException
     */
    private function generatePathRegex(string $path): string {
        if (!preg_match('/^[\/a-zA-Z0-9\-_{}]+$/', $path)) {
            throw new \InvalidArgumentException('Invalid route path format');
        }
        $pathRegex = preg_replace(
            '/\{([a-zA-Z][a-zA-Z0-9_]*)\}/',
            '(?P<$1>[a-zA-Z0-9\-_]+)',
            $path
        );
        $pathRegex = str_replace('/', '\/', $pathRegex);
        return '/^' . $pathRegex . '(\/)?$/';
    }

    /**
     * ตรวจสอบและ sanitize parameters
     *
     * @param array $params
     * @return array
     * @throws InvalidArgumentException
     */
    private function validateParams(array $params): array {
        $validatedParams = [];
        foreach ($params as $param) {
            $param = Security::sanitizeString($param);
            if ($param === null || $param === '') {
                throw new \InvalidArgumentException('Invalid route parameter');
            }
            $validatedParams[] = $param;
        }
        return $validatedParams;
    }

    /**
     * จับคู่ route กับ request
     *
     * @param string $requestMethod
     * @param string $requestUri
     * @return bool
     */
    public function match(string $requestMethod, string $requestUri): bool {
        if (!in_array($requestMethod, ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'HEAD'], true)) {
            return false;
        }
        $requestUri = rtrim($requestUri, '/');
        if ($this->method !== 'ANY' && $this->method !== $requestMethod) {
            return false;
        }
        if (preg_match(self::$pathRegexCache[$this->path], $requestUri, $matches)) {
            $params = [];
            foreach ($matches as $key => $value) {
                if (is_string($key) && $value !== null) {
                    $params[] = $value;
                }
            }
            try {
                $this->params = $this->validateParams($params);
                return true;
            } catch (\InvalidArgumentException) {
                return false;
            }
        }
        return false;
    }

    /**
     * รัน controller หรือ Closure
     *
     * @throws RuntimeException
     */
    public function execute(): void {
        try {
            if ($this->controller instanceof Closure) {
                $result = call_user_func_array($this->controller, $this->params);
            } else {
                $result = $this->invokeController($this->controller, $this->params);
            }
            if (is_array($result) || is_object($result)) {
                header('Content-Type: application/json');
                echo json_encode($result, JSON_THROW_ON_ERROR);
            } elseif (is_string($result)) {
                echo $result;
            }
        } catch (\Throwable $e) {
            throw new RuntimeException("Controller execution failed: {$e->getMessage()}", $e->getCode(), $e);
        }
    }

    /**
     * เรียก controller
     *
     * @param string $controllerAction
     * @param array $params
     * @return mixed
     * @throws RuntimeException
     */
    private function invokeController(string $controllerAction, array $params) {
        [$controller, $method] = explode('@', $controllerAction);
        $controllerClass = "Core\\Controllers\\$controller";
        static $classExistsCache = [];
        if (!isset($classExistsCache[$controllerClass])) {
            $classExistsCache[$controllerClass] = class_exists($controllerClass);
        }
        if (!$classExistsCache[$controllerClass]) {
            throw new RuntimeException("Controller class '$controllerClass' not found");
        }
        $controllerInstance = new $controllerClass();
        if (!method_exists($controllerInstance, $method)) {
            throw new RuntimeException("Method '$method' not found in controller '$controllerClass'");
        }
        return call_user_func_array([$controllerInstance, $method], $params);
    }

    public function getMethod(): string {
        return $this->method;
    }

    public function getPath(): string {
        return $this->path;
    }

    public function getController() {
        return $this->controller;
    }

    public function getParams(): array {
        return $this->params;
    }

    /**
     * ดึง middleware
     *
     * @return callable|null
     */
    public function getMiddleware(): ?callable {
        return $this->middleware;
    }
}