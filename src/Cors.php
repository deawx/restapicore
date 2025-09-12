<?php

declare(strict_types=1);

namespace Core;

class Cors {
    private static array $allowedOrigins = [];
    private static array $allowedMethods = [];
    private static array $allowedHeaders = [];
    private static array $exposedHeaders = [];
    private static int $maxAge = 0;
    private static bool $allowCredentials = false;

    /**
     * Set allowed origins
     *
     * @param array<int, string>|string $origins
     * @return self
     */
    public static function origin($origins): self {
        self::$allowedOrigins = (array) $origins;
        return new self;
    }

    /**
     * Set allowed methods
     *
     * @param array<int, string>|string $methods
     * @return self
     */
    public static function methods($methods): self {
        self::$allowedMethods = (array) $methods;
        return new self;
    }

    /**
     * Set allowed headers
     *
     * @param array<int, string>|string $headers
     * @return self
     */
    public static function headers($headers): self {
        self::$allowedHeaders = (array) $headers;
        return new self;
    }

    /**
     * Set exposed headers
     *
     * @param array<int, string>|string $headers
     * @return self
     */
    public static function expose($headers): self {
        self::$exposedHeaders = (array) $headers;
        return new self;
    }

    /**
     * Set max age for preflight requests
     *
     * @param int $age
     * @return self
     */
    public static function maxAge(int $age): self {
        self::$maxAge = $age;
        return new self;
    }

    /**
     * Allow credentials
     *
     * @param bool $credentials
     * @return self
     */
    public static function credentials(bool $credentials): self {
        self::$allowCredentials = $credentials;
        return new self;
    }

    /**
     * Set CORS headers
     *
     * @return void
     */
    public static function setHeaders(): void {
        $origin = Security::sanitizeString($_SERVER['HTTP_ORIGIN'] ?? '');
        if (in_array('*', self::$allowedOrigins)) {
            header('Access-Control-Allow-Origin: *');
        } elseif ($origin && in_array($origin, self::$allowedOrigins, true)) {
            header("Access-Control-Allow-Origin: $origin");
        }
        if (self::$allowCredentials) {
            header('Access-Control-Allow-Credentials: true');
        }
        if (!empty(self::$exposedHeaders)) {
            header('Access-Control-Expose-Headers: ' . implode(', ', self::$exposedHeaders));
        }
        if (self::$maxAge > 0) {
            header("Access-Control-Max-Age: " . self::$maxAge);
        }
        if (!empty(self::$allowedMethods)) {
            header('Access-Control-Allow-Methods: ' . implode(', ', self::$allowedMethods));
        }
        if (!empty(self::$allowedHeaders)) {
            header('Access-Control-Allow-Headers: ' . implode(', ', self::$allowedHeaders));
        }
    }

    /**
     * Handle CORS preflight requests
     *
     * @return void
     */
    public static function handlePreflight(): void {
        if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
            self::setHeaders();
            header("HTTP/1.1 204 No Content");
            exit;
        }
    }
}