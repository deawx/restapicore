<?php

declare(strict_types=1);

namespace Core;

use PDO;
use RuntimeException;

/**
 * Security - คลาสสำหรับจัดการความปลอดภัย เช่น headers, sanitization, CSRF, และ password hashing
 */
final class Security {
    /**
     * Default Content Security Policy directives
     * @var array<string, string>
     */
    private static array $defaultCSPDirectives = [
        'default-src' => "'self'",
        'script-src' => "'self' 'unsafe-inline' 'unsafe-eval'",
        'style-src' => "'self' 'unsafe-inline'",
        'img-src' => "'self' data: https:",
        'font-src' => "'self'",
        'connect-src' => "'self'",
        'frame-src' => "'none'",
        'object-src' => "'none'"
    ];

    /**
     * Set security headers for HTTP responses
     * @return void
     */
    public static function setSecurityHeaders(): void {
        // Content Security Policy
        $csp = self::buildCSPHeader();
        header("Content-Security-Policy: {$csp}");
        // Additional security headers
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('X-XSS-Protection: 1; mode=block');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
        // Secure cookie parameters
        $params = session_get_cookie_params();
        session_set_cookie_params([
            'lifetime' => $params['lifetime'],
            'path' => '/',
            'domain' => $_SERVER['HTTP_HOST'] ?? '',
            'secure' => true,
            'httponly' => true,
            'samesite' => 'Strict' // ปรับเป็น Strict เพื่อความปลอดภัย
        ]);
    }

    /**
     * Build Content Security Policy header
     * @return string
     */
    private static function buildCSPHeader(): string {
        $policy = [];
        foreach (self::$defaultCSPDirectives as $directive => $value) {
            $policy[] = "{$directive} {$value}";
        }
        return implode('; ', $policy);
    }

    /**
     * Configure secure session settings
     * @return void
     */
    public static function secureSession(): void {
        if (session_status() === PHP_SESSION_NONE) {
            ini_set('session.cookie_httponly', '1');
            ini_set('session.use_only_cookies', '1');
            ini_set('session.use_strict_mode', '1');
            ini_set('session.cookie_secure', '1');
            ini_set('session.cookie_samesite', 'Strict');
            ini_set('session.gc_maxlifetime', (string)($_ENV['SESSION_TIMEOUT'] ?? 1800));
            session_start();
        }
        if (!isset($_SESSION['created'])) {
            $_SESSION['created'] = time();
        } elseif (time() - $_SESSION['created'] > 3600) {
            // Regenerate session ID every hour
            session_regenerate_id(true);
            $_SESSION['created'] = time();
        }
    }

    /**
     * Sanitize and validate string input
     * @param string|null $input Input to sanitize
     * @param string $type Type of validation (email, url, text, number)
     * @param int $maxLength Maximum allowed length
     * @return string|null Sanitized input or null if invalid
     */
    public static function sanitize(?string $input, string $type = 'text', int $maxLength = 255): ?string {
        if ($input === null) {
            return null;
        }
        // Trim whitespace
        $input = trim($input);
        // Enforce maximum length
        if (strlen($input) > $maxLength) {
            $input = substr($input, 0, $maxLength);
        }
        // Type-specific validation
        switch ($type) {
            case 'email':
                return filter_var($input, FILTER_VALIDATE_EMAIL) ?
                    filter_var($input, FILTER_SANITIZE_EMAIL) : null;
            case 'url':
                return filter_var($input, FILTER_VALIDATE_URL) ?
                    filter_var($input, FILTER_SANITIZE_URL) : null;
            case 'number':
                return filter_var($input, FILTER_VALIDATE_INT) ?
                    filter_var($input, FILTER_SANITIZE_NUMBER_INT) : null;
            case 'text':
            default:
                // Remove ASCII control characters
                $input = preg_replace('/[\x00-\x1F\x7F]/u', '', $input);
                return htmlspecialchars($input, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        }
    }

    /**
     * Sanitize string input (wrapper for sanitize with text type)
     * @param string|null $input Input to sanitize
     * @param int $maxLength Maximum allowed length
     * @return string|null Sanitized string or null if invalid
     */
    public static function sanitizeString(?string $input, int $maxLength = 255): ?string {
        return self::sanitize($input, 'text', $maxLength);
    }

    /**
     * Sanitize and validate array input recursively
     * @param array<mixed> $input Array to sanitize
     * @param array<string,string> $rules Validation rules for specific keys
     * @return array<mixed> Sanitized array
     */
    public static function sanitizeArray(array $input, array $rules = []): array {
        $result = [];
        foreach ($input as $key => $value) {
            if (is_array($value)) {
                $result[$key] = self::sanitizeArray($value, $rules);
            } elseif (is_string($value)) {
                $type = $rules[$key] ?? 'text';
                $result[$key] = self::sanitize($value, $type);
            } else {
                $result[$key] = $value;
            }
        }
        return $result;
    }

    /**
     * Sanitize SQL query parameters
     * @param mixed $value Value to sanitize
     * @param PDO $pdo PDO connection
     * @return string Sanitized value
     */
    public static function sanitizeSQL(mixed $value, PDO $pdo): string {
        if (is_null($value)) {
            return 'NULL';
        }
        if (is_bool($value)) {
            return $value ? '1' : '0';
        }
        if (is_int($value) || is_float($value)) {
            return (string)$value;
        }
        return $pdo->quote((string)$value);
    }

    /**
     * Generate CSRF token with configurable expiration
     * @param int|null $expiry Token expiry time in seconds (null uses .env or default)
     * @return string CSRF token
     * @throws RuntimeException If random_bytes fails
     */
    public static function generateCsrfToken(?int $expiry = null): string {
        $expiry = $expiry ?? (int)($_ENV['CSRF_EXPIRY'] ?? 3600);
        try {
            $token = bin2hex(random_bytes(32));
            $_SESSION['csrf_token'] = [
                'value' => $token,
                'expiry' => time() + $expiry
            ];
            return $token;
        } catch (\Exception $e) {
            error_log("CSRF token generation failed: {$e->getMessage()}");
            throw new RuntimeException('Failed to generate CSRF token');
        }
    }

    /**
     * Verify CSRF token
     * @param string $token Token to verify
     * @return bool True if valid, false otherwise
     */
    public static function verifyCsrfToken(string $token): bool {
        if (
            !isset($_SESSION['csrf_token']) ||
            !isset($_SESSION['csrf_token']['value']) ||
            !isset($_SESSION['csrf_token']['expiry'])
        ) {
            return false;
        }
        if (time() > $_SESSION['csrf_token']['expiry']) {
            unset($_SESSION['csrf_token']);
            return false;
        }
        $valid = hash_equals($_SESSION['csrf_token']['value'], $token);
        if ($valid) {
            self::generateCsrfToken();
        }
        return $valid;
    }

    /**
     * Generate secure random string
     * @param int $length Length of the string
     * @param string $chars Characters to use
     * @return string Random string
     * @throws RuntimeException If random_bytes fails
     */
    public static function generateRandomString(int $length = 32, string $chars = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'): string {
        try {
            $bytes = random_bytes($length);
            $result = '';
            $max = mb_strlen($chars, '8bit') - 1;
            for ($i = 0; $i < $length; $i++) {
                $result .= $chars[ord($bytes[$i]) % ($max + 1)];
            }
            return $result;
        } catch (\Exception $e) {
            error_log("Random string generation failed: {$e->getMessage()}");
            throw new RuntimeException('Failed to generate random string');
        }
    }

    /**
     * Hash password securely using BCRYPT
     * @param string $password Password to hash
     * @return string Hashed password
     * @throws RuntimeException If hashing fails
     */
    // public static function hashPassword(string $password): string {
    //     try {
    //         $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    //         if ($hash === false) {
    //             throw new RuntimeException('Password hashing failed');
    //         }
    //         return $hash;
    //     } catch (\Exception $e) {
    //         $message = self::sanitizeString($e->getMessage());
    //         error_log("Password hashing failed: {$message}");
    //         throw new RuntimeException('Failed to hash password');
    //     }
    // }
    public static function hashPassword(string $password): string {
        try {
            $algo = $_ENV['PASSWORD_HASH_ALGO'] ?? PASSWORD_BCRYPT;
            $options = $algo === PASSWORD_BCRYPT ? ['cost' => (int)($_ENV['BCRYPT_COST'] ?? 12)] : [];
            $hash = password_hash($password, $algo, $options);
            if ($hash === false) {
                throw new RuntimeException('Password hashing failed');
            }
            return $hash;
        } catch (\Exception $e) {
            $message = self::sanitizeString($e->getMessage());
            error_log("Password hashing failed: {$message}");
            throw new RuntimeException('Failed to hash password');
        }
    }
    /**
     * Verify password against hash
     * @param string $password Password to verify
     * @param string $hash Hash to verify against
     * @return bool True if valid, false otherwise
     */
    public static function verifyPassword(string $password, string $hash): bool {
        return password_verify($password, $hash);
    }
}