<?php

declare(strict_types=1);

namespace Core;

use RuntimeException;

/**
 * RateLimiter - Handles rate limiting for API requests to prevent abuse
 */
final class RateLimiter {
    /**
     * Handle rate limiting for a request
     *
     * @param int $limit Maximum number of requests allowed
     * @param int $window Time window in seconds
     * @param string|null $identifier Unique identifier (null uses client IP)
     * @return bool True if request is allowed, throws exception if limit exceeded
     * @throws RuntimeException If rate limit is exceeded
     */
    public static function handle(int $limit, int $window, ?string $identifier = null): bool {
        Security::secureSession(); // เริ่ม session ด้วยการตั้งค่าปลอดภัย
        $identifier = $identifier ?? ($_SERVER['REMOTE_ADDR'] ?? 'unknown');
        $identifier = Security::sanitizeString($identifier);
        $key = "rate_limit_{$identifier}";

        // ใช้ session เพื่อเก็บข้อมูล rate limit
        $data = $_SESSION[$key] ?? ['count' => 0, 'start_time' => time()];

        // รีเซ็ต count ถ้า window หมด
        if (time() - $data['start_time'] > $window) {
            $data = ['count' => 0, 'start_time' => time()];
        }

        // ตรวจสอบ limit
        if ($data['count'] >= $limit) {
            $retryAfter = $window - (time() - $data['start_time']);
            header("Retry-After: {$retryAfter}");
            $message = Security::sanitizeString("Rate limit exceeded: {$limit} requests per {$window} seconds");
            error_log($message);
            throw new RuntimeException($message, 429);
        }

        // อัปเดต count
        $data['count']++;
        $_SESSION[$key] = $data;
        error_log("Rate limit check: identifier={$identifier}, count={$data['count']}, window={$window}");

        return true;
    }

    /**
     * Reset rate limit for an identifier
     *
     * @param string|null $identifier Unique identifier (null uses client IP)
     * @return void
     */
    public static function reset(?string $identifier = null): void {
        Security::secureSession();
        $identifier = $identifier ?? ($_SERVER['REMOTE_ADDR'] ?? 'unknown');
        $identifier = Security::sanitizeString($identifier);
        unset($_SESSION["rate_limit_{$identifier}"]);
    }
}