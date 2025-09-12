<?php

declare(strict_types=1);

namespace Core;

use PDO;
use PDOException;
use Medoo\Medoo;
use Core\Security;
use RuntimeException;

/**
 * Database - Manages database connections using Singleton Pattern
 * Supports auto-reconnect on connection loss (e.g., MySQL errors 2006/2013)
 */
final class Database {
    private static ?self $instance = null;
    private Medoo $connection;
    private int $reconnectAttempts = 0;
    private const MAX_RECONNECT_ATTEMPTS = 3;

    /**
     * Private constructor
     *
     * @throws RuntimeException If connection fails
     */
    private function __construct() {
        try {
            $this->validateConfig();
            $this->initializeConnection();
        } catch (PDOException $e) {
            $message = Security::sanitizeString($e->getMessage());
            error_log("Database connection failed: {$message}");
            throw new RuntimeException("Failed to connect to database: {$message}", $e->getCode(), $e);
        }
    }

    /**
     * Validate database configuration
     *
     * @throws RuntimeException If required config is missing
     */
    private function validateConfig(): void {
        $required = ['DB_TYPE', 'DB_HOST', 'DB_NAME', 'DB_USER', 'DB_PASSWORD'];
        foreach ($required as $key) {
            if (!isset($_ENV[$key])) {
                throw new RuntimeException("Missing required configuration: {$key}");
            }
        }
    }

    /**
     * Initialize database connection
     *
     * @throws PDOException If connection fails
     */
    private function initializeConnection(): void {
        $config = [
            'type' => Security::sanitizeString($_ENV['DB_TYPE']),
            'host' => Security::sanitizeString($_ENV['DB_HOST']),
            'database' => Security::sanitizeString($_ENV['DB_NAME']),
            'username' => Security::sanitizeString($_ENV['DB_USER'] ?? 'root'),
            'password' => Security::sanitizeString($_ENV['DB_PASSWORD']),
            'port' => (int)($_ENV['DB_PORT'] ?? 3306),
            'charset' => Security::sanitizeString($_ENV['DB_CHARSET'] ?? 'utf8mb4'),
            'error' => PDO::ERRMODE_EXCEPTION,
            'option' => [
                PDO::ATTR_CASE => PDO::CASE_NATURAL,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
                PDO::ATTR_PERSISTENT => filter_var($_ENV['DB_PERSISTENT'] ?? false, FILTER_VALIDATE_BOOLEAN),
            ],
            'command' => [
                'SET SQL_MODE=ANSI_QUOTES',
            ],
        ];
        $this->connection = new Medoo($config);
        $this->reconnectAttempts = 0;
        error_log('Database connection initialized successfully');
    }

    /**
     * Check and reconnect if connection is lost
     *
     * @throws RuntimeException If reconnect attempts exceed limit
     * @throws PDOException If non-connection error occurs
     */
    private function checkAndReconnect(): void {
        try {
            $this->connection->pdo->query('SELECT 1');
            $this->reconnectAttempts = 0;
        } catch (PDOException $e) {
            $errorCode = (int)$e->getCode();
            if ($errorCode === 2006 || $errorCode === 2013) {
                $message = Security::sanitizeString($e->getMessage());
                error_log("Database connection lost (code: {$errorCode}). Attempting reconnect... (Attempt: " . ($this->reconnectAttempts + 1) . ")");
                $this->reconnect();
            } else {
                throw $e;
            }
        }
    }

    /**
     * Reconnect to database
     *
     * @throws RuntimeException If reconnect attempts exceed limit
     */
    private function reconnect(): void {
        if ($this->reconnectAttempts >= self::MAX_RECONNECT_ATTEMPTS) {
            throw new RuntimeException('Max reconnect attempts reached. Database connection failed permanently.');
        }
        $this->reconnectAttempts++;
        try {
            $this->initializeConnection();
            error_log("Database reconnected successfully (Attempt: {$this->reconnectAttempts})");
        } catch (PDOException $e) {
            $message = Security::sanitizeString($e->getMessage());
            error_log("Reconnect failed: {$message}");
            throw new RuntimeException("Failed to reconnect to database: {$message}", $e->getCode(), $e);
        }
    }

    /**
     * Get singleton instance
     *
     * @return self
     * @throws RuntimeException If connection fails
     * @throws \Exception If recursive call detected
     */
    public static function getInstance(): self {
        // Thread-safe singleton initialization
        if (self::$instance === null) {
            static $lock = false;
            if ($lock) {
                throw new \RuntimeException('Recursive call detected in Database::getInstance');
            }
            $lock = true;
            try {
                self::$instance = new self();
            } catch (\Exception $e) {
                $lock = false;
                throw $e;
            }
            $lock = false;
        }
        self::$instance->checkAndReconnect();
        return self::$instance;
    }

    /**
     * Get connection object
     *
     * @return Medoo
     * @throws RuntimeException If connection is not initialized
     */
    public function getConnection(): Medoo {
        if (!isset($this->connection)) {
            throw new RuntimeException('Database connection not initialized');
        }
        return $this->connection;
    }

    /**
     * Initialize connection
     *
     * @throws RuntimeException If connection fails
     */
    public static function connect(): void {
        self::getInstance();
    }

    /**
     * Prevent cloning
     */
    private function __clone() {
    }

    /**
     * Prevent unserialization
     *
     * @throws RuntimeException
     */
    public function __wakeup(): void {
        throw new RuntimeException('Unserialization of Database object is not allowed');
    }
}