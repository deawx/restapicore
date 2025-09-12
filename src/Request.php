<?php

declare(strict_types=1);

namespace Core;

use Core\Security;
use InvalidArgumentException;

/**
 * Request - Handles HTTP request data
 */
class Request {
    private array $query;
    private array $post;
    private array $json;
    private array $headers;
    /** @var array<string, array{name: string, type: string, tmp_name: string, error: int, size: int}> */
    private array $files;
    private string $method;
    private string $uri;

    /**
     * Constructor - Initialize request data
     */
    public function __construct() {
        $this->method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
        $this->uri = Security::sanitizeString(parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?? '');
        $this->query = Security::sanitizeArray($_GET);
        $this->post = Security::sanitizeArray($_POST);
        $this->json = $this->parseJsonBody();
        $this->headers = $this->sanitizeHeaders(getallheaders());
        $this->files = $this->sanitizeFiles($_FILES);
    }

    /**
     * Sanitize HTTP headers
     *
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    private function sanitizeHeaders(array $headers): array {
        $sanitized = [];
        foreach ($headers as $key => $value) {
            $sanitized[Security::sanitizeString($key)] = Security::sanitizeString($value);
        }
        return $sanitized;
    }

    /**
     * Sanitize uploaded files
     *
     * @param array<string, mixed> $files
     * @return array<string, array{name: string, type: string, tmp_name: string, error: int, size: int}>
     */
    private function sanitizeFiles(array $files): array {
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        if ($finfo === false) {
            error_log('Failed to open finfo for file MIME type detection');
            return [];
        }

        $allowedTypes = ['image/jpeg', 'image/png'];
        $maxSize = 2097152; // 2MB
        $sanitized = [];

        foreach ($files as $key => $file) {
            // Ensure error and size are treated as integers
            $error = (int)($file['error'] ?? UPLOAD_ERR_NO_FILE);
            $size = (int)($file['size'] ?? 0);

            if ($error === UPLOAD_ERR_OK && is_file($file['tmp_name'])) {
                $mime = finfo_file($finfo, $file['tmp_name']) ?: '';
                if (in_array($mime, $allowedTypes, true) && $size <= $maxSize) {
                    $sanitized[$key] = [
                        'name' => Security::sanitizeString($file['name'] ?? ''),
                        'type' => $mime,
                        'tmp_name' => $file['tmp_name'],
                        'error' => $error,
                        'size' => $size,
                    ];
                }
            }
        }

        finfo_close($finfo);
        return $sanitized;
    }

    /**
     * Parse JSON body from input
     *
     * @return array<string, mixed>
     */
    private function parseJsonBody(): array {
        $input = file_get_contents('php://input');
        try {
            $data = json_decode($input, true, 512, JSON_THROW_ON_ERROR);
            return is_array($data) ? Security::sanitizeArray($data) : [];
        } catch (\JsonException $e) {
            error_log("JSON decode error: " . Security::sanitizeString($e->getMessage()));
            return [];
        }
    }

    /**
     * Get HTTP method
     *
     * @return string
     */
    public function getMethod(): string {
        return $this->method;
    }

    /**
     * Get request URI
     *
     * @return string
     */
    public function getUri(): string {
        return $this->uri;
    }

    /**
     * Get query parameter
     *
     * @param string $key
     * @param mixed $default
     * @return mixed
     */
    public function query(string $key, $default = null): mixed {
        return $this->query[$key] ?? $default;
    }

    /**
     * Get all query parameters
     *
     * @return array<string, mixed>
     */
    public function allQuery(): array {
        return $this->query;
    }

    /**
     * Get POST data
     *
     * @param string $key
     * @param mixed $default
     * @return mixed
     */
    public function post(string $key, $default = null): mixed {
        return $this->post[$key] ?? $default;
    }

    /**
     * Get all POST data
     *
     * @return array<string, mixed>
     */
    public function allPost(): array {
        return $this->post;
    }

    /**
     * Get JSON body data
     *
     * @param string $key
     * @param mixed $default
     * @return mixed
     */
    public function json(string $key, $default = null): mixed {
        return $this->json[$key] ?? $default;
    }

    /**
     * Get all JSON body data
     *
     * @return array<string, mixed>
     */
    public function allJson(): array {
        return $this->json;
    }

    /**
     * Get header
     *
     * @param string $key
     * @param string|null $default
     * @return string|null
     */
    public function header(string $key, ?string $default = null): ?string {
        return $this->headers[$key] ?? $default;
    }

    /**
     * Get all headers
     *
     * @return array<string, string>
     */
    public function allHeaders(): array {
        return $this->headers;
    }

    /**
     * Get uploaded file
     *
     * @param string $key
     * @return array{name: string, type: string, tmp_name: string, error: int, size: int}|null
     */
    public function file(string $key): ?array {
        return $this->files[$key] ?? null;
    }

    /**
     * Get all uploaded files
     *
     * @return array<string, array{name: string, type: string, tmp_name: string, error: int, size: int}>
     */
    public function allFiles(): array {
        return $this->files;
    }

    /**
     * Validate input data
     *
     * @param array<string, string> $rules Validation rules (e.g., ['name' => 'required|string|min:3|max:50', 'email' => 'required|email|unique:users,email,except,id,1'])
     * @return array<string, mixed> Validated data
     * @throws InvalidArgumentException If validation fails
     */
    public function validate(array $rules): array {
        $data = $this->getInputData();
        $validated = [];
        $db = Database::getInstance()->getConnection();

        // Check CSRF for POST/PUT/DELETE
        if (in_array($this->method, ['POST', 'PUT', 'DELETE'], true)) {
            $token = $this->post('csrf_token') ?? $this->json('csrf_token') ?? $this->header('X-CSRF-Token');
            if (!Security::verifyCsrfToken($token)) {
                throw new InvalidArgumentException('Invalid CSRF token');
            }
        }

        foreach ($rules as $field => $ruleSet) {
            $rulesList = explode('|', $ruleSet);
            $value = $data[$field] ?? null;

            foreach ($rulesList as $rule) {
                [$ruleName, $param] = array_pad(explode(':', $rule, 2), 2, null);
                $params = $param ? explode(',', $param) : [];

                switch ($ruleName) {
                    case 'required':
                        if (is_null($value) || $value === '') {
                            throw new InvalidArgumentException("Field {$field} is required");
                        }
                        break;
                    case 'string':
                        if (!is_null($value) && !is_string($value)) {
                            throw new InvalidArgumentException("Field {$field} must be a string");
                        }
                        break;
                    case 'email':
                        if (!is_null($value) && !filter_var($value, FILTER_VALIDATE_EMAIL)) {
                            throw new InvalidArgumentException("Field {$field} must be a valid email");
                        }
                        break;
                    case 'numeric':
                        if (!is_null($value) && !is_numeric($value)) {
                            throw new InvalidArgumentException("Field {$field} must be numeric");
                        }
                        break;
                    case 'array':
                        if (!is_null($value) && !is_array($value)) {
                            throw new InvalidArgumentException("Field {$field} must be an array");
                        }
                        break;
                    case 'min':
                        $minValue = isset($params[0]) ? (int)$params[0] : 0;
                        if (!is_null($value) && strlen((string)$value) < $minValue) {
                            throw new InvalidArgumentException("Field {$field} must be at least {$minValue} characters");
                        }
                        break;
                    case 'max':
                        $maxValue = isset($params[0]) ? (int)$params[0] : 0;
                        if (!is_null($value) && strlen((string)$value) > $maxValue) {
                            throw new InvalidArgumentException("Field {$field} must not exceed {$maxValue} characters");
                        }
                        break;
                    case 'unique':
                        if (!is_null($value)) {
                            $table = $params[0] ?? '';
                            $column = $params[1] ?? $field;
                            $exceptField = $params[2] ?? null;
                            $exceptValue = isset($params[3]) ? (string)$params[3] : null;
                            $conditions = [$column => $value];
                            if ($exceptField && $exceptValue) {
                                $conditions[$exceptField . '[!]'] = $exceptValue;
                            }
                            if ($table && $db->has($table, $conditions)) {
                                throw new InvalidArgumentException("Field {$field} must be unique");
                            }
                        }
                        break;
                }
            }

            if (!is_null($value)) {
                $type = in_array('email', $rulesList) ? 'email' : 'text';
                $validated[$field] = is_array($value) ? Security::sanitizeArray($value) : Security::sanitize((string)$value, $type);
            }
        }

        return $validated;
    }

    /**
     * Get merged input data
     *
     * @return array<string, mixed>
     */
    private function getInputData(): array {
        return array_merge($this->query, $this->post, $this->json);
    }
}