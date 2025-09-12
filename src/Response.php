<?php

declare(strict_types=1);

namespace Core;

use Core\Security;

/**
 * Response - Class for handling HTTP responses
 */
class Response {
    private int $statusCode;
    private array $headers;
    private $body;

    /**
     * Constructor
     *
     * @param mixed $body Response body
     * @param int $statusCode HTTP status code
     * @param array $headers Additional headers
     */
    public function __construct($body = null, int $statusCode = 200, array $headers = []) {
        $this->body = $body;
        $this->statusCode = $statusCode;
        $this->headers = Security::sanitizeArray($headers);
    }

    /**
     * Set response status code
     *
     * @param int $statusCode
     * @return self
     */
    public function status(int $statusCode): self {
        $this->statusCode = $statusCode;
        return $this;
    }

    /**
     * Set response header
     *
     * @param string $key
     * @param string $value
     * @return self
     */
    public function header(string $key, string $value): self {
        $this->headers[Security::sanitizeString($key)] = Security::sanitizeString($value);
        return $this;
    }

    /**
     * Set JSON response
     *
     * @param mixed $data
     * @return self
     */
    public function json($data): self {
        $this->body = $data;
        $this->header('Content-Type', 'application/json');
        return $this;
    }

    /**
     * Send response
     *
     * @throws \JsonException If JSON encoding fails
     */
    public function send(): never {
        http_response_code($this->statusCode);
        foreach ($this->headers as $key => $value) {
            header("$key: $value");
        }
        if (($this->headers['Content-Type'] ?? '') === 'application/json') {
            try {
                echo json_encode(Security::sanitizeArray((array)$this->body), JSON_THROW_ON_ERROR);
            } catch (\JsonException $e) {
                error_log("JSON encode error: " . $e->getMessage());
                http_response_code(500);
                echo json_encode(['message' => Security::sanitizeString('Internal server error')], JSON_THROW_ON_ERROR);
                exit;
            }
        } else {
            echo Security::sanitizeString((string)$this->body);
        }
        exit;
    }

    /**
     * Redirect to another URL
     *
     * @param string $url Target URL
     * @param int $statusCode HTTP status code (301 or 302)
     * @throws \InvalidArgumentException If URL is invalid
     */
    public function redirect(string $url, int $statusCode = 302): never {
        $url = Security::sanitizeString($url);
        if ($url === null || !filter_var($url, FILTER_VALIDATE_URL)) {
            throw new \InvalidArgumentException('Invalid redirect URL');
        }
        // Allow same-host redirects or absolute URLs within trusted domains
        $parsedUrl = parse_url($url);
        $requestHost = $_SERVER['HTTP_HOST'] ?? '';
        $allowedHosts = explode(',', $_ENV['ALLOWED_REDIRECT_HOSTS'] ?? $requestHost);
        $urlHost = $parsedUrl['host'] ?? $requestHost;
        if ($urlHost !== $requestHost && !in_array($urlHost, $allowedHosts, true)) {
            throw new \InvalidArgumentException('Redirect URL not allowed');
        }
        $this->status($statusCode)->header('Location', $url)->send();
        exit; // Ensure termination
    }

    /**
     * Send error response
     *
     * @param string $message Error message
     * @param int $statusCode HTTP status code
     * @throws \JsonException If JSON encoding fails
     */
    public function error(string $message, int $statusCode = 400): never {
        $this->status($statusCode)->json(['message' => Security::sanitizeString($message)])->send();
        exit; // Ensure termination
    }
}