<?php

declare(strict_types=1);

namespace Core;

use Core\Request;
use Core\Response;
use Core\Security;

/**
 * Controller - Base class for application controllers
 */
class Controller {
    protected Request $request;
    protected Response $response;

    /**
     * Constructor
     */
    public function __construct() {
        // Session is started in Route.php via Security::secureSession
        $this->request = new Request();
        $this->response = new Response();
    }

    /**
     * Render a view with sanitized data and CSRF token
     *
     * @param string $view View file path (relative to app/views)
     * @param array $data Data to pass to the view
     * @throws \RuntimeException If view file not found
     */
    protected function view(string $view, array $data = []): void {
        $sanitizedData = Security::sanitizeArray($data);
        $sanitizedData['csrf_token'] = Security::generateCsrfToken();
        extract($sanitizedData);
        $viewPath = realpath(__DIR__ . "/../../app/views/{$view}.php");
        if (!$viewPath || !file_exists($viewPath)) {
            throw new \RuntimeException("View file not found: {$view}");
        }
        require_once $viewPath;
    }

    /**
     * Redirect to a URL
     *
     * @param string $url Target URL
     * @throws \RuntimeException If URL is invalid
     */
    protected function redirect(string $url): never {
        $url = Security::sanitizeString($url);
        if ($url === null) {
            throw new \RuntimeException('Invalid redirect URL');
        }
        $this->response->redirect($url); // Response::redirect includes exit
    }

    /**
     * Output JSON response
     *
     * @param mixed $data Data to encode as JSON
     * @param int $statusCode HTTP status code
     * @throws \JsonException If JSON encoding fails
     */
    protected function json(mixed $data, int $statusCode = 200): never {
        header('Content-Type: application/json');
        http_response_code($statusCode);
        $data = is_object($data) ? (array) $data : $data;
        echo json_encode(Security::sanitizeArray((array)$data), JSON_THROW_ON_ERROR);
        exit;
    }

    /**
     * Validate CSRF token from request
     *
     * @return bool True if valid, false otherwise
     */
    protected function validateCsrf(): bool {
        $token = $this->request->post('csrf_token') ?? '';
        return Security::verifyCsrfToken($token);
    }

    /**
     * Securely handle file upload
     *
     * @param string $field Form field name
     * @param string $targetDir Target directory
     * @param array $allowedTypes Allowed MIME types
     * @param int $maxSize Maximum file size in bytes
     * @return string Uploaded file path
     * @throws \RuntimeException If upload fails
     */
    protected function uploadFile(
        string $field,
        string $targetDir,
        array $allowedTypes = ['image/jpeg', 'image/png', 'application/pdf'],
        int $maxSize = 10485760 // 10MB
    ): string {
        $file = $this->request->file($field);
        if (!$file || $file['error'] !== UPLOAD_ERR_OK) {
            throw new \RuntimeException('File upload error: ' . ($file['error'] ?? 'No file uploaded'));
        }

        // Validate file size
        if ($file['size'] > $maxSize) {
            throw new \RuntimeException('File size exceeds limit');
        }

        // Validate MIME type
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $mimeType = finfo_file($finfo, $file['tmp_name']);
        finfo_close($finfo);
        if (!in_array($mimeType, $allowedTypes, true)) {
            throw new \RuntimeException('Invalid file type');
        }

        $targetDir = rtrim($targetDir, '/') . '/';
        if (!is_dir($targetDir) && !mkdir($targetDir, 0755, true)) {
            throw new \RuntimeException('Failed to create upload directory');
        }

        $fileName = Security::generateRandomString(16) . '_' . Security::sanitizeString(basename($file['name']));
        $targetPath = $targetDir . $fileName;

        if (!move_uploaded_file($file['tmp_name'], $targetPath)) {
            throw new \RuntimeException('Failed to move uploaded file');
        }

        return $targetPath;
    }
}