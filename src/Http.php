<?php

declare(strict_types=1);

namespace Core;

use CurlHandle;
use RuntimeException;

/**
 * Http - คลาสสำหรับจัดการ HTTP requests ด้วย cURL
 */
final class Http {
    private CurlHandle $curlhandle;
    private array $options = [];
    private array $responseHeaders = [];
    private string $responseBody = '';

    /**
     * Constructor - สร้าง cURL handle และตั้งค่า default options
     */
    public function __construct() {
        $this->curlhandle = curl_init();
        $this->setDefaults();
    }

    /**
     * กำหนด HTTP headers สำหรับ request
     * @param string[] $headers Array ของ headers
     * @return self
     */
    public function Headers(array $headers): self {
        $this->options[CURLOPT_HTTPHEADER] = $headers;
        return $this;
    }

    /**
     * กำหนด cURL option
     * @param int $option cURL option constant
     * @param mixed $value ค่าสำหรับ option
     * @return self
     */
    public function Option(int $option, $value): self {
        curl_setopt($this->curlhandle, $option, $value);
        return $this;
    }

    /**
     * กำหนด timeout ในหน่วยวินาที
     * @param int $timeout Timeout ในวินาที
     * @return self
     */
    public function Timeout(int $timeout): self {
        $this->Option(CURLOPT_TIMEOUT, $timeout);
        return $this;
    }

    /**
     * กำหนด URL สำหรับ request
     * @param string $url URL เป้าหมาย
     * @return self
     */
    public function Url(string $url): self {
        $this->Option(CURLOPT_URL, $url);
        return $this;
    }

    /**
     * กำหนด HTTP method
     * @param string $method HTTP method (GET, POST, etc.)
     * @return self
     */
    public function Method(string $method): self {
        $this->Option(CURLOPT_CUSTOMREQUEST, strtoupper($method));
        return $this;
    }

    /**
     * กำหนด request body
     * @param mixed $body Request body (string หรือ array)
     * @return self
     */
    public function Body($body): self {
        $this->Option(CURLOPT_POSTFIELDS, $body);
        return $this;
    }

    /**
     * รับ HTTP status code
     * @return int HTTP status code
     */
    public function getStatus(): int {
        return (int)curl_getinfo($this->curlhandle, CURLINFO_HTTP_CODE);
    }

    /**
     * กำหนด encoding สำหรับ request
     * @param string|string[] $encodings Encoding(s) ที่รองรับ
     * @return self
     */
    public function Encoding($encodings): self {
        if (is_array($encodings)) {
            $encodings = implode(',', $encodings);
        }
        $this->Option(CURLOPT_ENCODING, $encodings);
        return $this;
    }

    /**
     * กำหนดจำนวน redirect สูงสุด
     * @param int $maxRedirects จำนวน redirect สูงสุด
     * @return self
     */
    public function MaxRedirects(int $maxRedirects): self {
        $this->Option(CURLOPT_MAXREDIRS, $maxRedirects);
        return $this;
    }

    /**
     * กำหนดการตรวจสอบ SSL peer
     * @param bool $verify ตรวจสอบ SSL certificate หรือไม่
     * @return self
     */
    public function VerifyPeer(bool $verify): self {
        $this->Option(CURLOPT_SSL_VERIFYPEER, $verify);
        if ($verify) {
            $caPath = $_ENV['CA_BUNDLE_PATH'] ?? '/etc/ssl/certs/ca-certificates.crt';
            if (!file_exists($caPath)) {
                error_log("CA bundle not found at: {$caPath}");
                throw new RuntimeException('CA bundle file not found');
            }
            $this->Option(CURLOPT_CAINFO, $caPath);
        }
        return $this;
    }

    /**
     * กำหนด proxy สำหรับ request
     * @param string $proxy Proxy URL
     * @return self
     */
    public function Proxy(string $proxy): self {
        $this->Option(CURLOPT_PROXY, $proxy);
        return $this;
    }

    /**
     * ส่ง HTTP request และ parse response
     * @return string Response body
     * @throws RuntimeException ถ้า cURL ล้มเหลว
     */
    public function Send(): string {
        curl_setopt_array($this->curlhandle, $this->options);
        $response = curl_exec($this->curlhandle);

        if ($response === false) {
            $error = curl_error($this->curlhandle);
            $errno = curl_errno($this->curlhandle);
            error_log("cURL error: {$error} (Code: {$errno})");
            throw new RuntimeException("cURL error: {$error}", $errno);
        }

        // รับ header size
        $headerSize = curl_getinfo($this->curlhandle, CURLINFO_HEADER_SIZE);
        if ($headerSize === 0 || !is_string($response)) {
            error_log("Invalid cURL response or no headers");
            $this->responseHeaders = [];
            $this->responseBody = is_string($response) ? $response : '';
            return $this->responseBody;
        }

        // Parse headers เป็น array
        $headerString = substr($response, 0, $headerSize);
        $this->responseHeaders = $this->parseHeaders($headerString);
        $this->responseBody = substr($response, $headerSize);

        return $this->responseBody;
    }

    /**
     * Parse header string เป็น array
     * @param string $headerString Raw header string
     * @return string[] Parsed headers
     */
    private function parseHeaders(string $headerString): array {
        $headers = [];
        $lines = explode("\r\n", trim($headerString));

        foreach ($lines as $line) {
            // ข้าม empty lines หรือ status line (เช่น HTTP/1.1 200 OK)
            if (empty($line) || preg_match('/^HTTP\/\d\.\d/', $line)) {
                continue;
            }
            // แยก header name และ value
            $parts = explode(':', $line, 2);
            if (count($parts) === 2) {
                $headers[trim($parts[0])] = trim($parts[1]);
            }
        }
        return $headers;
    }

    /**
     * รับ response headers
     * @return string[] Response headers
     */
    public function getHeaders(): array {
        if (empty($this->responseHeaders)) {
            $this->Send();
        }
        return $this->responseHeaders;
    }

    /**
     * รับ response body
     * @return string Response body
     * @throws RuntimeException ถ้า cURL ล้มเหลว
     */
    public function getBody(): string {
        if ($this->responseBody === '') {
            $this->Send();
        }
        return $this->responseBody;
    }

    /**
     * ตั้งค่า default options สำหรับ cURL
     */
    private function setDefaults(): void {
        $defaults = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => true,
            CURLOPT_SSL_VERIFYPEER => ($_ENV['APP_ENV'] === 'production' ? true : false),
            CURLOPT_ENCODING => '',
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 10,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_2TLS,
        ];
        curl_setopt_array($this->curlhandle, $defaults);
    }

    /**
     * รีเซ็ต cURL handle
     */
    public function reset(): void {
        curl_reset($this->curlhandle);
        $this->responseHeaders = [];
        $this->responseBody = '';
        $this->options = [];
        $this->setDefaults();
    }

    /**
     * Destructor - ปิด cURL handle
     */
    public function __destruct() {
        if (isset($this->curlhandle)) {
            curl_close($this->curlhandle);
        }
    }
}