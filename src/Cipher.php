<?php

declare(strict_types=1);

namespace Core;

use RuntimeException;

/**
 * Cipher - Handles encryption and decryption using OpenSSL
 */
final class Cipher {
    private string $key;
    private string $cipher;
    private string $hmacAlgo;

    /**
     * Constructor for Cipher
     *
     * @param ?string $key Encryption key (null generates a new key)
     * @param ?string $cipher Cipher algorithm (null uses .env or default AES-256-CBC)
     * @param string $hmacAlgo HMAC algorithm (default: sha256)
     * @throws RuntimeException If OpenSSL extension is not loaded or key length is invalid
     */
    public function __construct(?string $key = null, ?string $cipher = null, string $hmacAlgo = 'sha256') {
        if (!extension_loaded('openssl')) {
            throw new RuntimeException('OpenSSL extension is required');
        }
        $this->cipher = $cipher ?? ($_ENV['CIPHER_ALGO'] ?? 'AES-256-CBC');
        $this->hmacAlgo = $hmacAlgo;
        if (!in_array($this->cipher, openssl_get_cipher_methods(), true)) {
            throw new RuntimeException(Security::sanitizeString("Unsupported cipher: {$this->cipher}"));
        }
        if (!in_array($this->hmacAlgo, hash_hmac_algos(), true)) {
            throw new RuntimeException(Security::sanitizeString("Unsupported HMAC algorithm: {$this->hmacAlgo}"));
        }
        $this->key = $key ?? self::generateKey();
        $this->validateKeyLength($this->key, $this->cipher);
    }

    /**
     * Generate a secure encryption key
     *
     * @return string Generated key
     * @throws RuntimeException If key generation fails
     */
    public static function generateKey(): string {
        try {
            return Security::generateRandomString(32, '0123456789abcdef');
        } catch (\Exception $e) {
            $message = Security::sanitizeString($e->getMessage());
            throw new RuntimeException("Key generation failed: {$message}");
        }
    }

    /**
     * Validate key length for the specified cipher
     *
     * @param string $key Encryption key
     * @param string $cipher Cipher algorithm
     * @throws RuntimeException If key length is invalid
     */
    private function validateKeyLength(string $key, string $cipher): void {
        $keyLength = strlen($key);
        $requiredLength = match ($cipher) {
            'AES-128-CBC', 'AES-128-ECB' => 16,
            'AES-192-CBC', 'AES-192-ECB' => 24,
            'AES-256-CBC', 'AES-256-ECB' => 32,
            default => 32, // Default to AES-256-CBC length
        };
        if ($keyLength !== $requiredLength) {
            $message = Security::sanitizeString("Key length must be {$requiredLength} bytes for cipher {$cipher}");
            throw new RuntimeException($message);
        }
    }

    /**
     * Encrypt data
     *
     * @param string $data Data to encrypt
     * @return string Base64-encoded encrypted data (IV + HMAC + ciphertext)
     * @throws RuntimeException If encryption fails
     */
    public function encrypt(string $data): string {
        if (empty($data)) {
            throw new RuntimeException('Data to be encrypted must not be empty');
        }
        try {
            $ivLength = openssl_cipher_iv_length($this->cipher);
            if ($ivLength === false) {
                throw new RuntimeException(Security::sanitizeString("Invalid cipher: {$this->cipher}"));
            }
            $iv = openssl_random_pseudo_bytes($ivLength);
            if ($iv === false) {
                throw new RuntimeException('Failed to generate IV');
            }
            $encrypted = openssl_encrypt($data, $this->cipher, $this->key, OPENSSL_RAW_DATA, $iv);
            if ($encrypted === false) {
                throw new RuntimeException('Encryption failed');
            }
            $hmac = hash_hmac($this->hmacAlgo, $encrypted, $this->key, true);
            return base64_encode($iv . $hmac . $encrypted);
        } catch (\Exception $e) {
            $message = Security::sanitizeString($e->getMessage());
            throw new RuntimeException("Encryption failed: {$message}");
        }
    }

    /**
     * Decrypt data
     *
     * @param string $encryptedData Base64-encoded encrypted data
     * @return string Decrypted data
     * @throws RuntimeException If decryption fails
     */
    public function decrypt(string $encryptedData): string {
        if (empty($encryptedData)) {
            throw new RuntimeException('Data to be decrypted must not be empty');
        }
        try {
            $encryptedData = base64_decode($encryptedData, true);
            if ($encryptedData === false) {
                throw new RuntimeException('Invalid base64-encoded data');
            }
            $ivLength = openssl_cipher_iv_length($this->cipher);
            if ($ivLength === false) {
                throw new RuntimeException(Security::sanitizeString("Invalid cipher: {$this->cipher}"));
            }
            $hmacLength = strlen(hash($this->hmacAlgo, '', true));
            if (strlen($encryptedData) < $ivLength + $hmacLength) {
                throw new RuntimeException('Encrypted data is too short');
            }
            $iv = substr($encryptedData, 0, $ivLength);
            $hmac = substr($encryptedData, $ivLength, $hmacLength);
            $encrypted = substr($encryptedData, $ivLength + $hmacLength);
            $calculatedHmac = hash_hmac($this->hmacAlgo, $encrypted, $this->key, true);
            if (!hash_equals($hmac, $calculatedHmac)) {
                throw new RuntimeException('HMAC validation failed');
            }
            $decrypted = openssl_decrypt($encrypted, $this->cipher, $this->key, OPENSSL_RAW_DATA, $iv);
            if ($decrypted === false) {
                throw new RuntimeException('Decryption failed');
            }
            return $decrypted;
        } catch (\Exception $e) {
            $message = Security::sanitizeString($e->getMessage());
            throw new RuntimeException("Decryption failed: {$message}");
        }
    }
}