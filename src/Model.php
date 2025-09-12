<?php

declare(strict_types=1);

namespace Core;

use Core\Database;
use Core\Security;
use InvalidArgumentException;
use Medoo\Medoo;
use PDO;
use RuntimeException;

/**
 * Abstract Model - Base class for ORM functionality
 */
abstract class Model {
    /** @var string Table name associated with the model */
    protected string $table;

    /** @var string Primary key column name */
    protected string $primaryKey = 'id';

    /** @var array<string, string> Validation rules for attributes */
    protected array $rules = [];

    /** @var array<string, mixed> Model attributes */
    protected array $attributes = [];

    /** @var Medoo Database connection */
    protected Medoo $db;

    /**
     * Constructor - Initialize database connection
     *
     * @throws RuntimeException If database connection fails
     */
    public function __construct() {
        $this->db = Database::getInstance()->getConnection();
        if (empty($this->table)) {
            throw new RuntimeException('Table name must be defined in model');
        }
    }

    /**
     * Get attribute value
     *
     * @param string $key
     * @return mixed
     */
    public function __get(string $key): mixed {
        return $this->attributes[$key] ?? null;
    }

    /**
     * Set attribute value
     *
     * @param string $key
     * @param mixed $value
     * @return void
     */
    public function __set(string $key, $value): void {
        $this->attributes[$key] = $value;
    }

    /**
     * Check if attribute is set
     *
     * @param string $key
     * @return bool
     */
    public function __isset(string $key): bool {
        return isset($this->attributes[$key]);
    }

    /**
     * Create a new record
     *
     * @param array<string, mixed> $data
     * @return int|string|null Primary key of created record
     * @throws InvalidArgumentException If validation fails
     * @throws RuntimeException If database operation fails
     */
    public function create(array $data): int|string|null {
        $validated = $this->validate($data);
        $sanitized = [];
        foreach ($validated as $key => $value) {
            $sanitized[$key] = Security::sanitizeSQL($value, $this->db->pdo);
        }

        try {
            $this->db->insert($this->table, $sanitized);
            $id = $this->db->id();
            if ($id) {
                $this->attributes = array_merge($this->attributes, $validated);
                $this->attributes[$this->primaryKey] = $id;
                return $id;
            }
            return null;
        } catch (\Exception $e) {
            $message = Security::sanitizeString($e->getMessage());
            error_log("Create failed for {$this->table}: {$message}");
            throw new RuntimeException("Failed to create record: {$message}", $e->getCode(), $e);
        }
    }

    /**
     * Find a record by primary key
     *
     * @param int|string $id
     * @return static|null
     */
    public static function find(int|string $id): ?static {
        $instance = new static();
        try {
            $data = $instance->db->get($instance->table, '*', [$instance->primaryKey => $id]);
            if ($data) {
                $instance->attributes = $data;
                return $instance;
            }
            return null;
        } catch (\Exception $e) {
            $message = Security::sanitizeString($e->getMessage());
            error_log("Find failed for {$instance->table}: {$message}");
            return null;
        }
    }

    /**
     * Find all records with optional conditions
     *
     * @param array<string, mixed> $conditions
     * @return array<static>
     */
    public static function all(array $conditions = []): array {
        $instance = new static();
        try {
            $data = $instance->db->select($instance->table, '*', $conditions);
            $results = [];
            foreach ($data as $row) {
                $model = new static();
                $model->attributes = $row;
                $results[] = $model;
            }
            return $results;
        } catch (\Exception $e) {
            $message = Security::sanitizeString($e->getMessage());
            error_log("Fetch all failed for {$instance->table}: {$message}");
            return [];
        }
    }

    /**
     * Update a record
     *
     * @param array<string, mixed> $data
     * @return bool
     * @throws InvalidArgumentException If validation fails
     * @throws RuntimeException If database operation fails
     */
    public function update(array $data): bool {
        if (!isset($this->attributes[$this->primaryKey])) {
            throw new RuntimeException('Cannot update record without primary key');
        }

        $validated = $this->validate($data);
        $sanitized = [];
        foreach ($validated as $key => $value) {
            $sanitized[$key] = Security::sanitizeSQL($value, $this->db->pdo);
        }

        try {
            $result = $this->db->update($this->table, $sanitized, [
                $this->primaryKey => $this->attributes[$this->primaryKey]
            ]);
            if ($result->rowCount() > 0) {
                $this->attributes = array_merge($this->attributes, $validated);
                return true;
            }
            return false;
        } catch (\Exception $e) {
            $message = Security::sanitizeString($e->getMessage());
            error_log("Update failed for {$this->table}: {$message}");
            throw new RuntimeException("Failed to update record: {$message}", $e->getCode(), $e);
        }
    }

    /**
     * Delete a record
     *
     * @return bool
     * @throws RuntimeException If database operation fails
     */
    public function delete(): bool {
        if (!isset($this->attributes[$this->primaryKey])) {
            throw new RuntimeException('Cannot delete record without primary key');
        }

        try {
            $result = $this->db->delete($this->table, [
                $this->primaryKey => $this->attributes[$this->primaryKey]
            ]);
            return $result->rowCount() > 0;
        } catch (\Exception $e) {
            $message = Security::sanitizeString($e->getMessage());
            error_log("Delete failed for {$this->table}: {$message}");
            throw new RuntimeException("Failed to delete record: {$message}", $e->getCode(), $e);
        }
    }

    /**
     * Validate data against rules
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     * @throws InvalidArgumentException If validation fails
     */
    protected function validate(array $data): array {
        $validated = [];
        foreach ($this->rules as $field => $ruleSet) {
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
                    case 'integer':
                        if (!is_null($value) && !filter_var($value, FILTER_VALIDATE_INT)) {
                            throw new InvalidArgumentException("Field {$field} must be an integer");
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
                            $table = $params[0] ?? $this->table;
                            $column = $params[1] ?? $field;
                            $exceptField = $params[2] ?? null;
                            $exceptValue = isset($params[3]) ? (string)$params[3] : null;
                            $conditions = [$column => $value];
                            if ($exceptField && $exceptValue) {
                                $conditions[$exceptField . '[!]'] = $exceptValue;
                            }
                            if ($table && $this->db->has($table, $conditions)) {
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
     * Define a hasMany relationship
     *
     * @param string $relatedModel
     * @param string $foreignKey
     * @param string $localKey
     * @return array<static>
     */
    public function hasMany(string $relatedModel, string $foreignKey, string $localKey = 'id'): array {
        if (!isset($this->attributes[$localKey])) {
            return [];
        }

        try {
            $related = new $relatedModel();
            return $related::all([$foreignKey => $this->attributes[$localKey]]);
        } catch (\Exception $e) {
            $message = Security::sanitizeString($e->getMessage());
            error_log("hasMany failed for {$relatedModel}: {$message}");
            return [];
        }
    }

    /**
     * Define a belongsTo relationship
     *
     * @param string $relatedModel
     * @param string $foreignKey
     * @param string $ownerKey
     * @return static|null
     */
    public function belongsTo(string $relatedModel, string $foreignKey, string $ownerKey = 'id'): ?static {
        if (!isset($this->attributes[$foreignKey])) {
            return null;
        }

        try {
            return $relatedModel::find($this->attributes[$foreignKey]);
        } catch (\Exception $e) {
            $message = Security::sanitizeString($e->getMessage());
            error_log("belongsTo failed for {$relatedModel}: {$message}");
            return null;
        }
    }

    /**
     * Save the model (create or update)
     *
     * @return bool
     * @throws InvalidArgumentException If validation fails
     * @throws RuntimeException If database operation fails
     */
    public function save(): bool {
        if (isset($this->attributes[$this->primaryKey])) {
            return $this->update($this->attributes);
        }
        return $this->create($this->attributes) !== null;
    }

    /**
     * Get attributes as array
     *
     * @return array<string, mixed>
     */
    public function toArray(): array {
        return $this->attributes;
    }
}