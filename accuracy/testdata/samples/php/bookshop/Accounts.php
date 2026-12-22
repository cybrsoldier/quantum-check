<?php

declare(strict_types=1);

namespace Bookshop;

use DateTimeImmutable;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer;
use PDO;

final class Accounts
{
    private const PASSWORD_OPTIONS = ['memory_cost' => 65536, 'time_cost' => 4];

    private Configuration $tokens;

    public function __construct(private PDO $db, string $keyFile)
    {
        $this->tokens = Configuration::forSymmetricSigner(new Signer\Hmac\Sha256(), Signer\Key\InMemory::file($keyFile));
    }

    public function setPassword(int $customerId, string $password): void
    {
        $hash = password_hash($password, PASSWORD_ARGON2ID, self::PASSWORD_OPTIONS);
        $this->db->prepare('UPDATE customers SET password = ? WHERE id = ?')->execute([$hash, $customerId]);
    }

    public function signIn(string $email, string $password): ?string
    {
        $query = $this->db->prepare('SELECT id, password FROM customers WHERE email = ?');
        $query->execute([$email]);
        $row = $query->fetch(PDO::FETCH_ASSOC);
        if ($row === false) {
            return null;
        }

        // Accounts from the first shop have 40 characters and no prefix
        if (strlen($row['password']) === 40) {
            $matches = hash_equals($row['password'], sha1($password));
        } else {
            $matches = password_verify($password, $row['password']);
        }
        if (!$matches) {
            return null;
        }

        if (password_needs_rehash($row['password'], PASSWORD_ARGON2ID, self::PASSWORD_OPTIONS)) {
            $this->setPassword((int) $row['id'], $password);
        }
        return $this->issueToken((string) $row['id']);
    }

    private function issueToken(string $customerId): string
    {
        $end = new DateTimeImmutable('+30 minutes');
        $config = $this->tokens;

        return $config->builder()->relatedTo($customerId)->expiresAt($end)->getToken($config->signer(), $config->signingKey())->toString();
    }
}
