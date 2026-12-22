<?php

declare(strict_types=1);

namespace Parcel;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use InvalidArgumentException;
use phpseclib3\Crypt\EC;
use phpseclib3\Net\SFTP;

/** Access for the web shops that send parcels with us. */
final class PartnerTokens
{
    private const METHODS = ['ES256', 'RS256'];

    public function __construct(private string $privateKey, private string $publicKey)
    {
    }

    public function issue(string $shop): string
    {
        $claims = [
            'iss' => 'https://parcel.example.com',
            'sub' => $shop,
            'exp' => time() + 900,
        ];
        return JWT::encode($claims, $this->privateKey, 'ES256');
    }

    public function read(string $token): string
    {
        $claims = JWT::decode($token, new Key($this->publicKey, 'ES256'));
        return $claims->sub;
    }

    public function register(array $shop): array
    {
        if (!in_array($shop['method'], self::METHODS, true)) {
            throw new InvalidArgumentException('Unknown method ' . $shop['method']);
        }
        return $shop + ['active' => true];
    }

    /** Puts a new upload key on the file server and returns it for the shop. */
    public function newUploadKey(string $shop, string $password): string
    {
        $key = EC::createKey('Ed25519');
        $server = new SFTP('files.example.com');
        $server->login('admin', $password);
        $server->put("/shops/$shop/authorized_keys", $key->getPublicKey()->toString('OpenSSH'));
        return $key->toString('OpenSSH');
    }
}
