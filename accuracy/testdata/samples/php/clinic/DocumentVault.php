<?php

declare(strict_types=1);

namespace Clinic;

use RuntimeException;

/** Stores letters and lab results for the patient portal. */
final class DocumentVault
{
    private const CIPHER = 'aes-256-gcm';

    public function __construct(private string $masterKey, private array $settings)
    {
    }

    public function store(string $documentId, string $content): array
    {
        $key = hash_hkdf('sha256', $this->masterKey, 32, 'document:' . $documentId);
        $iv = random_bytes(12);
        $body = openssl_encrypt($content, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag, $documentId);
        if ($body === false) {
            throw new RuntimeException('Could not store document ' . $documentId);
        }
        return ['id' => $documentId, 'iv' => $iv, 'tag' => $tag, 'body' => $body];
    }

    public function load(array $row): string
    {
        $key = hash_hkdf('sha256', $this->masterKey, 32, 'document:' . $row['id']);
        $content = openssl_decrypt($row['body'], self::CIPHER, $key, OPENSSL_RAW_DATA, $row['iv'], $row['tag'], $row['id']);
        if ($content === false) {
            throw new RuntimeException('Document ' . $row['id'] . ' is damaged');
        }
        return $content;
    }

    /** The insurance companies each have their own format, see insurers.php. */
    public function exportForInsurer(string $insurer, string $content, string $key, string $iv): array
    {
        $format = $this->settings['insurers'][$insurer];
        return [
            'body' => openssl_encrypt($content, $format['cipher'], $key, 0, $iv),
            'check' => hash($format['digest'], $content),
        ];
    }

    /** @return array{key: string, letter: string} */
    public function newDoctorKey(string $doctor): array
    {
        $options = ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 4096];
        $pair = openssl_pkey_new($options);
        openssl_pkey_export($pair, $pem);
        return ['key' => $pem, 'letter' => "Dear $doctor, your access to the portal is ready."];
    }
}
