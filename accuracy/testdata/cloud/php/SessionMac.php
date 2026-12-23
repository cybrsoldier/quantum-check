<?php

declare(strict_types=1);

namespace Northquay\Portal;

use Aws\Kms\Exception\KmsException;
use Aws\Kms\KmsClient;

/** Codes for session cookies and encrypted profile data of the customer portal. */
final class SessionMac
{
    private const MAC_ALGORITHM = 'HMAC_SHA_384';

    public function __construct(
        private readonly KmsClient $kms,
        private readonly string $macKeyId,
        private readonly string $profileKeyId,
    ) {
    }

    public static function install(KmsClient $kms): array
    {
        $mac = $kms->createKey([
            'Description' => 'Session cookies',
            'KeySpec' => 'HMAC_384',
            'KeyUsage' => 'GENERATE_VERIFY_MAC',
        ]);
        $profile = $kms->createKey(['Description' => 'Customer profiles']);
        $kms->enableKeyRotation(['KeyId' => $profile['KeyMetadata']['KeyId']]);

        return [$mac['KeyMetadata']['KeyId'], $profile['KeyMetadata']['KeyId']];
    }

    public function codeFor(string $sessionId): string
    {
        $result = $this->kms->generateMac([
            'KeyId' => $this->macKeyId,
            'MacAlgorithm' => self::MAC_ALGORITHM,
            'Message' => $sessionId,
        ]);

        return $result['Mac'];
    }

    public function isValid(string $sessionId, string $mac): bool
    {
        try {
            $result = $this->kms->verifyMac([
                'KeyId' => $this->macKeyId,
                'Mac' => $mac,
                'MacAlgorithm' => self::MAC_ALGORITHM,
                'Message' => $sessionId,
            ]);
        } catch (KmsException $e) {
            return false;
        }

        return $result['MacValid'];
    }

    public function sealProfile(string $json): array
    {
        $dataKey = $this->kms->generateDataKey(['KeyId' => $this->profileKeyId, 'KeySpec' => 'AES_256']);
        $iv = random_bytes(12);
        $body = openssl_encrypt($json, 'aes-256-gcm', $dataKey['Plaintext'], OPENSSL_RAW_DATA, $iv, $tag);

        return ['key' => $dataKey['CiphertextBlob'], 'iv' => $iv, 'tag' => $tag, 'body' => $body];
    }

    public function openProfile(array $sealed): string
    {
        $dataKey = $this->kms->decrypt(['CiphertextBlob' => $sealed['key']])['Plaintext'];

        return openssl_decrypt($sealed['body'], 'aes-256-gcm', $dataKey, OPENSSL_RAW_DATA, $sealed['iv'], $sealed['tag']);
    }
}
