<?php

declare(strict_types=1);

namespace Northquay\Warranty;

use Google\Cloud\Kms\V1\AsymmetricSignRequest;
use Google\Cloud\Kms\V1\Client\KeyManagementServiceClient;
use Google\Cloud\Kms\V1\CreateCryptoKeyRequest;
use Google\Cloud\Kms\V1\CryptoKey;
use Google\Cloud\Kms\V1\CryptoKey\CryptoKeyPurpose;
use Google\Cloud\Kms\V1\CryptoKeyVersion\CryptoKeyVersionAlgorithm;
use Google\Cloud\Kms\V1\CryptoKeyVersionTemplate;
use Google\Cloud\Kms\V1\Digest;
use Google\Cloud\Kms\V1\EncryptRequest;
use Google\Cloud\Kms\V1\GetPublicKeyRequest;
use Google\Cloud\Kms\V1\ListCryptoKeysRequest;

final class WarrantySeals
{
    public function __construct(private KeyManagementServiceClient $client, private string $keyRing)
    {
    }

    public function createLongTermKey(string $id): CryptoKey
    {
        $template = new CryptoKeyVersionTemplate();
        $template->setAlgorithm(CryptoKeyVersionAlgorithm::PQ_SIGN_ML_DSA_65);

        return $this->create($id, $template);
    }

    public function createCardKey(string $id): CryptoKey
    {
        $template = (new CryptoKeyVersionTemplate())
            ->setAlgorithm(CryptoKeyVersionAlgorithm::EC_SIGN_P256_SHA256);

        return $this->create($id, $template);
    }

    private function create(string $id, CryptoKeyVersionTemplate $template): CryptoKey
    {
        $key = (new CryptoKey())
            ->setPurpose(CryptoKeyPurpose::ASYMMETRIC_SIGN)
            ->setVersionTemplate($template);
        $request = (new CreateCryptoKeyRequest())
            ->setParent($this->keyRing)
            ->setCryptoKeyId($id)
            ->setCryptoKey($key);

        return $this->client->createCryptoKey($request);
    }

    public function signCard(string $version, string $card): string
    {
        $digest = (new Digest())->setSha256(hash('sha256', $card, true));
        $request = (new AsymmetricSignRequest())->setName($version)->setDigest($digest);

        return $this->client->asymmetricSign($request)->getSignature();
    }

    public function isCard(string $version, string $card, string $signature): bool
    {
        $response = $this->client->getPublicKey((new GetPublicKeyRequest())->setName($version));
        if ($response->getAlgorithm() !== CryptoKeyVersionAlgorithm::EC_SIGN_P256_SHA256) {
            return false;
        }

        return openssl_verify($card, $signature, $response->getPem(), OPENSSL_ALGO_SHA256) === 1;
    }

    public function encryptSerial(string $keyName, string $serial): string
    {
        $request = (new EncryptRequest())->setName($keyName)->setPlaintext($serial);

        return $this->client->encrypt($request)->getCiphertext();
    }

    /** @return list<string> */
    public function names(): array
    {
        $names = [];
        foreach ($this->client->listCryptoKeys((new ListCryptoKeysRequest())->setParent($this->keyRing)) as $key) {
            $names[] = $key->getName();
        }

        return $names;
    }
}
