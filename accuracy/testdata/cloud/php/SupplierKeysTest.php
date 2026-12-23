<?php

declare(strict_types=1);

namespace Northquay\Suppliers\Tests;

use Aws\Kms\KmsClient;
use Aws\MockHandler;
use Aws\Result;
use Northquay\Suppliers\SupplierKeys;
use PHPUnit\Framework\TestCase;

final class SupplierKeysTest extends TestCase
{
    private const ALLOWED = [
        'RSA_3072',
        'ECC_NIST_P256',
    ];

    private MockHandler $handler;
    private KmsClient $kms;

    protected function setUp(): void
    {
        $this->handler = new MockHandler();
        $this->kms = new KmsClient([
            'region' => 'eu-central-1',
            'version' => 'latest',
            'credentials' => false,
            'handler' => $this->handler,
        ]);
    }

    public function testNewSupplierGetsKey(): void
    {
        $this->handler->append(new Result(['KeyMetadata' => ['KeyId' => 'k-1', 'KeySpec' => 'RSA_3072']]));

        $keys = new SupplierKeys($this->kms);
        self::assertSame('k-1', $keys->register('acme-pallets'));

        $command = $this->handler->getLastCommand();
        self::assertSame('CreateKey', $command->getName());
        self::assertSame('RSA_3072', $command['KeySpec']);
        self::assertContains($command['KeySpec'], self::ALLOWED);
    }

    public function testOrderIsSigned(): void
    {
        $this->handler->append(new Result(['Signature' => 'signed']));

        $keys = new SupplierKeys($this->kms);
        self::assertSame('signed', $keys->signOrder('k-1', 'order 17'));

        $command = $this->handler->getLastCommand();
        self::assertSame('RSASSA_PSS_SHA_256', $command['SigningAlgorithm']);
    }

    public function testRoundTripInSandbox(): void
    {
        $region = getenv('KMS_SANDBOX_REGION') ?: self::markTestSkipped('no sandbox');
        $kms = new KmsClient(['region' => $region, 'version' => 'latest']);
        $keyId = $kms->createKey(['KeySpec' => 'RSA_2048', 'KeyUsage' => 'ENCRYPT_DECRYPT'])['KeyMetadata']['KeyId'];

        $sent = $kms->encrypt([
            'KeyId' => $keyId,
            'Plaintext' => 'pallet 9',
            'EncryptionAlgorithm' => 'RSAES_OAEP_SHA_256',
        ]);
        $read = $kms->decrypt([
            'KeyId' => $keyId,
            'CiphertextBlob' => $sent['CiphertextBlob'],
            'EncryptionAlgorithm' => 'RSAES_OAEP_SHA_256',
        ]);
        $kms->scheduleKeyDeletion(['KeyId' => $keyId, 'PendingWindowInDays' => 7]);

        self::assertSame('pallet 9', $read['Plaintext']);
    }
}
