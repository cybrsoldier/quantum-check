<?php

declare(strict_types=1);

namespace Game;

/** Keeps the save games of a player the same on all devices. */
final class SaveSync
{
    /** @var array<string, string> what was sent last for each slot */
    private array $seen = [];

    public function __construct(private string $serverSignKey)
    {
    }

    public function upload(string $slot, string $save, string $passphrase, string $salt): ?string
    {
        $fingerprint = sodium_crypto_generichash($save);
        if (($this->seen[$slot] ?? '') === $fingerprint) {
            return null;
        }
        $this->seen[$slot] = $fingerprint;

        $key = sodium_crypto_pwhash(
            32,
            $passphrase,
            $salt,
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
        );
        $nonce = random_bytes(24);
        return $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($save, $slot, $nonce, $key);
    }

    public function signScore(string $player, int $score): string
    {
        return sodium_crypto_sign_detached("$player:$score", $this->serverSignKey);
    }

    /** A short code that players read to each other on the phone. */
    public function friendCode(string $player): string
    {
        return strtoupper(substr(hash('sha3-256', $player), 0, 8));
    }

    /** The colour of the player on the map, always the same for the same name. */
    public function colour(string $player): string
    {
        return sprintf('#%06x', crc32($player) & 0xffffff);
    }
}
