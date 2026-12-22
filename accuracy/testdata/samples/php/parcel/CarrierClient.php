<?php

declare(strict_types=1);

namespace Parcel;

use RuntimeException;

final class CarrierClient
{
    private const CARRIER_CERTIFICATE = <<<PEM
        -----BEGIN CERTIFICATE-----
        MIIBcTCCARagAwIBAgIUEel+0zFbjHWTxU+0le8iAOwbEl4wCgYIKoZIzj0EAwIw
        HjEcMBoGA1UEAwwTY2Fycmllci5leGFtcGxlLm5ldDAeFw0yNjEyMjIwNzAzMTBa
        Fw0zMTEyMjEwNzAzMTBaMB4xHDAaBgNVBAMME2NhcnJpZXIuZXhhbXBsZS5uZXQw
        WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASBoCIvFSTWxh4WUNI98o/7GNKFzn0V
        HWWHGWrBH4lJA2PM4+dmWsvdPTOLS04nDptjALDJJTGw3ldP9nxmjGiqozIwMDAd
        BgNVHQ4EFgQUxZEfaEhA86UlB1KgsI/50JbL6UQwDwYDVR0TAQH/BAUwAwEB/zAK
        BggqhkjOPQQDAgNJADBGAiEA/SmMjMA45Qf8oDt7NLtareOKsso/sg/KcePnyue1
        mJoCIQCrIG6G65+iIhPKk4pdVfxszhrG1LVoHW/+7HIv9PfAZA==
        -----END CERTIFICATE-----
        PEM;

    public function book(array $parcel): array
    {
        $parcel['signature_on_delivery'] ??= $parcel['value'] > 100;

        $curl = curl_init('https://carrier.example.net/v2/parcels');
        curl_setopt($curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3);
        curl_setopt($curl, CURLOPT_SSL_EC_CURVES, 'X25519MLKEM768');
        curl_setopt($curl, CURLOPT_POSTFIELDS, json_encode($parcel, JSON_THROW_ON_ERROR));
        curl_setopt($curl, CURLOPT_RETURNTRANSFER, true);
        $answer = curl_exec($curl);
        if ($answer === false) {
            throw new RuntimeException(curl_error($curl));
        }
        return json_decode($answer, true, 16, JSON_THROW_ON_ERROR);
    }

    public function statusIsGenuine(string $body, string $signature): bool
    {
        return openssl_verify($body, $signature, self::CARRIER_CERTIFICATE, OPENSSL_ALGO_SHA256) === 1;
    }

    /** Older depots send their status over a plain line protocol. */
    public function readDepotStatus(string $host): string
    {
        $options = ['ssl' => [
            'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,
            'ciphers' => 'ECDHE-ECDSA-CHACHA20-POLY1305',
            'peer_name' => $host,
        ]];
        $flags = STREAM_CLIENT_CONNECT;
        $stream = stream_socket_client("tls://$host:9443", $code, $message, 10, $flags, stream_context_create($options));
        if ($stream === false) {
            throw new RuntimeException("$host: $message ($code)");
        }
        fwrite($stream, "STATUS\n");
        return trim((string) fgets($stream));
    }
}
