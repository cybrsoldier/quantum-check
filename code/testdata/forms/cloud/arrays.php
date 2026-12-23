<?php
use Aws\Kms\KmsClient;
class CreateKeyRequest { }
function a($kms) { $args = []; $args['KeySpec'] = 'RSA_2048'; $kms->createKey($args); }
function b($kms) { $args = []; $args['Description'] = 'x'; $kms->createKey($args); }
