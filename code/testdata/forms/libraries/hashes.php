<?php
hash_pbkdf2('sha512', $p, $s, 100000);
hash_pbkdf2('sha1', $p, $s, 1000);
openssl_pbkdf2($p, $s, 32, 1000, 'sha256');
hash('md4', $x);
