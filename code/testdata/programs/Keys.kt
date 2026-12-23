// SPDX-License-Identifier: Apache-2.0

package com.acme.pay

import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import javax.crypto.KeyAgreement

class Wallet {
    fun pair() = KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }.generateKeyPair()
    fun agree() = KeyAgreement.getInstance("ECDH")
    fun sign() = Signature.getInstance("SHA256withECDSA")
    fun old(data: ByteArray) = MessageDigest.getInstance("MD5").digest(data)
}
