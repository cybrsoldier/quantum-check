import CommonCrypto
import CryptoKit
import Foundation
import Security

enum StampError: LocalizedError {
    case keychain(OSStatus)

    var errorDescription: String? {
        switch self {
        case .keychain(let status): SecCopyErrorMessageString(status, nil) as String?
        }
    }
}

/// The key never leaves the keychain of the build machine.
struct ReleaseSigner {
    static let scheme = SecKeyAlgorithm.rsaSignatureMessagePSSSHA256

    let label: String

    func signature(for manifest: Data) throws -> Data {
        let key = try findKey() ?? createKey()
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, Self.scheme, manifest as CFData, &error) else {
            throw error!.takeRetainedValue()
        }
        return signature as Data
    }

    private func findKey() throws -> SecKey? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassKey,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrLabel: label,
            kSecReturnRef: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess: return (item as! SecKey)
        case errSecItemNotFound: return nil
        default: throw StampError.keychain(status)
        }
    }

    private func createKey() throws -> SecKey {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: 3072,
            kSecAttrLabel: label,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: true,
                kSecAttrIsExtractable: false,
            ],
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue()
        }
        return key
    }
}

/// Installers have several gigabytes, so this reads them piece by piece.
func fingerprint(of installer: URL) throws -> String {
    let file = try FileHandle(forReadingFrom: installer)
    defer { try? file.close() }

    var hasher = SHA256()
    while let piece = try file.read(upToCount: 1 << 20), !piece.isEmpty {
        hasher.update(data: piece)
    }
    return hasher.finalize().map { String(format: "%02x", $0) }.joined()
}

extension String {
    /// What the download mirror expects at the end of an upload address.
    func uploadCode(secret: String) -> Data {
        var code = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1), secret, secret.utf8.count, self, utf8.count, &code)
        return Data(code)
    }
}
