import CommonCrypto
import CryptoKit
import Foundation

enum VaultError: Error {
    case damagedNote
    case commonCrypto(Int32)
}

struct Note: Codable, Hashable {
    let id: UUID
    var title: String
    var body: String

    func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

/// Lies next to the notes. A new passphrase changes only this file.
struct VaultHeader: Codable {
    var salt: Data
    var rounds: UInt32 = 310_000
    var wrappedKey = Data()
}

final class NoteVault {
    private let vaultKey: SymmetricKey

    static func makeHeader(passphrase: String, salt: Data) throws -> VaultHeader {
        var header = VaultHeader(salt: salt)
        let passphraseKey = try stretch(passphrase, header)
        header.wrappedKey = try AES.KeyWrap.wrap(SymmetricKey(size: .bits256), using: passphraseKey)
        return header
    }

    init(header: VaultHeader, passphrase: String) throws {
        vaultKey = try AES.KeyWrap.unwrap(header.wrappedKey, using: Self.stretch(passphrase, header))
    }

    func seal(_ note: Note) throws -> Data {
        let plain = try JSONEncoder().encode(note)
        let box = try AES.GCM.seal(plain, using: vaultKey, authenticating: Data(note.id.uuidString.utf8))
        guard let combined = box.combined else { throw VaultError.damagedNote }
        return combined
    }

    func open(_ file: Data, id: UUID) throws -> Note {
        let plain = try AES.GCM.open(.init(combined: file), using: vaultKey, authenticating: Data(id.uuidString.utf8))
        return try JSONDecoder().decode(Note.self, from: plain)
    }

    private static func stretch(_ passphrase: String, _ header: VaultHeader) throws -> SymmetricKey {
        var derived = [UInt8](repeating: 0, count: 32)
        let status = CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
            passphrase, passphrase.utf8.count,
            [UInt8](header.salt), header.salt.count,
            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512), header.rounds,
            &derived, derived.count
        )
        guard status == kCCSuccess else { throw VaultError.commonCrypto(status) }
        return SymmetricKey(data: derived)
    }
}

/// Version 1 wrote all notes into one file and put the IV in front.
func openVersion1Export(_ file: Data, passphrase: String) throws -> [Note] {
    var key = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
    CC_SHA256(passphrase, CC_LONG(passphrase.utf8.count), &key)

    let iv = [UInt8](file.prefix(16))
    let body = [UInt8](file.dropFirst(16))
    var plain = [UInt8](repeating: 0, count: body.count)
    var length = 0
    let status = CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                         key, key.count, iv,
                         body, body.count,
                         &plain, plain.count, &length)
    guard status == kCCSuccess else { throw VaultError.commonCrypto(status) }
    return try JSONDecoder().decode([Note].self, from: Data(plain.prefix(length)))
}
