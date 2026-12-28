import CryptoSwift
import Foundation
import Sodium

struct StoredMessage: Codable {
    let thread: UUID
    let sentAt: Date
    let text: String
}

enum BackupError: Error {
    case damaged
    case wrongPassword
    case unknownFormat(UInt8?)
}

/// Reads the backups of all versions of the app. The first byte is the number of the format.
struct BackupReader {
    private let sodium = Sodium()

    func messages(in file: Data, password: String) throws -> [StoredMessage] {
        let body = Data(file.dropFirst())
        let json = switch file.first {
        case 1: try openFormat1(body, password)
        case 2: try openFormat2(body, password)
        default: throw BackupError.unknownFormat(file.first)
        }
        return try JSONDecoder().decode([StoredMessage].self, from: json)
    }

    private func openFormat2(_ body: Data, _ password: String) throws -> Data {
        let salt = [UInt8](body.prefix(sodium.pwHash.SaltBytes))
        guard let key = sodium.pwHash.hash(
            outputLength: sodium.secretBox.KeyBytes,
            passwd: Array(password.utf8),
            salt: salt,
            opsLimit: sodium.pwHash.OpsLimitModerate,
            memLimit: sodium.pwHash.MemLimitModerate
        ) else { throw BackupError.damaged }

        let sealed = [UInt8](body.dropFirst(salt.count))
        guard let json = sodium.secretBox.open(nonceAndAuthenticatedCipherText: sealed, secretKey: key) else {
            throw BackupError.wrongPassword
        }
        return Data(json)
    }

    /// Salt, IV and messages, and at the end sixteen bytes that show a damaged file.
    private func openFormat1(_ body: Data, _ password: String) throws -> Data {
        let content = Data(body.dropLast(16))
        guard content.md5() == body.suffix(16) else { throw BackupError.damaged }

        let salt = [UInt8](content.prefix(8))
        let iv = [UInt8](content.dropFirst(8).prefix(16))
        let secret = Array(password.utf8)
        let key = try PKCS5.PBKDF2(password: secret, salt: salt, keyLength: 16, variant: .sha1).calculate()
        let aes = try AES(key: key, blockMode: CBC(iv: iv), padding: .pkcs7)
        return Data(try aes.decrypt([UInt8](content.dropFirst(24))))
    }
}
