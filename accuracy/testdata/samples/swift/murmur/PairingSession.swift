import CryptoKit
import Foundation

struct Contact: Hashable {
    static let bubbleColors = ["teal", "coral", "amber", "plum", "moss"]

    let name: String
    var bubbleColor: String { Self.bubbleColors[abs(name.hashValue % Self.bubbleColors.count)] }
}

struct Hello: Codable {
    var identity: Data
    var ephemeral: Data
    var capsuleKey: Data
    var signature: Data
}

struct Reply: Codable {
    var ephemeral: Data
    var capsule: Data
    var signature: Data
}

enum PairingError: Error {
    case notFromSender
}

/// The phone that scans the code gets a hello and answers it.
final class PairingSession {
    private let identity: Curve25519.Signing.PrivateKey
    private let ephemeral = Curve25519.KeyAgreement.PrivateKey()

    init(identity: Curve25519.Signing.PrivateKey) {
        self.identity = identity
    }

    func answer(_ hello: Hello) throws -> (Reply, MessageBox) {
        let sender = try Curve25519.Signing.PublicKey(rawRepresentation: hello.identity)
        guard sender.isValidSignature(hello.signature, for: hello.ephemeral + hello.capsuleKey) else {
            throw PairingError.notFromSender
        }

        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: hello.ephemeral))
        let capsule = try MLKEM768.PublicKey(rawRepresentation: hello.capsuleKey).encapsulate()
        var secret = shared.withUnsafeBytes { Data($0) }
        capsule.sharedSecret.withUnsafeBytes { secret.append(contentsOf: $0) }

        let ownKey = ephemeral.publicKey.rawRepresentation
        let signature = try identity.signature(for: ownKey + capsule.encapsulated)
        let reply = Reply(ephemeral: ownKey, capsule: capsule.encapsulated, signature: signature)
        return (reply, MessageBox(secret: secret, transcript: hello.ephemeral + ownKey))
    }
}

struct MessageBox {
    private let key: SymmetricKey

    init(secret: Data, transcript: Data) {
        let info = Data("murmur/messages/2".utf8)
        key = HKDF<SHA256>.deriveKey(inputKeyMaterial: .init(data: secret), salt: transcript, info: info,
                                     outputByteCount: 32)
    }

    func seal(_ text: String, thread: UUID) throws -> Data {
        try ChaChaPoly.seal(Data(text.utf8), using: key, authenticating: Data(thread.uuidString.utf8)).combined
    }

    func open(_ message: Data, thread: UUID) throws -> String {
        let label = Data(thread.uuidString.utf8)
        let text = try ChaChaPoly.open(.init(combined: message), using: key, authenticating: label)
        return String(decoding: text, as: UTF8.self)
    }
}
