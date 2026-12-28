import CryptoKit
import Foundation
import Network
import Security

struct TicketOrder: Codable {
    let from: String
    let to: String
    let travellers: Int
}

struct Ticket: Codable {
    let number: String
    let validUntil: Date
}

/// Buys tickets. The server knows each phone by the key it registered on the first start.
final class JourneyClient: NSObject, URLSessionDelegate {
    private let base = URL(string: "https://api.tram.example.com/v2/")!
    private let pins: Set<Data>
    private let deviceKey: SecureEnclave.P256.Signing.PrivateKey

    private lazy var session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
        configuration.timeoutIntervalForRequest = 20
        return URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    }()

    init(pins: Set<Data>, storedKey: Data) throws {
        self.pins = pins
        deviceKey = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: storedKey)
        super.init()
    }

    func buy(_ order: TicketOrder) async throws -> Ticket {
        var request = URLRequest(url: base.appending(path: "tickets"))
        request.httpMethod = "POST"
        let body = try JSONEncoder().encode(order)
        let proof = try deviceKey.signature(for: body).derRepresentation.base64EncodedString()
        request.setValue(proof, forHTTPHeaderField: "X-Device-Proof")
        request.httpBody = body
        let (answer, _) = try await session.data(for: request)
        return try JSONDecoder().decode(Ticket.self, from: answer)
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard let trust = challenge.protectionSpace.serverTrust else {
            return completionHandler(.performDefaultHandling, nil)
        }
        guard SecTrustEvaluateWithError(trust, nil), isPinned(trust) else {
            return completionHandler(.cancelAuthenticationChallenge, nil)
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    private func isPinned(_ trust: SecTrust) -> Bool {
        let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] ?? []
        return chain.contains { certificate in
            pins.contains(Data(SHA256.hash(data: SecCertificateCopyData(certificate) as Data)))
        }
    }
}

/// Positions of all trams, pushed over one long connection.
func makePositionFeed(host: NWEndpoint.Host) -> NWConnection {
    let tls = NWProtocolTLS.Options()
    sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv13)

    let tcp = NWProtocolTCP.Options()
    tcp.enableKeepalive = true
    tcp.keepaliveIdle = 30
    return NWConnection(host: host, port: 8443, using: NWParameters(tls: tls, tcp: tcp))
}
