import Crypto
import Fluent
import Foundation
import JWT
import NIOSSL
import Vapor

struct Login: Content {
    let email: String
    let password: String
}

struct PaymentEvent: Content {
    let orderID: UUID
    let state: String
}

func configure(_ app: Application) async throws {
    let folder = Environment.get("ROASTERY_SECRETS") ?? "/run/secrets"

    let staffKey = try String(contentsOfFile: folder + "/staff.pem", encoding: .utf8)
    try await app.jwt.keys.add(ecdsa: ES256PrivateKey(pem: staffKey), kid: "staff")

    // The wholesalers publish theirs, a job fetches the file every night.
    let wholesalers = try String(contentsOfFile: folder + "/wholesalers.json", encoding: .utf8)
    try await app.jwt.keys.add(jwksJSON: wholesalers)

    app.http.server.configuration.tlsConfiguration = try serverTLS(folder)
    app.post("login", use: login)
    app.on(.POST, "hooks", "payments", body: .collect(maxSize: "64kb"), use: paymentChanged)
}

private func serverTLS(_ folder: String) throws -> TLSConfiguration {
    let chain = try NIOSSLCertificate.fromPEMFile(folder + "/fullchain.pem")
    let key = try NIOSSLPrivateKey(file: folder + "/server.pem", format: .pem)
    var tls = TLSConfiguration.makeServerConfiguration(
        certificateChain: chain.map { .certificate($0) },
        privateKey: .privateKey(key)
    )
    tls.minimumTLSVersion = .tlsv12
    tls.cipherSuites = "ECDHE+AESGCM:!aNULL:!MD5"
    return tls
}

@Sendable
private func login(_ req: Request) async throws -> [String: String] {
    let login = try req.content.decode(Login.self)
    guard let staff = try await Staff.query(on: req.db).filter(\.$email == login.email).first() else {
        throw Abort(.unauthorized)
    }
    let known = try await req.application.threadPool.runIfActive {
        try Bcrypt.verify(login.password, created: staff.passwordHash)
    }
    guard known else { throw Abort(.unauthorized) }

    let session = StaffSession(
        sub: .init(value: staff.email),
        exp: .init(value: Date().addingTimeInterval(8 * 60 * 60)),
        role: staff.role
    )
    return ["token": try await req.jwt.sign(session, kid: "staff")]
}

@Sendable
private func paymentChanged(_ req: Request) async throws -> HTTPStatus {
    guard let secret = Environment.get("PAYMENT_HOOK_SECRET").map({ Data($0.utf8) }),
          let body = req.body.data.map({ Data(buffer: $0) }),
          let code = req.headers.first(name: "X-Payment-Code").flatMap({ Data(base64Encoded: $0) })
    else { throw Abort(.badRequest) }

    guard HMAC<SHA256>.isValidAuthenticationCode(code, authenticating: body, using: .init(data: secret)) else {
        throw Abort(.unauthorized)
    }

    let event = try req.content.decode(PaymentEvent.self)
    try await Order.query(on: req.db).filter(\.$id == event.orderID).set(\.$state, to: event.state).update()
    return .noContent
}
