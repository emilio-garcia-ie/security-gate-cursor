import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum ApprovalError: Error { case invalid(String); case keychain(OSStatus); case signing }

let keyTag = Data("io.securitygate.approval-signing-key.v1".utf8)
let maximumPayloadBytes = 65_536

func record(_ value: Any?, _ name: String) throws -> [String: Any] {
    guard let result = value as? [String: Any] else { throw ApprovalError.invalid("\(name) must be an object") }
    return result
}

func text(_ value: [String: Any], _ key: String, maximum: Int = 4_096) throws -> String {
    guard let result = value[key] as? String, !result.isEmpty, result.utf8.count <= maximum, !result.contains("\u{0}") else { throw ApprovalError.invalid("\(key) is invalid") }
    return result
}

func only(_ value: [String: Any], _ keys: Set<String>) throws {
    guard Set(value.keys).isSubset(of: keys) else { throw ApprovalError.invalid("request contains an unknown field") }
}

func canonicalPayload(_ request: [String: Any]) throws -> Data {
    try only(request, ["operation", "artifact_digest", "workspace", "policy_digest", "toolchain_digest", "nonce", "expires_at", "capabilities", "network_destinations", "target", "provider", "model", "limits", "source_manifest"])
    let operation = try text(request, "operation", maximum: 80)
    let artifact = try text(request, "artifact_digest", maximum: 64)
    let workspace = try text(request, "workspace")
    let policy = try text(request, "policy_digest", maximum: 64)
    let toolchain = try text(request, "toolchain_digest", maximum: 64)
    let nonce = try text(request, "nonce", maximum: 64)
    let expires = try text(request, "expires_at", maximum: 40)
    guard !operation.isEmpty, !workspace.isEmpty,
          [artifact, policy, toolchain].allSatisfy({ $0.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil }),
          nonce.range(of: "^[a-f0-9-]{16,64}$", options: .regularExpression) != nil,
          ISO8601DateFormatter().date(from: expires) != nil,
          request["capabilities"] is [String], request["network_destinations"] is [String], request["source_manifest"] is [[String: Any]], request["limits"] is [String: Any] else {
        throw ApprovalError.invalid("request fields are malformed")
    }
    return try JSONSerialization.data(withJSONObject: request, options: [.sortedKeys, .withoutEscapingSlashes])
}

func createKeyIfMissing() throws {
    let lookup: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: keyTag, kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate]
    let lookupStatus = SecItemCopyMatching(lookup as CFDictionary, nil)
    if lookupStatus == errSecSuccess { return }
    // Creation is safe only when the tagged key genuinely does not exist. A
    // locked, inaccessible, or otherwise failing Keychain lookup must remain a
    // hard failure rather than accidentally creating a replacement identity.
    guard lookupStatus == errSecItemNotFound else { throw ApprovalError.keychain(lookupStatus) }
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &error) else { throw error!.takeRetainedValue() }
    let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256, kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave, kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: true, kSecAttrApplicationTag as String: keyTag, kSecAttrAccessControl as String: access]]
    guard SecKeyCreateRandomKey(attributes as CFDictionary, &error) != nil else { throw error!.takeRetainedValue() }
}

func privateKey(prompt: String) throws -> SecKey {
    try createKeyIfMissing()
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0
    context.localizedReason = prompt
    let query: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: keyTag, kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate, kSecReturnRef as String: true, kSecMatchLimit as String: kSecMatchLimitOne, kSecUseAuthenticationContext as String: context]
    var value: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &value)
    guard status == errSecSuccess, let value else { throw ApprovalError.keychain(status) }
    return value as! SecKey
}

func identity(for key: SecKey) throws -> [String: String] {
    guard let publicKey = SecKeyCopyPublicKey(key), let external = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else { throw ApprovalError.signing }
    let digest = SHA256.hash(data: external).map { String(format: "%02x", $0) }.joined()
    return ["key_tag": keyTag.base64EncodedString(), "public_key": external.base64EncodedString(), "public_key_sha256": digest]
}

func approve(_ request: [String: Any]) throws -> [String: String] {
    let payload = try canonicalPayload(request)
    guard payload.count <= maximumPayloadBytes else { throw ApprovalError.invalid("request is too large") }
    let operation = try text(request, "operation", maximum: 80)
    let target = request["target"] as? String ?? "no dynamic target"
    let provider = request["provider"] as? String ?? "no external provider"
    let key = try privateKey(prompt: "Approve Security Gate \(operation) for \(target), provider \(provider). This signs the exact request.")
    guard SecKeyIsAlgorithmSupported(key, .sign, .ecdsaSignatureMessageX962SHA256) else { throw ApprovalError.signing }
    var error: Unmanaged<CFError>?
    guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, payload as CFData, &error) as Data? else { throw error!.takeRetainedValue() }
    var response = try identity(for: key)
    response["payload"] = payload.base64EncodedString()
    response["signature"] = signature.base64EncodedString()
    return response
}

let input = FileHandle.standardInput.readDataToEndOfFile()
do {
    let envelope = try record(JSONSerialization.jsonObject(with: input), "envelope")
    try only(envelope, ["action", "request"])
    let action = try text(envelope, "action", maximum: 32)
    let result: [String: String]
    switch action {
    case "identity":
        guard envelope["request"] == nil else { throw ApprovalError.invalid("identity does not accept a request") }
        result = try identity(for: privateKey(prompt: "Verify Security Gate approval helper identity"))
    case "approve": result = try approve(try record(envelope["request"], "request"))
    default: throw ApprovalError.invalid("unsupported action")
    }
    FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: ["ok": true, "result": result], options: [.sortedKeys]))
} catch {
    FileHandle.standardOutput.write(try! JSONSerialization.data(withJSONObject: ["ok": false, "error": "approval helper rejected the request"], options: [.sortedKeys]))
    exit(2)
}
