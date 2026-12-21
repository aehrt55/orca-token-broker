import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

// Design reference: piotrrojek/icloud-keychain v2.0.0, src/keychain.zig (MIT).
// Always bind group + service + account and select the synchronized store.
// The production slot is append-only. No caller-selected service, raw read or delete.
enum CloudSlot {
  case app(App)
  case pilot(UUID)
  var service: String {
    switch self {
    case .app: return settings.servicePrefix + ".signing.v3"
    case .pilot: return settings.servicePrefix + ".pilot.v3"
    }
  }
  var account: String {
    switch self {
    case .app(let a): return a.slug + "." + String(a.id)
    case .pilot(let id): return id.uuidString
    }
  }
  private func query() throws -> Obj {
    guard let task = SecTaskCreateFromSelf(nil),
      let groups = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil)
        as? [String],
      let appID = SecTaskCopyValueForEntitlement(
        task, "com.apple.application-identifier" as CFString, nil) as? String,
      let team = SecTaskCopyValueForEntitlement(
        task, "com.apple.developer.team-identifier" as CFString, nil) as? String,
      let group = groups.first, let bundle = SecTaskCopySigningIdentifier(task, nil) as String?,
      matches(team, "[A-Z0-9]{10}"), group == team + "." + bundle,
      appID == group, groups == [group],
      (SecTaskCopyValueForEntitlement(task, "com.apple.security.get-task-allow" as CFString, nil)
        as? Bool) != true
    else { throw Deny("missing or unsafe Broker signing entitlements") }
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrAccessGroup as String: group,
      kSecAttrService as String: service, kSecAttrAccount as String: account,
      kSecUseDataProtectionKeychain as String: true,
      kSecAttrSynchronizable as String: true,
    ]
  }
  private func read() throws -> Data? {
    var q = try query()
    q[kSecReturnAttributes as String] = true
    q[kSecReturnData as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    let context = LAContext()
    context.interactionNotAllowed = true
    q[kSecUseAuthenticationContext as String] = context
    var result: CFTypeRef?
    let rc = SecItemCopyMatching(q as CFDictionary, &result)
    if rc == errSecItemNotFound { return nil }
    guard rc == errSecSuccess, let row = result as? Obj,
      row[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlocked as String,
      row[kSecAttrSynchronizable as String] as? Bool == true,
      row[kSecAttrAccessGroup as String] as? String == q[kSecAttrAccessGroup as String] as? String,
      let bytes = row[kSecValueData as String] as? Data,
      (1...16384).contains(bytes.count)
    else {
      throw Deny("cloud key unavailable or unexpected attributes OSStatus " + String(rc))
    }
    return bytes
  }
  func isAbsent() throws -> Bool { try read() == nil }
  func load() throws -> SecKey {
    guard var data = try read() else { throw Deny("cloud slot empty; no fallback") }
    defer { data.resetBytes(in: 0..<data.count) }
    return try rsa(data)
  }
  func add(_ bytes: Data) throws {
    let expected = try publicID(rsa(bytes))
    var q = try query()
    q[kSecValueData as String] = bytes
    q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlocked
    q[kSecAttrLabel as String] = "Orca Broker · " + account
    let rc = SecItemAdd(q as CFDictionary, nil)
    if rc == errSecDuplicateItem { throw Deny("cloud item already exists; overwrite refused") }
    try check(rc == errSecSuccess, "cloud add OSStatus " + String(rc))
    try check(try publicID(load()) == expected, "readback mismatch")
  }
  func clearPilot(_ expected: String) throws {
    guard case .pilot = self else { throw Deny("only synthetic slots can be removed") }
    try check(try publicID(load()) == expected, "test fingerprint mismatch")
    let q = try query()
    try check(SecItemDelete(q as CFDictionary) == errSecSuccess, "test cleanup failed")
    try check(try isAbsent(), "test deletion not confirmed")
  }
}

func publicID(_ key: SecKey) throws -> String {
  guard let pub = SecKeyCopyPublicKey(key),
    let data = SecKeyCopyExternalRepresentation(pub, nil) as Data?
  else { throw Deny("public key unavailable") }
  return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

func key(_ a: App) throws -> SecKey { try CloudSlot.app(a).load() }

// One-time, interactive enrollment from the fixed legacy login keychain.
// Never invoked by git, gh, status, probes, or the relay. No key is sent via the shell.
func enroll(_ a: App) async throws {
  try check(
    isatty(STDIN_FILENO) == 1 && isatty(STDOUT_FILENO) == 1 && isatty(STDERR_FILENO) == 1,
    "enrollment requires a private interactive terminal")
  try check(try CloudSlot.app(a).isAbsent(), "already enrolled; overwrite refused")
  guard let source = a.legacyService else { throw Deny("no migration source configured") }
  print(
    "Copy " + a.slug
      + " from login Keychain to iCloud Keychain for this Apple Account. Original retained.")
  print("Type SYNC " + a.slug + " to confirm.")
  guard readLine() == "SYNC " + a.slug else { throw Deny("cancelled") }
  let consent = LAContext()
  let approved = try await consent.evaluatePolicy(
    .deviceOwnerAuthentication,
    localizedReason: "Copy " + a.slug
      + " signing key from the local login keychain to iCloud Keychain")
  try check(approved, "owner authentication required")
  var db: SecKeychain?
  try check(
    SecKeychainOpen(home + "/Library/Keychains/login.keychain-db", &db) == errSecSuccess,
    "login keychain unavailable")
  guard let db else { throw Deny("missing login keychain") }
  let q: Obj = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: false, kSecAttrSynchronizable as String: false,
    kSecMatchSearchList as String: [db], kSecAttrAccount as String: a.slug,
    kSecAttrService as String: source, kSecReturnData as String: true,
  ]
  var found: CFTypeRef?
  let rc = SecItemCopyMatching(q as CFDictionary, &found)
  guard rc == errSecSuccess, var data = found as? Data, (1...16384).contains(data.count) else {
    throw Deny("legacy key unavailable OSStatus " + String(rc))
  }
  found = nil
  defer { data.resetBytes(in: 0..<data.count) }
  let original = try rsa(data)
  _ = try await authenticate(a, original)
  try CloudSlot.app(a).add(data)
  print("Added. Local readback verified. Sync on other devices not yet confirmed.")
  _ = try await authenticate(a, key(a))
  print(a.slug + " verified " + (try publicID(original)))
}
