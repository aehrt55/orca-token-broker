import Foundation
import Security

func randomRSA() throws -> SecKey {
  let attrs: Obj = [
    kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048,
    kSecAttrIsPermanent as String: false,
  ]
  guard let k = SecKeyCreateRandomKey(attrs as CFDictionary, nil) else {
    throw Deny("test key generation failed")
  }
  return k
}

func verifyPilot(_ pilot: CloudSlot, _ expected: String) throws {
  let k = try pilot.load()
  try check(try publicID(k) == expected, "test fingerprint mismatch")
  // Sign only this internal, non-GitHub challenge. Never return the signature.
  let data = Data(("Orca iCloud pilot " + UUID().uuidString).utf8) as CFData
  let algo = SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256
  guard let pub = SecKeyCopyPublicKey(k), let sig = SecKeyCreateSignature(k, algo, data, nil),
    SecKeyVerifySignature(pub, algo, data, sig, nil)
  else { throw Deny("test signature failed") }
}

func pilotCommand(_ args: [String]) throws {
  if args == ["pilot", "new"] {
    let id = UUID()
    let slot = CloudSlot.pilot(id)
    let first = try randomRSA()
    let fp = try publicID(first)
    guard var raw = SecKeyCopyExternalRepresentation(first, nil) as Data? else {
      throw Deny("test key conversion failed")
    }
    defer { raw.resetBytes(in: 0..<raw.count) }
    print("pilot", id.uuidString, fp)
    try slot.add(raw)
    try verifyPilot(slot, fp)
    do {
      try slot.add(raw)
      throw Deny("duplicate succeeded")
    } catch let d as Deny where d.reason == "cloud item already exists; overwrite refused" {}
    print("signed verified duplicate-denied")
    return
  }
  guard args.count == 4, let id = UUID(uuidString: args[2]), matches(args[3], "[a-f0-9]{64}") else {
    throw Deny("invalid pilot args")
  }
  let slot = CloudSlot.pilot(id)
  switch args[1] {
  case "verify": try verifyPilot(slot, args[3])
  case "clear": try slot.clearPilot(args[3])
  case "absent": try check(try slot.isAbsent(), "test item still present")
  default: throw Deny("unknown pilot command")
  }
  print("pilot " + args[1] + " OK")
}
