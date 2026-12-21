import Darwin
import Foundation

struct App: Codable {
  let name, bot, client, slug: String
  let id, install: Int
  let enabled: Bool
  let legacyService: String?
}

struct RelaySettings: Codable {
  let bot, label, remoteID, remoteName, coordinatorName, grantDirectory: String
}

// Only the signed process loads operational settings. No working-directory or
// environment override can select a different set of identities.
let localUser = String(cString: getpwuid(getuid()).pointee.pw_name)
let home = String(cString: getpwuid(getuid()).pointee.pw_dir)
let support = URL(fileURLWithPath: home).appendingPathComponent(
  "Library/Application Support/OrcaTokenBroker")
struct Settings: Codable {
  let owner, servicePrefix: String
  let ownerID: Int
  let apps: [App]
  let pluginKey, scratchRoot: String?
  let relay: RelaySettings?

  static func parse(_ data: Data) throws -> Settings {
    let c: Settings
    do {
      c = try JSONDecoder().decode(Settings.self, from: data)
      let canonical =
        try JSONSerialization.jsonObject(with: JSONEncoder().encode(c)) as? NSDictionary
      let original = try JSONSerialization.jsonObject(with: data) as? NSDictionary
      try check(original == canonical, "unsupported settings fields")
    } catch { throw Deny("invalid broker settings") }
    let label = "[A-Za-z0-9][A-Za-z0-9._-]{0,126}"
    try check(
      matches(c.owner, "[a-z0-9][a-z0-9-]{0,38}") && c.ownerID > 0
        && matches(c.servicePrefix, label), "invalid owner or service")
    try check(!c.apps.isEmpty && c.apps.count <= 64, "invalid app count")
    for a in c.apps {
      try check(
        matches(a.name, label) && UUID(uuidString: a.bot) != nil && a.bot == a.bot.lowercased()
          && matches(a.client, "[A-Za-z0-9_-]{1,128}") && matches(a.slug, "[a-z0-9][a-z0-9-]{0,99}")
          && a.id > 0 && a.install > 0, "invalid app settings")
      if let service = a.legacyService {
        try check(matches(service, label), "invalid legacy service")
      }
    }
    for values in [
      c.apps.map { $0.name.lowercased() }, c.apps.map { $0.bot }, c.apps.map { $0.slug },
      c.apps.map { $0.client },
      c.apps.map { String($0.id) }, c.apps.map { String($0.install) },
    ] {
      try check(Set(values).count == c.apps.count, "ambiguous identity")
    }
    if let key = c.pluginKey { try check(matches(key, label), "invalid plugin") }
    if let p = c.scratchRoot {
      try check(
        matches(p, "/[\\p{L}0-9._/-]+") && !p.contains("..") && !p.contains("//"),
        "invalid scratch root")
    }
    if let r = c.relay {
      try check(
        c.apps.contains { $0.name == r.bot && $0.enabled } && matches(r.label, label)
          && UUID(uuidString: r.remoteID) != nil && !r.remoteName.isEmpty
          && !r.coordinatorName.isEmpty
          && matches(r.grantDirectory, "[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*"), "invalid relay")
    }
    return c
  }

  static func local() throws -> Settings {
    let dir = support.appendingPathComponent("settings")
    let file = dir.appendingPathComponent("broker.json")
    var st = stat()
    for path in [support, dir] {
      try check(
        lstat(path.path, &st) == 0 && st.st_uid == getuid() && (st.st_mode & S_IFMT) == S_IFDIR
          && (st.st_mode & 0o022) == 0, "missing or unsafe settings directory")
    }
    let fd = open(file.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
    try check(fd >= 0, "broker.json unavailable")
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? handle.close() }
    try check(
      fstat(fd, &st) == 0 && st.st_uid == getuid() && (st.st_mode & S_IFMT) == S_IFREG
        && (st.st_mode & 0o077) == 0 && st.st_nlink == 1 && st.st_size <= 65536,
      "unsafe broker.json")
    return try parse(handle.readDataToEndOfFile())
  }
}

private var loaded: Settings?
func loadSettings() throws { loaded = try Settings.local() }
var settings: Settings {
  guard let loaded else { exit(77) }
  return loaded
}
var apps: [App] { settings.apps.filter { $0.enabled } }
var org: String { settings.owner }
var orgID: Int { settings.ownerID }
func requirePlugin() throws {
  guard let key = settings.pluginKey else { return }
  let rows = try orca(["plugin", "list"])["plugins"] as? [Obj] ?? []
  try check(
    rows.contains {
      $0["pluginKey"] as? String == key && $0["isDev"] as? Bool == true
        && ["idle", "active", "running", "loaded"].contains($0["status"] as? String ?? "")
        && $0["needsReconsent"] as? Bool != true
    }, "plugin unavailable")
}
