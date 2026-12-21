import Darwin
import Foundation
import Security

typealias Obj = [String: Any]
struct Deny: Error {
  let reason: String
  init(_ s: String) { reason = s }
}
func check(_ ok: Bool, _ why: String) throws { if !ok { throw Deny(why) } }
func object(_ data: Data) throws -> Obj {
  guard let o = (try? JSONSerialization.jsonObject(with: data)) as? Obj else {
    throw Deny("unexpected JSON")
  }
  return o
}
func json(_ o: Obj) throws -> Data {
  try JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])
}
func matches(_ value: String, _ regex: String) -> Bool {
  value.range(of: "\\A(?:" + regex + ")\\z", options: .regularExpression) != nil
}
func app(_ name: String) throws -> App {
  guard let a = apps.first(where: { $0.name == name }) else { throw Deny("unknown app") }
  return a
}
func orca(_ args: [String], _ session: String? = nil) throws -> Obj {
  let p = Process()
  let out = Pipe()
  p.executableURL = URL(fileURLWithPath: "/Applications/Orca.app/Contents/Resources/bin/orca")
  p.currentDirectoryURL = URL(fileURLWithPath: "/")
  p.environment = ["HOME": home, "USER": localUser, "PATH": "/usr/bin:/bin:/opt/homebrew/bin"]
  if let s = session { p.environment?["ORCA_AGENT_SESSION_ID"] = s }
  p.arguments = args + ["--environment", "local", "--json"]
  p.standardOutput = out
  p.standardInput = FileHandle.nullDevice
  p.standardError = FileHandle.nullDevice
  try p.run()
  let data = out.fileHandleForReading.readDataToEndOfFile()
  p.waitUntilExit()
  guard p.terminationStatus == 0, let o = try object(data)["result"] as? Obj else {
    throw Deny("Orca unavailable or rejected")
  }
  return o
}
func origin() throws -> String {
  var id = [CChar](repeating: 0, count: 37)
  try check(orca_origin(&id) == 0, "not a local Orca provider descendant")
  let s = String(cString: id)
  try check(UUID(uuidString: s) != nil, "invalid session")
  if let claim = ProcessInfo.processInfo.environment["ORCA_AGENT_SESSION_ID"] {
    try check(claim == s, "session mismatch")
  }
  return s
}
func active(_ d: Obj, _ s: String, _ dispatch: String) -> Bool {
  guard let row = d["dispatch"] as? Obj, let wk = d["worker"] as? Obj,
    let host = row["hostScope"] as? Obj
  else { return false }
  return row["id"] as? String == dispatch && wk["dispatchId"] as? String == dispatch
    && host["kind"] as? String == "local" && host["hostId"] as? String == "local"
    && row["processIncarnation"] as? String == "structured:" + s
    && (row["capabilityRevokedAt"] == nil || row["capabilityRevokedAt"] is NSNull)
    && (row["completedAt"] == nil || row["completedAt"] is NSNull)
    && ["running", "active", "dispatched", "working", "ready", "in_progress"].contains(
      row["status"] as? String ?? "")
}
func resolve() throws -> (App, String) {
  let s = try origin()
  let bots = try orca(["bot", "list"], s)["bots"] as? [Obj] ?? []
  let whereOpen = try orca(["agent", "show", s])["places"] as? [Obj] ?? []
  try check(
    whereOpen.contains {
      $0["orcaSessionId"] as? String == s && $0["hostId"] as? String == "local"
        && $0["state"] as? String == "working"
    }, "session not working")
  var found = [(App, String)]()
  for a in apps {
    guard
      let b = bots.first(where: { $0["id"] as? String == a.bot && $0["name"] as? String == a.name }
      ),
      b["server"] == nil || b["server"] is NSNull, b["paused"] as? Bool != true
    else { continue }
    if b["self"] as? Bool == true {
      let chats = try orca(["bot", "chats", "--bot", a.name], s)
      if chats["bot"] as? String == a.name
        && (chats["chats"] as? [Obj] ?? []).contains(where: {
          $0["id"] as? String == s && $0["self"] as? Bool == true && $0["closed"] as? Bool != true
        })
      {
        found.append((a, "coordinator"))
        continue
      }
    }
    let work = try orca(["bot", "work", "list", "--bot", a.name])
    try check(work["botName"] as? String == a.name, "wrong bot")
    for r in work["items"] as? [Obj] ?? [] {
      guard r["server"] == nil || r["server"] is NSNull,
        !["completed", "failed", "canceled", "cancelled", "stopped", "released"].contains(
          r["state"] as? String ?? ""),
        let dispatch = r["dispatchId"] as? String, matches(dispatch, "ctx_[a-z0-9]+")
      else { continue }
      if active(
        try orca(["orchestration", "worker-show", "--dispatch", dispatch, "--full"]), s, dispatch)
      {
        found.append((a, dispatch))
      }
    }
  }
  try check(found.count == 1, "no unique active local coordinator or dispatch")
  return found[0]
}

func rsa(_ der: Data) throws -> SecKey {
  let attrs: [String: Any] = [
    kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
    kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
  ]
  guard let k = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, nil),
    SecKeyGetBlockSize(k) >= 256
  else { throw Deny("invalid key") }
  return k
}
func b64(_ d: Data) -> String {
  d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(
    of: "/", with: "_"
  ).replacingOccurrences(of: "=", with: "")
}
func jwt(_ a: App, _ k: SecKey) throws -> String {
  let t = Int(Date().timeIntervalSince1970)
  let msg =
    try b64(json(["alg": "RS256", "typ": "JWT"])) + "."
    + b64(json(["iss": a.client, "iat": t - 60, "exp": t + 240]))
  guard
    let sig = SecKeyCreateSignature(
      k, .rsaSignatureMessagePKCS1v15SHA256, Data(msg.utf8) as CFData, nil)
  else { throw Deny("signature unavailable") }
  return msg + "." + b64(sig as Data)
}
final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) { completionHandler(nil) }
}
let config = URLSessionConfiguration.ephemeral
config.httpCookieStorage = nil
config.urlCredentialStorage = nil
config.urlCache = nil
config.timeoutIntervalForRequest = 15
config.timeoutIntervalForResource = 30
let http = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
func request(_ path: String, _ tok: String, _ method: String = "GET", _ body: Data? = nil)
  async throws -> (Int, Data)
{
  guard let url = URL(string: "https://api.github.com" + path), url.host == "api.github.com" else {
    throw Deny("bad endpoint")
  }
  var r = URLRequest(url: url)
  r.httpMethod = method
  r.setValue("Bearer " + tok, forHTTPHeaderField: "Authorization")
  r.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
  r.setValue("OrcaBroker-Mac/1", forHTTPHeaderField: "User-Agent")
  r.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
  if let b = body {
    r.httpBody = b
    r.setValue("application/json", forHTTPHeaderField: "Content-Type")
  }
  do {
    let (d, res) = try await http.data(for: r)
    return ((res as? HTTPURLResponse)?.statusCode ?? 0, d)
  } catch { throw Deny("GitHub connection failed " + String((error as NSError).code)) }
}
func get(_ path: String, _ tok: String) async throws -> Obj {
  let (code, d) = try await request(path, tok)
  try check(code == 200, "GitHub " + path + " HTTP " + String(code))
  return try object(d)
}
func authenticate(_ a: App, _ k: SecKey) async throws -> String {
  let j = try jwt(a, k)
  let who = try await get("/app", j)
  try check(
    who["id"] as? Int == a.id && who["slug"] as? String == a.slug
      && (who["owner"] as? Obj)?["id"] as? Int == orgID, "app mismatch")
  let i = try await get("/app/installations/\(a.install)", j)
  let acct = i["account"] as? Obj
  try check(
    i["id"] as? Int == a.install && i["app_id"] as? Int == a.id && acct?["id"] as? Int == orgID
      && acct?["login"] as? String == org && i["suspended_at"] is NSNull, "installation mismatch")
  return j
}
func repoName(_ repo: String) throws -> String {
  try check(
    matches(repo, "[A-Za-z0-9_.-]{1,100}") && repo != "." && repo != ".."
      && !repo.hasSuffix(".git"), "one unqualified repository name required")
  return repo
}
typealias Permissions = [String: String]
func policy(_ m: String, _ path: String) throws -> Permissions {
  let read = m == "GET"
  switch (m, path) {
  case ("GET", ""): return ["metadata": "read"]
  case ("GET", "actions/secrets/public-key"): return ["secrets": "read"]
  case ("POST", "pulls"): return ["pull_requests": "write"]
  case ("POST", "issues"): return ["issues": "write"]
  case ("POST", "actions/variables"): return ["actions_variables": "write"]
  case ("GET", "actions/variables"): return ["actions_variables": "read"]
  default: break
  }
  if matches(path, "pulls(?:/[1-9][0-9]*)?") && (read || (m == "PATCH" && path != "pulls")) {
    return ["pull_requests": read ? "read" : "write"]
  }
  if matches(path, "issues(?:/[1-9][0-9]*)?") && (read || (m == "PATCH" && path != "issues")) {
    return ["issues": read ? "read" : "write"]
  }
  if matches(path, "issues/[1-9][0-9]*/comments") && (read || m == "POST") {
    return ["issues": read ? "read" : "write"]
  }
  if matches(path, "actions/variables/[A-Za-z_][A-Za-z0-9_]*") && (read || m == "PATCH") {
    return ["actions_variables": read ? "read" : "write"]
  }
  if matches(path, "actions/secrets/[A-Za-z_][A-Za-z0-9_]*") && m == "PUT" {
    return ["secrets": "write"]
  }
  if matches(path, "actions/workflows/[A-Za-z0-9_-]+(?:\\.ya?ml)?/dispatches") && m == "POST" {
    return ["actions": "write"]
  }
  if matches(path, "actions/(?:runs|workflows)(?:/[0-9]+)?") && read { return ["actions": "read"] }
  if matches(path, "(?:commits|branches)(?:/[A-Za-z0-9_-]+)?") && read {
    return ["contents": "read"]
  }
  if path.hasPrefix("contents/") && matches(path, "contents/[a-zA-Z0-9_./-]+")
    && !path.components(separatedBy: "/").contains(where: { ["", ".", ".."].contains($0) })
    && (m == "PUT" || read)
  {
    var p = ["contents": read ? "read" : "write"]
    if !read && path.lowercased().hasPrefix("contents/.github/workflows/") {
      p["workflows"] = "write"
    }
    return p
  }
  throw Deny("route not allowed")
}
func checkScope(_ data: Obj, _ repo: String, _ want: Permissions) throws {
  guard let p = data["permissions"] as? Permissions else { throw Deny("permissions missing") }
  var exact = want
  exact["metadata"] = "read"
  try check(p == exact || p == want, "permissions mismatch")
  if let repos = data["repositories"] as? [Obj] { try onlyRepo(repos, repo) }
  guard let timestamp = data["expires_at"] as? String,
    let when = ISO8601DateFormatter().date(from: timestamp)
  else { throw Deny("expiry missing") }
  try check((0...3660).contains(when.timeIntervalSinceNow), "unexpected lifetime")
}
func onlyRepo(_ rows: [Obj], _ repo: String) throws {
  try check(
    rows.count == 1
      && (rows.first?["full_name"] as? String)?.lowercased() == org + "/" + repo.lowercased()
      && (rows.first?["owner"] as? Obj)?["id"] as? Int == orgID, "repository mismatch")
}
func revoke(_ token: String) async throws {
  for _ in 0..<2 {
    if let (code, _) = try? await request("/installation/token", token, "DELETE"), code == 204 {
      return
    }
    if let (code, _) = try? await request("/installation/repositories", token), code == 401 {
      return
    }
  }
  throw Deny("REVOCATION UNCONFIRMED, check GitHub installation")
}
func selftest() throws {
  var n = 0
  for s in ["../abc", "a/b", "%2f", "*", "a\n", ".", "..", "repo.git", ""] {
    try check((try? repoName(s)) == nil, "bad repo accepted")
    n += 1
  }
  for (m, p) in [
    ("DELETE", ""), ("GET", "actions/secrets"), ("POST", "actions/runs"), ("PUT", "contents/../a"),
    ("GET", "/app"), ("GET", "pulls?x"), ("PUT", "contents/%2F"), ("GET", "contents/a#b"),
  ] {
    try check((try? policy(m, p)) == nil, "bad route accepted")
    n += 1
  }
  for (m, p, perm) in [
    ("PUT", "contents/.github/workflows/build.yml", "workflows"),
    ("PUT", "actions/secrets/KEY", "secrets"),
    ("POST", "actions/workflows/ci.yml/dispatches", "actions"),
    ("PATCH", "actions/variables/X", "actions_variables"), ("POST", "pulls", "pull_requests"),
  ] {
    try check(try policy(m, p)[perm] == "write", "scope mismatch")
    n += 1
  }
  let row: Obj = [
    "hostScope": ["kind": "local", "hostId": "local"], "id": "ctx_a",
    "processIncarnation": "structured:s", "status": "running",
  ]
  let wk: Obj = ["dispatchId": "ctx_a"]
  try check(active(["dispatch": row, "worker": wk], "s", "ctx_a"), "match failed")
  try check(!active(["dispatch": row, "worker": wk], "other", "ctx_a"), "wrong incarnation")
  for (k, v) in [
    ("capabilityRevokedAt", "1"), ("completedAt", "1"), ("status", "completed"), ("id", "ctx_b"),
  ] {
    var r = row
    r[k] = v
    try check(!active(["dispatch": r, "worker": wk], "s", "ctx_a"), "bad worker")
    n += 1
  }
  print("local broker v2 tests passed:", n + 2)
}

let args = Array(CommandLine.arguments.dropFirst())
do {
  try check(getuid() > 0 && getuid() == geteuid(), "wrong local user")
  var limit = rlimit(rlim_cur: 0, rlim_max: 0)
  try check(setrlimit(RLIMIT_CORE, &limit) == 0, "could not disable core dumps")
  if args == ["selftest"] {
    try selftest()
    exit(0)
  }
  if args == ["validate-settings"] {
    _ = try Settings.parse(FileHandle.standardInput.readDataToEndOfFile())
    print("valid settings")
    exit(0)
  }
  try loadSettings()
  if args == ["check-settings"] {
    print("valid local settings")
    exit(0)
  }
  if args.count == 2 && args.first == "enroll" {
    try await enroll(app(args[1]))
    exit(0)
  }
  if args == ["whoami"] {
    let (a, w) = try resolve()
    print(a.name, w, a.slug)
  } else if args == ["verify-installation"] {
    let (a, role) = try resolve()
    try check(a.enabled && role == "coordinator", "requires enabled local coordinator")
    let k = try key(a)
    _ = try await authenticate(a, k)
    print(a.slug, try publicID(k), "verified")
  } else if args.first == "pilot" {
    try pilotCommand(args)
  } else if args == ["status"] || (args.count == 2 && args.first == "status") {
    try check(args.count == 2 || apps.count == 1, "specify an enabled app")
    let a = try app(args.count == 1 ? apps[0].name : args[1])
    print(a.slug, try publicID(key(a)))
  } else if args.count > 1 && ["gh", "git", "plan-gh", "plan-git"].contains(args[0]) {
    let input = Array(args.dropFirst())
    let plan = try args[0].hasSuffix("git") ? gitPlan(input) : ghPlan(input)
    if args[0].hasPrefix("plan-") {
      print(plan.tool, plan.repo, plan.permissions)
    } else {
      exit(try await runPlan(plan))
    }
  } else if args.count >= 5 && matches(args[0], "ctx_[a-f0-9]{12}") {
    _ = try relayIdentity()
    let input = Array(args.dropFirst(3))
    try check(["git", "gh"].contains(args[2]), "unsupported relay tool")
    let plan = try args[2] == "git" ? gitPlan(input) : ghPlan(input)
    try check(
      Set(plan.permissions.keys).isSubset(of: [
        "metadata", "actions", "checks", "pull_requests", "contents",
      ]), "denied scope")
    try allow(args[2], input, plan.repo, args[0])
    exit(try await runPlan(plan, relay: true))
  } else {
    throw Deny("unsupported broker command")
  }
} catch let e as Deny {
  FileHandle.standardError.write(Data(("broker refused: " + e.reason + "\n").utf8))
  exit(77)
} catch {
  FileHandle.standardError.write(Data("broker unavailable\n".utf8))
  exit(77)
}
