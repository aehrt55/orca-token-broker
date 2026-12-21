import CryptoKit
import Darwin
import Foundation

func allow(_ tool: String, _ x: [String], _ repo: String, _ ctx: String) throws {
  guard let relay = settings.relay else { throw Deny("relay disabled") }
  let slug = org + "/" + repo
  func scoped(_ b: String) throws {
    try check(
      matches(b, "[A-Za-z0-9_][A-Za-z0-9_./-]{0,159}") && !b.contains("..") && !b.contains("//")
        && !b.contains("/."), "invalid ref")
    let prefix = String(b.lowercased().prefix(while: { $0 != "/" }))
    try check(
      ![
        "refs", "prod", "main", "master", "development", "develop", "dev", "trunk", "production",
        "staging", "release", "stable", "gh-pages", "head",
      ].contains(prefix), "protected")
    let canonical = "[\"\(ctx)\", \"\(repo)\", \"\(b)\"]"
    let hash = SHA256.hash(data: Data(canonical.utf8)).map { String(format: "%02x", $0) }.joined()
    let url = support.appendingPathComponent(relay.grantDirectory).appendingPathComponent(hash)
    guard let data = try? String(contentsOf: url, encoding: .utf8), let expires = Double(data)
    else { throw Deny("branch grant missing") }
    let remaining = expires - Date().timeIntervalSince1970
    try check(remaining > 0 && remaining <= 3600, "expired grant")
  }
  if tool == "git" {
    if x == ["ls-remote", "https://github.com/" + slug + ".git", "HEAD"] { return }
    for b in ["main", "master"] {
      if x == ["fetch", "--no-tags", "origin", "refs/heads/" + b + ":refs/remotes/origin/" + b] {
        return
      }
    }
    if x.count == 3 && x[0] == "push" && x[1] == "origin" {
      let left = String(x[2].prefix(while: { $0 != ":" }))
      try check(left.hasPrefix("refs/heads/") && x[2] == left + ":" + left, "push ref")
      try scoped(String(left.dropFirst(11)))
      return
    }
  } else if tool == "gh" {
    for field in [".full_name", ".default_branch"] {
      if x == ["api", "repos/" + slug, "--jq", field] { return }
    }
    if x.count == 7 && x[0] == "pr" && ["view", "checks"].contains(x[1])
      && matches(x[2], "[1-9][0-9]{0,9}") && x[3] == "-R" && x[4] == slug && x[5] == "--json"
      && matches(x[6], "[A-Za-z,]{1,250}")
    {
      return
    }
    if x.count == 11 && Array(x.prefix(6)) == ["pr", "create", "--draft", "-R", slug, "--head"]
      && x[7] == "--base" && ["main", "master"].contains(x[8]) && x[9].hasPrefix("--title=")
      && x[10].hasPrefix("--body=")
    {
      try scoped(x[6])
      return
    }
  }
  throw Deny("route declined")
}

let params = Array(CommandLine.arguments.dropFirst())
func query(_ exe: String, _ args: [String]) throws -> Data {
  let p = Process()
  let out = Pipe()
  p.executableURL = URL(fileURLWithPath: exe)
  p.currentDirectoryURL = URL(fileURLWithPath: "/")
  p.environment = ["HOME": home, "USER": localUser, "PATH": "/usr/bin:/bin:/opt/homebrew/bin"]
  p.arguments = args
  p.standardOutput = out
  p.standardInput = FileHandle.nullDevice
  p.standardError = FileHandle.nullDevice
  try p.run()
  let result = out.fileHandleForReading.readDataToEndOfFile()
  p.waitUntilExit()
  try check(p.terminationStatus == 0, "authority unavailable")
  return result
}
func lookup(_ args: [String], _ host: String = "local") throws -> Obj {
  let body = try query(
    "/Applications/Orca.app/Contents/Resources/bin/orca", args + ["--environment", host, "--json"])
  guard let result = try object(body)["result"] as? Obj else { throw Deny("Orca lookup") }
  return result
}
func relayIdentity() throws -> (App, String) {
  guard let relay = settings.relay else { throw Deny("relay disabled") }
  let identity = try app(relay.bot)
  let bots = try lookup(["bot", "list"])["bots"] as? [Obj] ?? []
  try check(
    bots.contains {
      $0["id"] as? String == identity.bot && $0["name"] as? String == identity.name
        && $0["paused"] as? Bool != true && ($0["server"] == nil || $0["server"] is NSNull)
    }, "unavailable relay identity")
  let parent = getppid()
  let job = try query("/bin/launchctl", ["print", "gui/" + String(getuid()) + "/" + relay.label])
  let info = String(decoding: job, as: UTF8.self).components(separatedBy: "\n").map {
    $0.trimmingCharacters(in: .whitespaces)
  }
  try check(
    parent > 1 && info.contains("pid = " + String(parent)) && getppid() == parent, "not the relay")
  let ctx = params[0]
  let sid = params[1]
  let remoteID = relay.remoteID
  try check(matches(ctx, "ctx_[a-f0-9]{12}") && UUID(uuidString: sid) != nil, "invalid dispatch")
  let work = try lookup(["bot", "work", "list", "--bot", identity.name])
  let jobs = work["items"] as? [Obj] ?? []
  try check(
    work["botName"] as? String == identity.name
      && jobs.contains {
        $0["dispatchId"] as? String == ctx && $0["server"] as? String == relay.remoteName
          && $0["state"] as? String == "working"
      }, "assignment inactive")
  let args = ["orchestration", "worker-show", "--dispatch", ctx, "--full"]
  let home = try lookup(args)
  let remote = try lookup(args, remoteID)
  guard let server = home["server"] as? Obj, let h = home["dispatch"] as? Obj,
    let d = remote["dispatch"] as? Obj, let w = remote["worker"] as? Obj,
    let r = remote["terminalResource"] as? Obj, let task = h["taskId"] as? String
  else { throw Deny("dispatch data") }
  try check(
    server["environmentId"] as? String == remoteID && server["reachable"] as? Bool == true
      && remote["coordinatedFrom"] as? String == relay.coordinatorName, "wrong host")
  try check(
    [h, d].allSatisfy {
      $0["status"] as? String == "dispatched" && $0["id"] as? String == ctx
        && $0["taskId"] as? String == task
    }, "wrong task")
  try check(
    w["state"] as? String == "ready" && w["dispatchId"] as? String == ctx
      && r["ownerDispatchId"] as? String == ctx
      && r["endpointIncarnation"] as? String == "structured:" + sid
      && d["processIncarnation"] as? String == "structured:" + sid
      && (d["capabilityRevokedAt"] == nil || d["capabilityRevokedAt"] is NSNull), "worker not live")
  return (identity, ctx)
}
