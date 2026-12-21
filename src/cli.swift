import Darwin
import Foundation

struct Plan {
  let tool: String, args: [String], repo: String, permissions: Permissions
  var url: String = ""
  var source: String = ""
}
let gitPath = "/usr/bin/git"
let ghPath = "/opt/homebrew/bin/gh"
func github(_ raw: String) throws -> String {
  var name = raw
  for prefix in ["https://github.com/", "ssh://git@github.com/", "git@github.com:"] {
    if name.lowercased().hasPrefix(prefix) {
      name = String(name.dropFirst(prefix.count))
      break
    }
  }
  if name.hasSuffix("/") { name.removeLast() }
  try check(name.lowercased().hasPrefix(org + "/"), "only github.com/OWNER repositories")
  name = String(name.dropFirst(org.count + 1))
  if name.hasSuffix(".git") { name = String(name.dropLast(4)) }
  return try repoName(name)
}
func clean() -> [String: String] {
  [
    "HOME": home, "USER": localUser, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin",
    "LANG": "en_US.UTF-8",
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
    "GIT_ALLOW_PROTOCOL": "https",
    "GIT_ASKPASS": "/usr/bin/false", "GIT_SSH": "/usr/bin/false", "GH_PROMPT_DISABLED": "1",
    "GH_NO_UPDATE_NOTIFIER": "1",
    "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1", "GH_PAGER": "cat", "GH_HOST": "github.com",
    "GH_CONFIG_DIR": "/var/empty/orca-gh-config",
    "GH_BROWSER": "/usr/bin/false", "GH_EDITOR": "/usr/bin/false", "NO_COLOR": "1",
  ]
}
func remote(_ name: String = "origin", push: Bool = false) throws -> String {
  try check(matches(name, "[A-Za-z0-9_][A-Za-z0-9_.-]*"), "unsupported remote")
  let p = Process()
  let pipe = Pipe()
  p.executableURL = URL(fileURLWithPath: gitPath)
  p.environment = clean()
  p.arguments = ["remote", "get-url", "--all"] + (push ? ["--push"] : []) + [name]
  p.standardOutput = pipe
  p.standardError = FileHandle.nullDevice
  p.standardInput = FileHandle.nullDevice
  try p.run()
  let data = pipe.fileHandleForReading.readDataToEndOfFile()
  p.waitUntilExit()
  let lines = String(decoding: data, as: UTF8.self).split(separator: "\n")
  try check(
    p.terminationStatus == 0 && lines.count == 1, "need one GitHub remote, specify repo explicitly")
  return String(lines[0])
}
func gitPlan(_ args: [String]) throws -> Plan {
  guard let cmd = args.first, ["clone", "fetch", "pull", "push", "ls-remote"].contains(cmd) else {
    throw Deny("unsupported Git network operation")
  }
  var i = 1
  var operand: Int? = nil
  let switches = [
    "-q", "-v", "-u", "-f", "-n", "--quiet", "--verbose", "--dry-run", "--tags", "--heads",
    "--branches", "--refs", "--symref", "--exit-code", "--get-url", "--single-branch",
    "--no-single-branch", "--no-tags", "--bare", "--no-checkout", "--progress", "--prune", "-p",
    "--prune-tags", "--force", "--force-with-lease", "--set-upstream", "--atomic", "--porcelain",
    "--delete", "-d", "--ff-only", "--ff", "--no-ff", "--rebase", "--no-rebase", "--unshallow",
    "--update-shallow", "--no-recurse-submodules", "--sparse", "--no-write-fetch-head",
    "--no-progress", "--no-edit",
  ]
  let values = ["--depth", "--deepen", "--filter", "--branch", "-b", "--origin", "-o", "--sort"]
  while i < args.count {
    let x = args[i]
    if x == "--" {
      if operand == nil && i + 1 < args.count { operand = i + 1 }
      break
    }
    if x.hasPrefix("-") {
      if values.contains(x) {
        i += 1
        try check(i < args.count && !args[i].hasPrefix("-"), "missing Git option argument")
      } else {
        try check(
          switches.contains(x)
            || matches(x, "--(?:depth|deepen|filter|branch|origin|sort|force-with-lease)=[^\\s]+"),
          "unsupported Git option")
      }
    } else if operand == nil {
      operand = i
    }
    i += 1
  }
  let explicit = operand.map { args[$0] } ?? "origin"
  let isURL = explicit.contains("/") || explicit.contains(":")
  let raw: String
  if isURL {
    raw = explicit
  } else {
    try check(cmd != "clone", "clone requires GitHub URL")
    raw = try remote(explicit, push: cmd == "push")
  }
  let name = try github(raw)
  let url = "https://github.com/" + org + "/" + name + ".git"
  var normalized = args
  if isURL, let pos = operand {
    normalized[pos] = url
  } else if raw != url {
    try check(
      raw.hasPrefix("git@github.com:") || raw.hasPrefix("ssh://git@github.com/")
        || raw.hasPrefix("https://github.com/"), "noncanonical origin")
  }
  if operand == nil { normalized.append("origin") }
  var perms = ["contents": cmd == "push" ? "write" : "read"]
  if cmd == "push" && getenv("ORCA_GH_WORKFLOWS").map({ String(cString: $0) }) == "1" {
    perms["workflows"] = "write"
  }
  return Plan(
    tool: "git", args: normalized, repo: name, permissions: perms, url: url,
    source: isURL ? url : raw)
}
func ghPlan(_ input: [String]) throws -> Plan {
  var args = [String]()
  var named: String? = nil
  var i = 0
  while i < input.count {
    let x = input[i]
    if x == "--repo" || x == "-R" || x.hasPrefix("--repo=") || x.hasPrefix("-R") {
      try check(named == nil, "multiple repository selectors")
      if x == "-R" || x == "--repo" {
        i += 1
        try check(i < input.count, "missing repository")
        named = try github(input[i])
      } else {
        named = try github(String(x.dropFirst(x.hasPrefix("-R") ? 2 : 7)))
      }
    } else {
      try check(
        ![
          "--hostname", "--web", "-w", "--verbose", "--insecure-storage", "--show-token",
          "--editor", "-e", "--org", "--user", "--env", "--app", "--cache", "--template", "-t",
          "--header", "-H", "--interactive", "--paginate-all",
        ].contains(x.components(separatedBy: "=")[0]) && !x.hasPrefix("-H"), "unsupported gh flag")
      args.append(x)
    }
    i += 1
  }
  try check(args.count >= 2, "missing gh operation")
  let family = args[0]
  let op = args[1]
  if family == "api" {
    var method = "GET"
    var ep: String? = nil
    var fields = false
    var force = false
    var j = 1
    while j < args.count {
      let s = args[j]
      if ["-X", "--method", "--input", "-f", "-F", "--field", "--raw-field", "--jq", "-q"].contains(
        s)
      {
        j += 1
        try check(j < args.count, "missing API option")
        if s == "-X" || s == "--method" {
          try check(!force, "ambiguous method")
          force = true
          method = args[j]
        } else if s != "--jq" && s != "-q" {
          fields = true
        }
      } else if s.hasPrefix("-") {
        try check(
          ["--paginate", "--slurp", "--include", "-i", "--silent", "--verbose"].contains(s),
          "unsupported API flag")
      } else {
        try check(ep == nil, "multiple API paths")
        ep = s
      }
      j += 1
    }
    if fields && !force { method = "POST" }
    guard var path = ep else { throw Deny("missing API path") }
    if path.hasPrefix("/") { path.removeFirst() }
    try check(
      !path.contains("%") && !path.contains("#") && !path.contains("..") && !path.contains("//"),
      "unsafe path")
    let parts = path.components(separatedBy: "?")[0].components(separatedBy: "/")
    try check(
      parts.count >= 3 && parts[0] == "repos" && parts[1] == org,
      "gh api requires repos/OWNER/NAME/...")
    let repo = try repoName(parts[2])
    try check(named == nil || named == repo, "conflicting repo")
    let perms = try policy(method, parts.dropFirst(3).joined(separator: "/"))
    return Plan(tool: "gh", args: args, repo: repo, permissions: perms)
  }
  var perms: Permissions
  switch family {
  case "repo":
    try check(op == "view", "use git clone for checkouts")
    if args.count > 2 && !args[2].hasPrefix("-") {
      try check(named == nil, "conflicting repo")
      named = try github(args[2])
      args.remove(at: 2)
    }
    perms = ["contents": "read"]
  case "pr":
    if ["list", "view", "diff", "checks", "status"].contains(op) {
      perms = ["pull_requests": "read", "contents": "read"]
      if op == "checks" {
        perms["checks"] = "read"
        perms["actions"] = "read"
      }
    } else {
      try check(
        ["create", "edit", "comment", "review", "close", "reopen", "ready", "merge"].contains(op),
        "unsupported PR command")
      perms = ["pull_requests": "write", "contents": op == "merge" ? "write" : "read"]
      if op == "create" {
        try check(
          args.contains("--head") || args.contains(where: { $0.hasPrefix("--head=") }),
          "push first and pass --head")
      }
    }
  case "issue":
    try check(
      ["list", "view", "create", "edit", "comment", "close", "reopen"].contains(op),
      "unsupported issue command")
    perms = ["issues": ["list", "view"].contains(op) ? "read" : "write"]
  case "workflow", "run":
    try check(
      (family == "workflow"
        ? ["view", "list", "run"] : ["view", "list", "watch", "rerun", "cancel"]).contains(op),
      "unsupported Actions command")
    perms = ["actions": ["view", "list", "watch"].contains(op) ? "read" : "write"]
  case "variable", "secret":
    try check(
      ["list", "set"].contains(op) || (family == "variable" && op == "get"),
      "unsupported setting command")
    perms = [family == "secret" ? "secrets" : "actions_variables": op == "set" ? "write" : "read"]
    if family == "secret" && op == "set" {
      try check(
        args.count == 3 && matches(args[2], "[A-Za-z_][A-Za-z0-9_]*"),
        "secret set accepts value via stdin only")
    }
  default: throw Deny("unsupported gh command; no personal fallback")
  }
  let name: String
  if let n = named { name = n } else { name = try github(remote()) }
  if family == "repo" {
    args.insert(org + "/" + name, at: 2)
  } else {
    args += ["--repo", org + "/" + name]
  }
  return Plan(tool: "gh", args: args, repo: name, permissions: perms)
}
var scratchRoot: String {
  if let root = settings.scratchRoot, FileManager.default.fileExists(atPath: root) { return root }
  return "/tmp"
}
func cache(_ path: String, _ data: Data?) throws {
  let c = Process()
  c.executableURL = URL(fileURLWithPath: gitPath)
  c.environment = clean()
  c.currentDirectoryURL = URL(fileURLWithPath: "/")
  c.arguments = [
    "credential-cache", "--socket=" + path, "--timeout=300", data == nil ? "exit" : "store",
  ]
  let pipe = Pipe()
  c.standardInput = pipe
  c.standardOutput = FileHandle.nullDevice
  try c.run()
  if let d = data { pipe.fileHandleForWriting.write(d) }
  pipe.fileHandleForWriting.closeFile()
  c.waitUntilExit()
  try check(c.terminationStatus == 0, "private Git credential cache unavailable")
}
func perform(_ plan: Plan, _ token: String) throws -> Int32 {
  let p = Process()
  var env = clean()
  var socket: String? = nil
  defer {
    if let s = socket {
      try? cache(s, nil)
      _ = rmdir((s as NSString).deletingLastPathComponent)
    }
  }
  if plan.tool == "git" {
    var pattern = Array((scratchRoot + "/ocgit.XXXXXX").utf8CString)
    guard let dir = mkdtemp(&pattern) else { throw Deny("private scratch directory unavailable") }
    let path = String(cString: dir) + "/c"
    socket = path
    try check(path.utf8.count < 104 && !token.contains("\n"), "bad credential transport")
    try cache(
      path, Data(("url=" + plan.url + "\nusername=x-access-token\npassword=" + token + "\n\n").utf8)
    )
    p.executableURL = URL(fileURLWithPath: gitPath)
    var prefix = [
      "-c", "credential.helper=", "-c", "credential.useHttpPath=true", "-c",
      "credential.helper=cache --socket=" + path + " --timeout=300", "-c",
      "http.followRedirects=false", "-c", "http.sslVerify=true", "-c", "http.extraHeader=", "-c",
      "fetch.recurseSubmodules=false", "-c", "push.recurseSubmodules=no", "-c",
      "submodule.recurse=false", "-c", "protocol.file.allow=never",
    ]
    if plan.source != plan.url {
      prefix += ["-c", "url." + plan.url + ".insteadOf=" + plan.source]
    }
    p.arguments = prefix + plan.args
  } else {
    env["GH_TOKEN"] = token
    env["GH_REPO"] = org + "/" + plan.repo
    p.executableURL = URL(fileURLWithPath: ghPath)
    p.arguments = plan.args
  }
  p.environment = env
  try p.run()
  let limit =
    ProcessInfo.processInfo.systemUptime + (params.first?.hasPrefix("ctx_") == true ? 40 : 600)
  while p.isRunning && ProcessInfo.processInfo.systemUptime < limit {
    Thread.sleep(forTimeInterval: 0.1)
  }
  if p.isRunning {
    p.terminate()
    Thread.sleep(forTimeInterval: 0.5)
    if p.isRunning { kill(p.processIdentifier, SIGKILL) }
    p.waitUntilExit()
    throw Deny("GitHub operation timeout")
  }
  p.waitUntilExit()
  return p.terminationStatus
}
func runPlan(_ plan: Plan, relay: Bool = false) async throws -> Int32 {
  let (a, w) = try (relay ? relayIdentity() : resolve())
  try check(a.enabled, "unprovisioned identity")
  if !relay { try requirePlugin() }
  let j = try await authenticate(a, key(a))
  let (again, live) = try (relay ? relayIdentity() : resolve())
  try check(again.id == a.id && live == w, "dispatch changed")
  let body = try json(["repositories": [plan.repo], "permissions": plan.permissions])
  let (code, d) = try await request(
    "/app/installations/\(a.install)/access_tokens", j, "POST", body)
  try check(code == 201, "token HTTP " + String(code))
  let grant = try object(d)
  guard let token = grant["token"] as? String, !token.isEmpty else { throw Deny("invalid grant") }
  let rc: Int32
  do {
    try checkScope(grant, plan.repo, plan.permissions)
    let repos = try await get("/installation/repositories", token)
    try check(repos["total_count"] as? Int == 1, "grant must name one repo")
    try onlyRepo(repos["repositories"] as? [Obj] ?? [], plan.repo)
    let (finalApp, finalWorker) = try (relay ? relayIdentity() : resolve())
    try check(finalApp.id == a.id && finalWorker == w, "assignment changed before use")
    if relay { try allow(params[2], Array(params.dropFirst(3)), plan.repo, params[0]) }
    rc = try perform(plan, token)
  } catch {
    try await revoke(token)
    throw error
  }
  try await revoke(token)
  if ProcessInfo.processInfo.environment["ORCA_GH_AUDIT"] == "1" {
    let (after, _) = try await request("/installation/repositories", token)
    try check(after == 401, "post-revoke verification failed")
    FileHandle.standardError.write(
      Data(
        ("[orca-gh] " + a.slug + " " + w + " " + org + "/" + plan.repo + " count=1 revoked=401\n")
          .utf8))
  }
  return rc
}
