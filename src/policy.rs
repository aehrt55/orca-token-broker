//! Parse approved arguments, never construct a shell command or trust a client scope.
use super::*;
use std::collections::BTreeMap;
use wire::Operation;
pub type Permissions = BTreeMap<&'static str, &'static str>;
pub struct Plan {
    pub repo: String,
    pub command: String,
    pub permissions: Permissions,
    pub input: Option<(usize, String)>,
}
pub fn atom(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}
pub fn repo(raw: &str) -> Result<String> {
    let mut s = raw.strip_suffix('/').unwrap_or(raw);
    for prefix in [
        "https://github.com/",
        "ssh://git@github.com/",
        "git@github.com:",
        "github.com/",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    let s = s.strip_suffix(".git").unwrap_or(s).to_ascii_lowercase();
    let (o, n) = s.split_once('/').context("expected owner/repository")?;
    ensure!(
        atom(o) && atom(n) && !n.ends_with(".git"),
        "invalid repository"
    );
    Ok(s)
}
pub fn plan(op: &Operation) -> Result<Plan> {
    match op {
        Operation::Gh { args, origin } => gh(args, origin),
        Operation::Git {
            repo: name,
            route,
            version,
            workflows,
        } => {
            ensure!(
                matches!(version.as_str(), "" | "version=1" | "version=2"),
                "bad Git protocol"
            );
            let push = match route.as_str() {
                "info/refs?service=git-upload-pack" | "git-upload-pack" => false,
                "info/refs?service=git-receive-pack" | "git-receive-pack" => true,
                _ => bail!("unsupported Git route"),
            };
            ensure!(repo(name)? == *name, "noncanonical Git repository");
            ensure!(push || !workflows, "workflows requires push");
            let mut permissions =
                Permissions::from([("contents", if push { "write" } else { "read" })]);
            if *workflows {
                permissions.insert("workflows", "write");
            }
            Ok(Plan {
                repo: name.clone(),
                command: if *workflows {
                    "git.push.workflows"
                } else if push {
                    "git.push"
                } else {
                    "git.read"
                }
                .into(),
                permissions,
                input: None,
            })
        }
        Operation::Probe | Operation::Profile { .. } => bail!("probe has no scope"),
    }
}

fn api(path: &str, method: &str) -> Result<(String, Permissions)> {
    let path = path.strip_prefix('/').unwrap_or(path);
    ensure!(
        !path.contains(['#', '\r', '\n', '{', '}', '\\']),
        "ambiguous path"
    );
    let parts: Vec<_> = path.split('?').next().unwrap().split('/').collect();
    let ["repos", owner, name, tail @ ..] = parts.as_slice() else {
        bail!("expected repository API")
    };
    let full = format!("{owner}/{name}");
    ensure!(
        atom(owner)
            && atom(name)
            && !name.to_ascii_lowercase().ends_with(".git")
            && tail.iter().all(|s| atom(s)),
        "invalid API path"
    );
    let number = |s: &str| s.parse::<u64>().is_ok_and(|n| n > 0);
    let key = match (method, tail) {
        ("GET", []) => "metadata",
        ("GET", ["branches" | "commits" | "contents", ..]) | ("PUT", ["contents", _, ..]) => {
            "contents"
        }
        ("GET" | "POST", ["pulls"]) => "pull_requests",
        ("GET" | "PATCH", ["pulls", id]) if number(id) => "pull_requests",
        ("GET" | "POST", ["issues"]) => "issues",
        ("GET" | "PATCH", ["issues", id]) if number(id) => "issues",
        ("GET" | "POST", ["issues", id, "comments"]) if number(id) => "issues",
        ("GET", ["actions", "runs" | "workflows"]) => "actions",
        ("GET", ["actions", "runs" | "workflows", id]) if number(id) => "actions",
        ("POST", ["actions", "workflows", _, "dispatches"]) => "actions",
        ("GET" | "POST", ["actions", "variables"])
        | ("GET" | "PATCH", ["actions", "variables", _]) => "actions_variables",
        ("GET", ["actions", "secrets", "public-key"]) | ("PUT", ["actions", "secrets", _]) => {
            "secrets"
        }
        _ => bail!("API method or route denied"),
    };
    let mut p = Permissions::from([(key, if method == "GET" { "read" } else { "write" })]);
    if method == "PUT"
        && matches!(tail, ["contents", dir, subdir, ..] if dir.eq_ignore_ascii_case(".github") && subdir.eq_ignore_ascii_case("workflows"))
    {
        p.insert("workflows", "write");
    }
    Ok((repo(&full)?, p))
}

fn gh(args: &[String], origin: &str) -> Result<Plan> {
    ensure!(
        args.len() >= 2 && args.iter().all(|s| !s.contains('\0')),
        "invalid arguments"
    );
    let family = args[0].as_str();
    let op = args[1].as_str();
    let is_api = family == "api";
    let mut command = if is_api {
        "gh.api".into()
    } else {
        format!("gh.{family}.{op}")
    };
    let mut permissions = Permissions::new();
    let mut values = vec![];
    let mut switches = vec![];
    let mut max_pos = 1;
    let mut format = false;
    let mut body_file = false;
    let mut read_stdin = false;
    match (family, op) {
        ("api", _) => {
            values.extend([
                "-q",
                "--jq",
                "-t",
                "--template",
                "--method",
                "-X",
                "--input",
                "-f",
                "--raw-field",
                "-F",
                "--field",
            ]);
            switches.extend(["--paginate", "--slurp", "--include", "-i", "--silent"]);
        }
        ("repo", "view") => {
            format = true;
            permissions.insert("contents", "read");
        }
        (
            "pr",
            "list" | "view" | "diff" | "checks" | "status" | "create" | "review" | "comment"
            | "edit" | "close" | "reopen" | "ready" | "merge",
        ) => {
            let read = matches!(op, "list" | "view" | "diff" | "checks" | "status");
            permissions.insert("pull_requests", if read { "read" } else { "write" });
            permissions.insert(
                "contents",
                if matches!(op, "merge" | "ready") {
                    "write"
                } else {
                    "read"
                },
            );
            format = read && op != "diff";
            match op {
                "list" => {
                    max_pos = 0;
                    values.extend([
                        "--assignee",
                        "-a",
                        "--author",
                        "-A",
                        "--base",
                        "-B",
                        "--head",
                        "-H",
                        "--label",
                        "-l",
                        "--limit",
                        "-L",
                        "--search",
                        "-S",
                        "--state",
                        "-s",
                    ]);
                    switches.extend(["--draft", "-d"]);
                }
                "checks" => {
                    permissions.insert("actions", "read");
                    permissions.insert("checks", "read");
                    values.extend(["--interval", "-i"]);
                    switches.extend(["--required", "--fail-fast", "--watch", "-w"]);
                }
                "diff" => {
                    values.push("--color");
                    switches.extend(["--name-only", "--patch"]);
                }
                "view" => switches.extend(["--comments", "-c"]),
                "create" => {
                    max_pos = 0;
                    body_file = true;
                    values.extend([
                        "--base",
                        "-B",
                        "--head",
                        "-H",
                        "--title",
                        "-t",
                        "--assignee",
                        "-a",
                        "--reviewer",
                        "-r",
                        "--label",
                        "-l",
                        "--project",
                        "-p",
                        "--milestone",
                        "-m",
                    ]);
                    switches.extend(["--draft", "-d", "--no-maintainer-edit", "--dry-run"]);
                }
                "edit" => {
                    body_file = true;
                    values.extend([
                        "--base",
                        "-B",
                        "--title",
                        "-t",
                        "--add-label",
                        "--remove-label",
                        "--add-reviewer",
                        "--remove-reviewer",
                    ]);
                }
                "comment" => {
                    body_file = true;
                    switches.extend(["--edit-last", "--create-if-none"]);
                }
                "review" => {
                    body_file = true;
                    switches.extend([
                        "--approve",
                        "-a",
                        "--comment",
                        "-c",
                        "--request-changes",
                        "-r",
                    ]);
                }
                "ready" => switches.push("--undo"),
                "merge" => {
                    values.extend(["--match-head-commit", "--subject", "--body"]);
                    switches.extend([
                        "--squash",
                        "--rebase",
                        "--merge",
                        "--auto",
                        "--disable-auto",
                    ]);
                }
                "close" | "reopen" => values.extend(["--comment", "-c"]),
                _ => {}
            }
        }
        ("issue", "list" | "view" | "create" | "edit" | "comment" | "close" | "reopen") => {
            format = matches!(op, "list" | "view");
            permissions.insert("issues", if format { "read" } else { "write" });
            body_file = matches!(op, "create" | "edit" | "comment");
            match op {
                "list" => values.extend([
                    "--search",
                    "-S",
                    "--limit",
                    "-L",
                    "--label",
                    "-l",
                    "--state",
                    "-s",
                    "--author",
                    "--assignee",
                ]),
                "view" => switches.extend(["--comments", "-c"]),
                "create" | "edit" => values.extend([
                    "--title",
                    "-t",
                    "--label",
                    "-l",
                    "--assignee",
                    "-a",
                    "--add-label",
                    "--remove-label",
                ]),
                "comment" => switches.extend(["--edit-last", "--create-if-none"]),
                _ => values.extend(["-c", "--comment"]),
            }
        }
        ("run", "view" | "list" | "watch" | "rerun" | "cancel")
        | ("workflow", "list" | "view" | "run") => {
            format = matches!(op, "list" | "view");
            permissions.insert(
                "actions",
                if format || op == "watch" {
                    "read"
                } else {
                    "write"
                },
            );
            values.extend([
                "--limit",
                "-L",
                "--branch",
                "--workflow",
                "--status",
                "--job",
                "--attempt",
                "--interval",
                "--ref",
                "--raw-field",
                "-f",
            ]);
            switches.extend([
                "--log",
                "--log-failed",
                "--exit-status",
                "--failed",
                "--yaml",
                "--all",
            ]);
        }
        ("secret", "list" | "set") | ("variable", "list" | "set" | "get") => {
            format = op != "set";
            read_stdin = op == "set";
            permissions.insert(
                if family == "secret" {
                    "secrets"
                } else {
                    "actions_variables"
                },
                if format { "read" } else { "write" },
            );
        }
        _ => bail!("command denied"),
    }
    if format {
        values.extend(["--json", "--jq", "-q", "--template", "-t"]);
    }
    if body_file {
        values.extend(["--body", "-b", "--body-file", "-F"]);
    }
    if !is_api {
        values.extend(["--repo", "-R"]);
    }
    let mut selectors = vec![];
    let mut pos = vec![];
    let mut head = false;
    let mut input = None;
    let mut method = None;
    let mut fields = false;
    let mut i = if is_api { 1 } else { 2 };
    while i < args.len() {
        let word = args[i].as_str();
        if !word.starts_with('-') {
            pos.push(word);
            i += 1;
            continue;
        }
        if switches.contains(&word) {
            i += 1;
            continue;
        }
        let (flag, v) = if let Some((f, v)) = word.split_once('=') {
            ensure!(f.starts_with("--"), "ambiguous short flag");
            (f, v)
        } else {
            i += 1;
            (word, args.get(i).context("missing flag value")?.as_str())
        };
        ensure!(values.contains(&flag), "unsupported flag");
        match flag {
            "-R" | "--repo" => {
                ensure!(selectors.is_empty(), "duplicate repo");
                selectors.push(repo(v)?);
            }
            "--head" | "-H" => head = !v.is_empty(),
            "--body-file" | "--input" | "-F" if body_file || flag == "--input" => {
                ensure!(input.is_none() && !v.is_empty(), "duplicate input");
                input = Some((i, v.into()));
                fields = true;
            }
            "--method" | "-X" => ensure!(method.replace(v).is_none(), "ambiguous method"),
            "-F" | "--field" | "-f" | "--raw-field" if is_api => {
                ensure!(
                    !v.contains("=@") && v.contains('='),
                    "use --input for files"
                );
                fields = true;
            }
            _ => {}
        }
        i += 1;
    }
    ensure!(pos.len() <= max_pos, "unexpected positional argument");
    if is_api {
        let m = method.unwrap_or(if fields { "POST" } else { "GET" });
        let (r, p) = api(pos.first().context("missing API path")?, m)?;
        if m != "GET" {
            let resource = if p.contains_key("workflows") {
                "workflows"
            } else {
                p.keys().next().context("missing API permission")?
            };
            command = format!("gh.api.write.{resource}");
        } else {
            // The deployed EKS read switch covers only these resources.
            let route = pos[0]
                .trim_start_matches('/')
                .split('?')
                .next()
                .unwrap()
                .split('/')
                .skip(3)
                .collect::<Vec<_>>();
            if !matches!(
                route.as_slice(),
                [] | ["pulls" | "commits" | "branches"] | ["pulls", _]
            ) {
                command = "gh.api.extended".into();
            }
        }
        selectors.push(r);
        permissions = p;
    } else if let Some(id) = pos.first() {
        if family == "repo" {
            selectors.push(repo(id)?);
        } else if let Some(url) = id.strip_prefix("https://github.com/") {
            let (r, n) = url
                .rsplit_once(if family == "pr" { "/pull/" } else { "/issues/" })
                .context("bad URL")?;
            ensure!(n.parse::<u64>().is_ok_and(|n| n > 0), "bad URL");
            selectors.push(repo(r)?);
        } else {
            ensure!(!id.contains("://") && !id.contains('\\'), "foreign host");
        }
    }
    if command == "gh.pr.create" {
        ensure!(head, "push first and specify --head");
    }
    if read_stdin {
        ensure!(
            pos.len() == 1 && atom(pos[0]),
            "stdin setting requires a name"
        );
        input = Some((usize::MAX, "-".into()));
    }
    let repo = if let Some(first) = selectors.first() {
        ensure!(selectors.iter().all(|s| s == first), "conflicting repos");
        first.clone()
    } else {
        repo(origin)?
    };
    Ok(Plan {
        repo,
        command,
        permissions,
        input,
    })
}
