//! Only replace the HTTPS transport. The original Git controls the worktree,
//! config, refs, negotiation, pack contents, hooks and porcelain.
use super::*;
use client::Client;
use std::{
    os::unix::{fs::symlink, process::CommandExt},
    thread,
};
use tiny_http::{Header, Method, Request, Response, Server};
use wire::{Operation, Output};

fn command(args: &[String]) -> &str {
    let mut it = args.iter();
    while let Some(s) = it.next() {
        match s.as_str() {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env" => {
                it.next();
            }
            w if !w.starts_with('-') => return w,
            _ => {}
        }
    }
    ""
}
fn clean(c: &mut Command) {
    for (k, _) in env::vars_os() {
        let name = k.to_string_lossy();
        if name.to_lowercase().ends_with("_proxy")
            || name.starts_with("GIT_CONFIG_")
            || name.starts_with("GIT_TRACE")
            || matches!(
                name.as_ref(),
                "GIT_EXEC_PATH" | "GIT_CURL_VERBOSE" | "GH_TOKEN" | "GITHUB_TOKEN"
            )
        {
            c.env_remove(k);
        }
    }
    c.envs([
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_ASKPASS", "/usr/bin/false"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_NO_LAZY_FETCH", "1"),
        ("PATH", "/usr/bin:/bin"),
    ]);
}
pub fn run(c: &Client, args: Vec<String>) -> Result<i32> {
    let mut git = official(&c.git)?;
    git.args(&args)
        .env_remove("GIT_EXEC_PATH")
        .env("GIT_NO_LAZY_FETCH", "1");
    if !matches!(
        command(&args),
        "clone" | "ls-remote" | "pull" | "push" | "fetch"
    ) {
        return Err(git.env("GIT_ALLOW_PROTOCOL", "").exec().into());
    }
    ensure!(
        env::var("GH_BROKER_APP").is_ok_and(|s| policy::atom(&s)),
        "worker must specify GH_BROKER_APP"
    );
    ensure!(
        c.scratch.is_absolute(),
        "absolute scratch directory required"
    );
    let dir = tempfile::Builder::new()
        .prefix("transport-")
        .tempdir_in(&c.scratch)?;
    symlink(env::current_exe()?, dir.path().join("git-remote-https"))?;
    clean(&mut git);
    // The outer pull performs local merge/rebase and must resolve the same
    // identity and pull preferences as other worktree commands. The inner
    // transport always gets clean(), including an isolated global config.
    if command(&args) == "pull" {
        if let Some(path) = env::var_os("GIT_CONFIG_GLOBAL") {
            git.env("GIT_CONFIG_GLOBAL", path);
        } else {
            git.env_remove("GIT_CONFIG_GLOBAL");
        }
    }
    git.env("GIT_EXEC_PATH", dir.path())
        .env("GIT_ALLOW_PROTOCOL", "https");
    let config = [
        ("url.https://github.com/.insteadOf", "git@github.com:"),
        ("url.https://github.com/.insteadOf", "ssh://git@github.com/"),
        ("credential.helper", ""),
        ("http.proxy", ""),
        ("http.extraHeader", ""),
        ("http.followRedirects", "false"),
        ("fetch.recurseSubmodules", "false"),
        ("push.recurseSubmodules", "no"),
    ];
    git.env("GIT_CONFIG_COUNT", config.len().to_string());
    for (i, (k, v)) in config.iter().enumerate() {
        git.env(format!("GIT_CONFIG_KEY_{i}"), k)
            .env(format!("GIT_CONFIG_VALUE_{i}"), v);
    }
    Ok(exit_status(git.status()?))
}

fn header(r: &Request, key: &'static str) -> Result<String> {
    let mut h = r.headers().iter().filter(|v| v.field.equiv(key));
    let value = h.next().map(|v| v.value.to_string()).unwrap_or_default();
    ensure!(h.next().is_none(), "duplicate Git header");
    Ok(value)
}
fn relay(
    c: &Client,
    r: &mut Request,
    prefix: &str,
    nonce: &str,
    repo: &str,
    sent: &mut bool,
) -> Result<Response<std::io::Cursor<Vec<u8>>>> {
    ensure!(
        header(r, "X-Broker-Session")? == nonce,
        "wrong local session"
    );
    let route = r
        .url()
        .strip_prefix(prefix)
        .context("unexpected local URL")?
        .to_string();
    ensure!(
        matches!(
            (r.method(), route.as_str()),
            (
                Method::Get,
                "info/refs?service=git-upload-pack" | "info/refs?service=git-receive-pack"
            ) | (Method::Post, "git-upload-pack" | "git-receive-pack")
        ),
        "unsupported Git route"
    );
    let version = header(r, "Git-Protocol")?;
    let encoding = header(r, "Content-Encoding")?;
    let body = read_limit(r.as_reader(), INPUT)?;
    if let Some(n) = r.body_length() {
        ensure!(n == body.len(), "short Git body");
    }
    let data = decode(&encoding, body, INPUT)?;
    let workflows = route.ends_with("git-receive-pack")
        && ["ORCA_GH_WORKFLOWS", "MARX_GH_WORKFLOWS"]
            .iter()
            .any(|k| env::var(k).as_deref() == Ok("1"));
    if route == "git-receive-pack" && data != b"0000" {
        ensure!(!*sent, "duplicate receive-pack refused");
        *sent = true;
    }
    let Output(h, out, _) = c.exchange(
        Operation::Git {
            repo: repo.into(),
            route,
            version,
            workflows,
        },
        &data,
    )?;
    ensure!(h.status == 200, "unexpected Git response");
    let mime =
        Header::from_bytes("Content-Type", h.mime).map_err(|_| anyhow::anyhow!("invalid mime"))?;
    Ok(Response::from_data(out).with_header(mime))
}
pub fn decode(encoding: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>> {
    match encoding {
        "" | "identity" => Ok(body),
        "gzip" => read_limit(flate2::read::MultiGzDecoder::new(body.as_slice()), limit),
        _ => bail!("unsupported Git encoding"),
    }
}
pub fn helper(args: Vec<String>) -> Result<i32> {
    let c: Client = config()?;
    let [remote, url] = args.as_slice() else {
        bail!("expected Git HTTPS remote")
    };
    ensure!(
        url.starts_with("https://github.com/") && !remote.starts_with('-'),
        "expected GitHub HTTPS"
    );
    let repo = policy::repo(url)?;
    let server =
        Server::http("127.0.0.1:0").map_err(|_| anyhow::anyhow!("local transport unavailable"))?;
    let nonce = wire::nonce()?;
    let prefix = format!("/{repo}.git/");
    let target = format!(
        "http://{}{}",
        server.server_addr(),
        prefix.trim_end_matches('/')
    );
    let mut inner = official(&c.git)?;
    clean(&mut inner);
    inner
        .env("HOME", "/var/empty")
        .env_remove("XDG_CONFIG_HOME");
    inner
        .env("GIT_ALLOW_PROTOCOL", "http")
        .env(
            "BROKER_SESSION_HEADER",
            format!("X-Broker-Session: {nonce}"),
        )
        .args([
            "-c",
            "credential.helper=",
            "-c",
            "http.proxy=",
            "-c",
            "http.extraHeader=",
            "-c",
            "http.followRedirects=false",
            "-c",
            "http.postBuffer=33554433",
            "-c",
            "http.extraHeader=Connection: close",
            "-c",
            &format!("remote.{remote}.proxy="),
            "--config-env=http.extraHeader=BROKER_SESSION_HEADER",
            "remote-http",
            remote,
            &target,
        ]);
    thread::spawn(move || {
        let mut sent = false;
        for mut r in server.incoming_requests() {
            let response =
                relay(&c, &mut r, &prefix, &nonce, &repo, &mut sent).unwrap_or_else(|e| {
                    eprintln!("gh-broker: {e}");
                    Response::from_data(UNKNOWN.as_bytes()).with_status_code(502)
                });
            let _ = r.respond(response);
        }
    });
    Ok(exit_status(inner.status()?))
}
