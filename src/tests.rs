use super::*;
use policy::{Permissions, Plan};
use wire::{Operation, Request};
fn gh(s: &str) -> Result<Plan> {
    policy::plan(&Operation::Gh {
        args: s.split_whitespace().map(str::to_string).collect(),
        origin: "git@github.com:demo/project.git".into(),
    })
}
fn git(route: &str, version: &str, workflows: bool) -> Result<Plan> {
    policy::plan(&Operation::Git {
        repo: "demo/project".into(),
        route: route.into(),
        version: version.into(),
        workflows,
    })
}
#[test]
fn git_routes() {
    for version in ["", "version=1", "version=2"] {
        assert_eq!(
            git("info/refs?service=git-upload-pack", version, false)
                .unwrap()
                .permissions,
            Permissions::from([("contents", "read")])
        );
        assert_eq!(
            git("git-receive-pack", version, false).unwrap().permissions,
            Permissions::from([("contents", "write")])
        );
        assert_eq!(
            git("git-receive-pack", version, true).unwrap().command,
            "git.push.workflows"
        );
    }
    assert!(git("git-upload-pack", "", true).is_err());
    assert!(git("git-upload-pack", "version=2\r\nX:1", false).is_err());
    assert!(git("info/refs?service=git-upload-pack#x", "", false).is_err());
}
#[test]
fn git_gzip() {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
    let raw = b"git pack\0\xff".repeat(4096);
    e.write_all(&raw).unwrap();
    let data = e.finish().unwrap();
    assert_eq!(git::decode("gzip", data.clone(), raw.len()).unwrap(), raw);
    assert!(git::decode("gzip", data, raw.len() - 1).is_err());
    assert!(git::decode("gzip", vec![1, 2], 128).is_err());
}
#[test]
fn canonical_remotes() {
    for url in [
        "git@github.com:Demo/Project.git",
        "https://github.com/demo/project.git/",
        "ssh://git@github.com/demo/project",
        "demo/project",
    ] {
        assert_eq!(policy::repo(url).unwrap(), "demo/project");
    }
    for url in [
        "demo/..",
        "demo/.",
        "demo/project/extra",
        "https://example.org/demo/project",
        "demo/project%2f",
        "demo/project?ref=main",
    ] {
        assert!(policy::repo(url).is_err());
    }
}
#[test]
fn operation_permissions() {
    assert_eq!(
        gh("api repos/demo/project").unwrap().permissions,
        Permissions::from([("metadata", "read")])
    );
    assert_eq!(
        gh("api repos/demo/project/pulls/7").unwrap().permissions,
        Permissions::from([("pull_requests", "read")])
    );
    assert_eq!(
        gh("api repos/demo/project/issues").unwrap().command,
        "gh.api.extended"
    );
    assert_eq!(
        gh("api repos/demo/project/pulls -f title=foo")
            .unwrap()
            .command,
        "gh.api.write.pull_requests"
    );
    assert_eq!(
        gh("api repos/demo/project/contents/.github/workflows/demo.yml -X PUT --input -")
            .unwrap()
            .permissions["workflows"],
        "write"
    );
    assert_eq!(
        gh("pr checks 9 --watch").unwrap().permissions["checks"],
        "read"
    );
    assert_eq!(
        gh("secret set DEMO").unwrap().permissions,
        Permissions::from([("secrets", "write")])
    );
    assert_eq!(
        gh("run rerun 7").unwrap().permissions,
        Permissions::from([("actions", "write")])
    );
}
#[test]
fn untrusted_gh_argv() {
    for args in [
        "auth token",
        "auth status --show-token",
        "extension exec anything",
        "pr create --title title",
        "pr view --hostname attacker.test",
        "pr list --web",
        "pr list --repo=a/b -R a/b",
        "pr view https://github.com/a/b/pull/8 -R a/c",
        "pr view https://example.test/a/b/pull/1",
        "api repos/a/b/../c",
        "api repos/a/b/%2e%2e",
        "api repos/a/b -H header",
        "api repos/a/b --verbose",
        "api repos/a/b/pulls -X GET -X POST",
        "api repos/a/b/pulls -F key=@/file",
        "api graphql",
        "secret set demo --body value",
        "pr view -R=a/b",
    ] {
        assert!(gh(args).is_err(), "{args}");
    }
}
#[test]
fn native_selectors_and_input() {
    assert_eq!(
        gh("pr view https://github.com/example/new/pull/42")
            .unwrap()
            .repo,
        "example/new"
    );
    let request = gh("pr create -H arbitrary --base=release/2 -t t --body-file=body.md").unwrap();
    assert_eq!(request.repo, "demo/project");
    assert_eq!(request.input.unwrap().1, "body.md");
    assert_eq!(
        gh("pr comment 4 --edit-last -F -")
            .unwrap()
            .input
            .unwrap()
            .1,
        "-"
    );
}
#[test]
fn strict_frames() {
    let h = Request {
        app: "mare".into(),
        mapping: "test".into(),
        operation: Operation::Probe,
    };
    let mut data = vec![];
    wire::send(&mut data, &h, b"\x00\xff", &[]).unwrap();
    assert_eq!(
        wire::recv::<Request>(&data[..], INPUT).unwrap().1,
        b"\x00\xff"
    );
    assert!(wire::recv::<Request>(&data[..data.len() - 1], INPUT).is_err());
    assert!(wire::recv::<Request>(&[255; 12][..], INPUT).is_err());
    assert!(
        serde_json::from_str::<Operation>(
            r#"{"tool":"gh","args":[],"origin":"","permissions":{"contents":"write"}}"#
        )
        .is_err()
    );
}
#[test]
fn no_recursion() {
    assert!(official(Path::new("git")).is_err());
    assert!(official(&env::current_exe().unwrap()).is_err());
}
#[cfg(not(feature = "lab"))]
#[test]
fn production_network_boundary() {
    for ip in [
        "0.0.0.0",
        "127.0.0.1",
        "10.0.0.1",
        "100.63.255.255",
        "100.128.0.0",
        "::",
        "::1",
    ] {
        assert!(!tail(ip.parse().unwrap()));
    }
    assert!(tail("100.64.1.10".parse().unwrap()));
}

#[test]
fn separate_api_resources() {
    for (path, kind) in [
        ("contents/.GitHub/WORKFLOWS/ci.yml", "workflows"),
        ("contents/test", "contents"),
        ("actions/secrets/NAME", "secrets"),
    ] {
        let plan = gh(&format!("api repos/demo/project/{path} -X PUT --input -")).unwrap();
        assert_eq!(plan.command, format!("gh.api.write.{kind}"));
        assert_eq!(plan.permissions[kind], "write");
    }
}
#[test]
fn private_file_permissions() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir_in(env::current_dir().unwrap().join("target")).unwrap();
    let file = dir.path().join("secret");
    fs::write(&file, "synthetic").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(private_file(&file).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(private_file(&file).is_ok());
    let link = dir.path().join("link");
    symlink(&file, &link).unwrap();
    assert!(private_file(&link).is_err());
    assert!(private_file(Path::new("relative")).is_err());
}

#[test]
fn group_probe_rejects_old_protocol_and_alias_target() {
    let old = br#"{"app":"mare","mapping":"test","operation":{"tool":"probe"}}"#;
    assert!(serde_json::from_slice::<wire::Request>(old).is_err());
    let old = br#"{"cluster":"demo","region":"local","account":"123456789012","url":"http://127.0.0.1","ca":"","namespace":"lab","aliases":["mare"]}"#;
    assert!(serde_json::from_slice::<lease::Target>(old).is_err());
}
