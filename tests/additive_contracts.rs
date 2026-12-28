//! Additive contract tests for `atto-studio-sandbox` (public API only).

use atto_studio_sandbox::{
    Approval, AuditLog, CancelToken, Decision, NetPolicy, PathRoot, ProgramRule, ResourceLimits,
    SandboxError, SandboxPolicy,
};
use std::path::{Path, PathBuf};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "atto-sandbox-additive-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir.canonicalize().expect("canonical")
}

#[test]
fn approval_consumes_only_the_reviewed_edit() {
    let approval = Approval::reviewed(1, 2, "let x = 1;".to_string());
    assert!(!approval.clone().consume(1, 2, "let x = 2;"));
    assert!(!approval.clone().consume(1, 3, "let x = 1;"));
    assert!(approval.consume(1, 2, "let x = 1;"));
}

#[test]
fn cancel_token_is_sticky() {
    let token = CancelToken::new();
    assert!(!token.is_cancelled());
    token.cancel();
    token.cancel();
    assert!(token.is_cancelled());
}

#[test]
fn deny_all_policy_denies_reads_and_network() {
    let dir = temp_dir("deny");
    std::fs::write(dir.join("file.txt"), b"data").expect("write");
    let policy = SandboxPolicy::deny_all();
    assert!(matches!(
        policy.read_file(Path::new("file.txt")),
        Err(SandboxError::OutsideRoot)
    ));
    assert!(matches!(
        policy.authorize_host("example.com"),
        Err(SandboxError::NetworkDenied)
    ));
}

#[cfg(unix)]
#[test]
fn allowed_root_reads_and_rejects_traversal() {
    let dir = temp_dir("read");
    std::fs::write(dir.join("file.txt"), b"hello").expect("write");
    let policy = SandboxPolicy::deny_all().allow_read(PathRoot::new(&dir).expect("root"));
    assert_eq!(
        policy.read_file(Path::new("file.txt")).expect("read"),
        b"hello"
    );
    assert!(policy.read_file(Path::new("../file.txt")).is_err());
    assert!(policy.read_file(Path::new("/etc/passwd")).is_err());
    assert!(policy.read_file(Path::new("missing.txt")).is_err());
}

#[test]
fn write_root_round_trips_and_limits_validate() {
    let dir = temp_dir("write");
    let policy = SandboxPolicy::deny_all().allow_write(PathRoot::new(&dir).expect("root"));
    policy
        .write_file(Path::new("out.txt"), b"written")
        .expect("write");
    assert_eq!(
        std::fs::read(dir.join("out.txt")).expect("read"),
        b"written"
    );
    assert!(policy.write_file(Path::new("../escape.txt"), b"x").is_err());
    assert!(SandboxPolicy::deny_all()
        .with_limits(ResourceLimits {
            max_output_bytes: 0,
            ..ResourceLimits::default()
        })
        .is_err());
    assert!(SandboxPolicy::deny_all()
        .with_net(NetPolicy::AllowHosts {
            hosts: vec!["bad host".to_string()],
        })
        .is_err());
}

#[test]
fn program_rules_and_net_policy_are_explicit() {
    assert!(ProgramRule::new("relative").is_err());
    #[cfg(windows)]
    assert!(ProgramRule::new(r"C:\Windows\System32\cmd.exe").is_ok());
    #[cfg(not(windows))]
    assert!(ProgramRule::new("/usr/bin/true").is_ok());
    let policy = SandboxPolicy::deny_all()
        .with_net(NetPolicy::AllowHosts {
            hosts: vec!["example.com".to_string()],
        })
        .expect("net");
    policy
        .authorize_host("EXAMPLE.com")
        .expect("case-insensitive");
    assert!(policy.authorize_host("other.example").is_err());
}

#[test]
fn audit_log_sequences_and_sanitizes() {
    let dir = temp_dir("audit");
    let log = AuditLog::new(dir.join("audit.jsonl"));
    let first = log.record("read", Decision::Allowed, "ok").expect("record");
    let second = log
        .record("write", Decision::Denied, "bad\ncontrol\x01detail")
        .expect("record");
    assert_eq!(first.seq, 1);
    assert_eq!(second.seq, 2);
    assert!(!second.detail.contains('\n'));
    assert!(!second.detail.contains('\x01'));
    let lines: Vec<String> = std::fs::read_to_string(dir.join("audit.jsonl"))
        .expect("read log")
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(lines.len(), 2);
}
