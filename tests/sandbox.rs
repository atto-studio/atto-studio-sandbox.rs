//! Tests for the deny-by-default sandbox.

#[cfg(unix)]
use atto_studio_sandbox::CancelToken;
use atto_studio_sandbox::{
    AuditLog, Decision, NetPolicy, PathRoot, ProgramRule, ResourceLimits, SandboxError,
    SandboxPolicy,
};
use std::path::{Path, PathBuf};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "atto-sandbox-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir.canonicalize().expect("canonical")
}

fn root(path: &Path) -> PathRoot {
    PathRoot::new(path).expect("root")
}

#[test]
fn deny_all_denies_everything() {
    let dir = temp_dir("deny-all");
    std::fs::write(dir.join("file.txt"), b"data").expect("write");
    let policy = SandboxPolicy::deny_all();
    assert_eq!(
        policy
            .read_file(Path::new("file.txt"))
            .expect_err("read")
            .code(),
        "outside_root"
    );
    assert_eq!(
        policy
            .write_file(Path::new("file.txt"), b"x")
            .expect_err("write")
            .code(),
        "outside_root"
    );
    assert_eq!(
        policy
            .authorize_host("example.com")
            .expect_err("net")
            .code(),
        "network_denied"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn reads_are_confined_to_the_root() {
    let dir = temp_dir("reads");
    std::fs::create_dir_all(dir.join("src")).expect("mkdir");
    std::fs::write(dir.join("src/main.rs"), b"fn main() {}").expect("write");
    let policy = SandboxPolicy::deny_all().allow_read(root(&dir));
    assert_eq!(
        policy.read_file(Path::new("src/main.rs")).expect("read"),
        b"fn main() {}"
    );
    assert_eq!(
        policy
            .read_file(Path::new("../etc/passwd"))
            .expect_err("traversal")
            .code(),
        "outside_root"
    );
    assert_eq!(
        policy
            .read_file(Path::new("/etc/passwd"))
            .expect_err("absolute")
            .code(),
        "outside_root"
    );
    assert_eq!(
        policy
            .read_file(Path::new("src/missing.rs"))
            .expect_err("missing")
            .code(),
        "outside_root"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn file_size_bound_is_enforced() {
    let dir = temp_dir("size");
    std::fs::write(dir.join("big.bin"), vec![0u8; 256]).expect("write");
    let limits = ResourceLimits {
        max_output_bytes: 64,
        ..ResourceLimits::default()
    };
    let policy = SandboxPolicy::deny_all()
        .allow_read(root(&dir))
        .with_limits(limits)
        .expect("limits");
    assert_eq!(
        policy
            .read_file(Path::new("big.bin"))
            .expect_err("too large")
            .code(),
        "file_too_large"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn symlink_escape_is_denied() {
    let dir = temp_dir("symlink-root");
    let outside = temp_dir("symlink-outside");
    std::fs::write(outside.join("secret.txt"), b"secret").expect("write");
    std::os::unix::fs::symlink(&outside, dir.join("escape")).expect("dir symlink");
    std::os::unix::fs::symlink(outside.join("secret.txt"), dir.join("secret.txt"))
        .expect("file symlink");
    let policy = SandboxPolicy::deny_all().allow_read(root(&dir));
    let dir_escape = policy
        .read_file(Path::new("escape/secret.txt"))
        .expect_err("dir symlink");
    assert!(matches!(
        dir_escape.code(),
        "outside_root" | "symlink_denied"
    ));
    let file_escape = policy
        .read_file(Path::new("secret.txt"))
        .expect_err("file symlink");
    assert!(matches!(
        file_escape.code(),
        "outside_root" | "symlink_denied"
    ));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&outside).ok();
}

#[test]
fn writes_are_confined_and_atomic() {
    let dir = temp_dir("writes");
    std::fs::create_dir_all(dir.join("out")).expect("mkdir");
    let policy = SandboxPolicy::deny_all().allow_write(root(&dir));
    policy
        .write_file(Path::new("out/result.txt"), b"hello")
        .expect("write");
    assert_eq!(
        std::fs::read(dir.join("out/result.txt")).expect("read"),
        b"hello"
    );
    assert!(policy.write_file(Path::new("../escape.txt"), b"x").is_err());
    assert!(!dir.parent().expect("parent").join("escape.txt").exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn write_size_bound_is_enforced() {
    let dir = temp_dir("write-size");
    let limits = ResourceLimits {
        max_output_bytes: 8,
        ..ResourceLimits::default()
    };
    let policy = SandboxPolicy::deny_all()
        .allow_write(root(&dir))
        .with_limits(limits)
        .expect("limits");
    assert_eq!(
        policy
            .write_file(Path::new("big.txt"), &[b'x'; 9])
            .expect_err("too large")
            .code(),
        "file_too_large"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn network_policy_is_exact_host_and_default_deny() {
    let policy = SandboxPolicy::deny_all()
        .with_net(NetPolicy::AllowHosts {
            hosts: vec!["api.example.com".into()],
        })
        .expect("policy");
    assert!(policy.authorize_host("api.example.com").is_ok());
    assert!(policy.authorize_host("API.EXAMPLE.COM").is_ok());
    assert_eq!(
        policy
            .authorize_host("evil.example.com")
            .expect_err("denied")
            .code(),
        "network_denied"
    );
    assert!(policy.authorize_host("api.example.com.evil").is_err());
    assert!(SandboxPolicy::deny_all()
        .with_net(NetPolicy::AllowHosts {
            hosts: vec!["bad host".into()],
        })
        .is_err());
}

#[test]
fn invalid_policy_values_are_rejected() {
    assert!(PathRoot::new("relative/path").is_err());
    assert!(PathRoot::new("/definitely/not/a/real/dir/atto").is_err());
    assert!(SandboxPolicy::deny_all()
        .with_limits(ResourceLimits {
            max_output_bytes: 0,
            ..ResourceLimits::default()
        })
        .is_err());
    assert!(SandboxPolicy::deny_all()
        .with_limits(ResourceLimits {
            max_wall_ms: 0,
            ..ResourceLimits::default()
        })
        .is_err());
    assert!(ProgramRule::new("relative-binary").is_err());
}

#[cfg(unix)]
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write script");
    let mut permissions = std::fs::metadata(&path).expect("metadata").permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).expect("chmod");
    path
}

#[cfg(unix)]
fn exec_policy(dir: &Path, binary: &Path, limits: ResourceLimits) -> SandboxPolicy {
    SandboxPolicy::deny_all()
        .allow_read(root(dir))
        .allow_write(root(dir))
        .allow_exec(ProgramRule::new(binary).expect("rule"))
        .with_limits(limits)
        .expect("limits")
}

#[cfg(unix)]
#[test]
fn non_allowlisted_program_is_denied() {
    let dir = temp_dir("exec-denied");
    let binary = script(&dir, "echo.sh", "echo hi");
    let policy = SandboxPolicy::deny_all()
        .allow_read(root(&dir))
        .allow_write(root(&dir));
    assert_eq!(
        policy
            .run_command(&binary, &[], &CancelToken::new())
            .expect_err("denied")
            .code(),
        "program_denied"
    );
    assert_eq!(
        policy
            .run_command(Path::new("/bin/sh"), &[], &CancelToken::new())
            .expect_err("shell")
            .code(),
        "program_denied"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn allowlisted_program_runs_without_a_shell_and_with_clean_env() {
    let dir = temp_dir("exec-ok");
    let binary = script(&dir, "args.sh", "printf '%s|' \"$@\"");
    let policy = exec_policy(&dir, &binary, ResourceLimits::default());
    let output = policy
        .run_command(
            &binary,
            &[
                "one; rm -rf /".to_string(),
                "$(whoami)".to_string(),
                "`id`".to_string(),
            ],
            &CancelToken::new(),
        )
        .expect("run");
    assert_eq!(output.code, Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "one; rm -rf /|$(whoami)|`id`|"
    );
    assert!(output.stderr.is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn output_limit_kills_the_child() {
    let dir = temp_dir("output-limit");
    let binary = script(&dir, "flood.sh", "i=0; while [ $i -lt 2000 ]; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; i=$((i+1)); done");
    let limits = ResourceLimits {
        max_output_bytes: 1_024,
        ..ResourceLimits::default()
    };
    let policy = exec_policy(&dir, &binary, limits);
    assert_eq!(
        policy
            .run_command(&binary, &[], &CancelToken::new())
            .expect_err("flood")
            .code(),
        "output_limit_exceeded"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn wall_clock_limit_kills_the_child() {
    let dir = temp_dir("timeout");
    let binary = script(&dir, "slow.sh", "sleep 5");
    let limits = ResourceLimits {
        max_wall_ms: 150,
        ..ResourceLimits::default()
    };
    let policy = exec_policy(&dir, &binary, limits);
    assert_eq!(
        policy
            .run_command(&binary, &[], &CancelToken::new())
            .expect_err("timeout")
            .code(),
        "timeout"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn cancellation_kills_the_child() {
    let dir = temp_dir("cancel");
    let binary = script(&dir, "slow.sh", "sleep 5");
    let policy = exec_policy(&dir, &binary, ResourceLimits::default());
    let cancel = CancelToken::new();
    let trigger = cancel.clone();
    let handle = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(150));
        trigger.cancel();
    });
    assert_eq!(
        policy
            .run_command(&binary, &[], &cancel)
            .expect_err("cancel")
            .code(),
        "cancelled"
    );
    handle.join().ok();
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn invalid_arguments_are_rejected_before_spawn() {
    let dir = temp_dir("args");
    let binary = script(&dir, "noop.sh", "exit 0");
    let policy = exec_policy(&dir, &binary, ResourceLimits::default());
    assert_eq!(
        policy
            .run_command(&binary, &["bad\0arg".to_string()], &CancelToken::new())
            .expect_err("nul")
            .code(),
        "invalid_arguments"
    );
    assert_eq!(
        policy
            .run_command(
                &binary,
                &[format!("x{}", "y".repeat(5_000))],
                &CancelToken::new()
            )
            .expect_err("long")
            .code(),
        "invalid_arguments"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn audit_log_is_append_only_and_sanitized() {
    let dir = temp_dir("audit");
    let path = dir.join("audit.jsonl");
    let log = AuditLog::new(&path);
    let first = log
        .record("fs.read", Decision::Allowed, "src/main.rs")
        .expect("record");
    let second = log
        .record(
            "fs.read\n",
            Decision::Denied,
            &format!("bad\npath\u{7}{}", "z".repeat(400)),
        )
        .expect("record");
    assert_eq!(first.seq, 1);
    assert_eq!(second.seq, 2);
    assert!(!second.action.contains('\n'));
    assert!(!second.detail.contains('\n'));
    assert!(second.detail.len() <= 256);
    let text = std::fs::read_to_string(&path).expect("read");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("fs.read"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn error_codes_are_stable() {
    assert_eq!(SandboxError::Timeout.code(), "timeout");
    assert_eq!(SandboxError::PathEscape.code(), "path_escape");
    assert_eq!(SandboxError::SymlinkDenied.code(), "symlink_denied");
    assert_eq!(
        SandboxError::UnsupportedPlatform.code(),
        "unsupported_platform"
    );
}

#[test]
fn prototype_approval_is_bound_to_reviewed_text() {
    let grant = || atto_studio_sandbox::Approval::reviewed(1, 2, "accepted".into());
    assert!(grant().consume(1, 2, "accepted"));
    assert!(!grant().consume(1, 3, "accepted"));
    assert!(!grant().consume(1, 2, "changed"));
    assert!(!grant().consume(2, 2, "accepted"));
}
