//! Secure tool execution for [Atto Studio](https://github.com/atto-studio).
//!
//! Capability policy is deny-by-default. Paths are canonicalized and symlink
//! escapes are rejected before access; subprocesses are argv-only, allowlisted,
//! bounded in time and output, and every decision is audited.
//!
//! The logical network gate is implemented here. OS-level network interception
//! and syscall-level child-process confinement are **not** implemented and are
//! recorded as NOT_EXECUTED in the README.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Maximum captured stdout/stderr per stream.
pub const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
/// Maximum command arguments.
pub const MAX_ARGS: usize = 256;
/// Maximum bytes in one argument.
pub const MAX_ARG_BYTES: usize = 4_096;
/// Maximum wall-clock milliseconds.
pub const MAX_WALL_MS: u64 = 600_000;

/// Host-supplied permission for one in-memory edit retained from the earlier
/// prototype contract. This binds an approval to exact document, revision and
/// replacement text; it is not OS isolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    document: u64,
    revision: u64,
    text: String,
}

impl Approval {
    /// Create a single-use approval reviewed by the trusted host.
    #[must_use]
    pub fn reviewed(document: u64, revision: u64, text: String) -> Self {
        Self {
            document,
            revision,
            text,
        }
    }

    /// Consume the approval, returning true only for the reviewed edit.
    #[must_use]
    pub fn consume(self, document: u64, revision: u64, text: &str) -> bool {
        self.document == document && self.revision == revision && self.text == text
    }
}

/// Cancellation token shared with running tools.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    /// Create a token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Whether cancellation was requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// Structured sandbox errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    /// Policy value is invalid.
    InvalidPolicy,
    /// Path is absolute or contains traversal.
    PathEscape,
    /// Path resolves outside an allowed root.
    OutsideRoot,
    /// Path component is a symlink where one is forbidden.
    SymlinkDenied,
    /// Path does not exist.
    NotFound,
    /// File exceeds the read bound.
    FileTooLarge,
    /// Program is not allowlisted.
    ProgramDenied,
    /// Argument count or size is invalid.
    InvalidArguments,
    /// Output exceeded the limit; the child was killed.
    OutputLimitExceeded,
    /// Wall-clock limit exceeded; the child was killed.
    Timeout,
    /// Cancellation was observed; the child was killed.
    Cancelled,
    /// Process spawn or wait failed.
    ProcessFailed,
    /// Network host is not allowed.
    NetworkDenied,
    /// This platform does not support the required isolation primitive.
    UnsupportedPlatform,
    /// Audit log I/O failed.
    AuditIo,
}

impl SandboxError {
    /// Stable snake_case code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy => "invalid_policy",
            Self::PathEscape => "path_escape",
            Self::OutsideRoot => "outside_root",
            Self::SymlinkDenied => "symlink_denied",
            Self::NotFound => "not_found",
            Self::FileTooLarge => "file_too_large",
            Self::ProgramDenied => "program_denied",
            Self::InvalidArguments => "invalid_arguments",
            Self::OutputLimitExceeded => "output_limit_exceeded",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::ProcessFailed => "process_failed",
            Self::NetworkDenied => "network_denied",
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::AuditIo => "audit_io",
        }
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPolicy => "invalid sandbox policy",
            Self::PathEscape => "path escape rejected",
            Self::OutsideRoot => "path outside allowed root",
            Self::SymlinkDenied => "symlink access denied",
            Self::NotFound => "path not found",
            Self::FileTooLarge => "file too large",
            Self::ProgramDenied => "program not allowlisted",
            Self::InvalidArguments => "invalid command arguments",
            Self::OutputLimitExceeded => "output limit exceeded",
            Self::Timeout => "command timed out",
            Self::Cancelled => "command cancelled",
            Self::ProcessFailed => "process failed",
            Self::NetworkDenied => "network access denied",
            Self::UnsupportedPlatform => "isolation unsupported on this platform",
            Self::AuditIo => "audit log error",
        })
    }
}

impl std::error::Error for SandboxError {}

/// Canonicalized directory root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRoot {
    canonical: PathBuf,
}

impl PathRoot {
    /// Canonicalize an existing directory.
    pub fn new(path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(SandboxError::InvalidPolicy);
        }
        let canonical = path.canonicalize().map_err(|_| SandboxError::NotFound)?;
        if !canonical.is_dir() {
            return Err(SandboxError::InvalidPolicy);
        }
        Ok(Self { canonical })
    }

    /// Canonical root path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.canonical
    }

    fn resolve(&self, relative: &Path, must_exist: bool) -> Result<PathBuf, SandboxError> {
        if relative.is_absolute() || relative.as_os_str().is_empty() {
            return Err(SandboxError::PathEscape);
        }
        for component in relative.components() {
            match component {
                Component::Normal(_) | Component::CurDir => {}
                _ => return Err(SandboxError::PathEscape),
            }
        }
        let candidate = self.canonical.join(relative);
        if candidate.exists() {
            let canonical = candidate
                .canonicalize()
                .map_err(|_| SandboxError::NotFound)?;
            if !canonical.starts_with(&self.canonical) {
                return Err(SandboxError::OutsideRoot);
            }
            if let Ok(metadata) = std::fs::symlink_metadata(&candidate) {
                if metadata.file_type().is_symlink() {
                    return Err(SandboxError::SymlinkDenied);
                }
            }
            return Ok(canonical);
        }
        if must_exist {
            return Err(SandboxError::NotFound);
        }
        let parent = candidate.parent().ok_or(SandboxError::PathEscape)?;
        let parent = parent.canonicalize().map_err(|_| SandboxError::NotFound)?;
        if !parent.starts_with(&self.canonical) {
            return Err(SandboxError::OutsideRoot);
        }
        let name = candidate.file_name().ok_or(SandboxError::PathEscape)?;
        Ok(parent.join(name))
    }
}

/// Network policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "policy", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetPolicy {
    /// Deny all network access.
    #[default]
    Deny,
    /// Allow exact hosts.
    AllowHosts {
        /// Host names.
        hosts: Vec<String>,
    },
}

/// Resource limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// Maximum bytes captured per stream.
    pub max_output_bytes: usize,
    /// Maximum wall-clock milliseconds.
    pub max_wall_ms: u64,
    /// Maximum argument count.
    pub max_args: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_output_bytes: 1_048_576,
            max_wall_ms: 30_000,
            max_args: 64,
        }
    }
}

impl ResourceLimits {
    fn validate(&self) -> Result<(), SandboxError> {
        if self.max_output_bytes == 0
            || self.max_output_bytes > MAX_OUTPUT_BYTES
            || self.max_wall_ms == 0
            || self.max_wall_ms > MAX_WALL_MS
            || self.max_args == 0
            || self.max_args > MAX_ARGS
        {
            return Err(SandboxError::InvalidPolicy);
        }
        Ok(())
    }
}

/// An allowlisted executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramRule {
    program: PathBuf,
}

impl ProgramRule {
    /// Allow an executable by absolute path.
    pub fn new(path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(SandboxError::InvalidPolicy);
        }
        Ok(Self {
            program: path.to_path_buf(),
        })
    }

    /// Configured path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.program
    }
}

/// Deny-by-default sandbox policy.
#[derive(Debug, Clone)]
pub struct SandboxPolicy {
    read_roots: Vec<PathRoot>,
    write_roots: Vec<PathRoot>,
    exec_allow: Vec<ProgramRule>,
    net: NetPolicy,
    limits: ResourceLimits,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self::deny_all()
    }
}

impl SandboxPolicy {
    /// Deny all filesystem, process and network access.
    #[must_use]
    pub fn deny_all() -> Self {
        Self {
            read_roots: Vec::new(),
            write_roots: Vec::new(),
            exec_allow: Vec::new(),
            net: NetPolicy::Deny,
            limits: ResourceLimits::default(),
        }
    }

    /// Add a readable root.
    pub fn allow_read(mut self, root: PathRoot) -> Self {
        self.read_roots.push(root);
        self
    }

    /// Add a writable root.
    pub fn allow_write(mut self, root: PathRoot) -> Self {
        self.write_roots.push(root);
        self
    }

    /// Add an executable.
    pub fn allow_exec(mut self, rule: ProgramRule) -> Self {
        self.exec_allow.push(rule);
        self
    }

    /// Set the network policy.
    pub fn with_net(mut self, net: NetPolicy) -> Result<Self, SandboxError> {
        if let NetPolicy::AllowHosts { hosts } = &net {
            for host in hosts {
                validate_host(host)?;
            }
        }
        self.net = net;
        Ok(self)
    }

    /// Set limits.
    pub fn with_limits(mut self, limits: ResourceLimits) -> Result<Self, SandboxError> {
        limits.validate()?;
        self.limits = limits;
        Ok(self)
    }

    /// Read a file below an allowed root with a bound.
    pub fn read_file(&self, relative: &Path) -> Result<Vec<u8>, SandboxError> {
        let resolved = self.resolve_read(relative)?;
        let metadata = std::fs::metadata(&resolved).map_err(|_| SandboxError::NotFound)?;
        if metadata.len() > self.limits.max_output_bytes as u64 {
            return Err(SandboxError::FileTooLarge);
        }
        let mut bytes = Vec::new();
        open_no_follow(&resolved)?
            .take(self.limits.max_output_bytes as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| SandboxError::NotFound)?;
        Ok(bytes)
    }

    /// Resolve a read path against allowed roots.
    pub fn resolve_read(&self, relative: &Path) -> Result<PathBuf, SandboxError> {
        for root in &self.read_roots {
            if let Ok(path) = root.resolve(relative, true) {
                return Ok(path);
            }
        }
        Err(SandboxError::OutsideRoot)
    }

    /// Resolve a write path against allowed roots.
    pub fn resolve_write(&self, relative: &Path) -> Result<PathBuf, SandboxError> {
        for root in &self.write_roots {
            if let Ok(path) = root.resolve(relative, false) {
                return Ok(path);
            }
        }
        Err(SandboxError::OutsideRoot)
    }

    /// Write bytes atomically below a writable root.
    pub fn write_file(&self, relative: &Path, bytes: &[u8]) -> Result<(), SandboxError> {
        if bytes.len() > self.limits.max_output_bytes {
            return Err(SandboxError::FileTooLarge);
        }
        let target = self.resolve_write(relative)?;
        let parent = target.parent().ok_or(SandboxError::OutsideRoot)?;
        let name = target.file_name().ok_or(SandboxError::PathEscape)?;
        let temp = parent.join(format!(
            ".{}.atto-tmp-{}",
            name.to_string_lossy(),
            std::process::id()
        ));
        std::fs::write(&temp, bytes).map_err(|_| SandboxError::ProcessFailed)?;
        std::fs::rename(&temp, &target).map_err(|_| {
            std::fs::remove_file(&temp).ok();
            SandboxError::ProcessFailed
        })
    }

    /// Authorize a network host.
    pub fn authorize_host(&self, host: &str) -> Result<(), SandboxError> {
        validate_host(host)?;
        match &self.net {
            NetPolicy::Deny => Err(SandboxError::NetworkDenied),
            NetPolicy::AllowHosts { hosts } => {
                if hosts
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(host))
                {
                    Ok(())
                } else {
                    Err(SandboxError::NetworkDenied)
                }
            }
        }
    }

    /// Run an allowlisted program with argv-only invocation and resource bounds.
    pub fn run_command(
        &self,
        program: &Path,
        args: &[String],
        cancel: &CancelToken,
    ) -> Result<CommandOutput, SandboxError> {
        if args.len() > self.limits.max_args {
            return Err(SandboxError::InvalidArguments);
        }
        for arg in args {
            if arg.len() > MAX_ARG_BYTES || arg.contains('\0') {
                return Err(SandboxError::InvalidArguments);
            }
        }
        let allowed = self.exec_allow.iter().any(|rule| rule.program == program);
        if !allowed {
            return Err(SandboxError::ProgramDenied);
        }
        if cancel.is_cancelled() {
            return Err(SandboxError::Cancelled);
        }
        let current_dir = self
            .write_roots
            .first()
            .or_else(|| self.read_roots.first())
            .map(PathRoot::as_path)
            .ok_or(SandboxError::InvalidPolicy)?;
        let mut child = Command::new(program)
            .args(args)
            .current_dir(current_dir)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| SandboxError::ProcessFailed)?;
        let output = supervise(&mut child, &self.limits, cancel)?;
        Ok(output)
    }
}

fn validate_host(host: &str) -> Result<(), SandboxError> {
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(SandboxError::InvalidPolicy);
    }
    Ok(())
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> Result<std::fs::File, SandboxError> {
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(target_os = "linux")]
    const O_NOFOLLOW: i32 = 0o400000;
    #[cfg(not(target_os = "linux"))]
    const O_NOFOLLOW: i32 = 0x0100;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|_| SandboxError::SymlinkDenied)
}

#[cfg(not(unix))]
fn open_no_follow(_path: &Path) -> Result<std::fs::File, SandboxError> {
    Err(SandboxError::UnsupportedPlatform)
}

/// Captured command output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Exit code.
    pub code: Option<i32>,
    /// Captured stdout.
    pub stdout: Vec<u8>,
    /// Captured stderr.
    pub stderr: Vec<u8>,
}

struct SharedBuffer {
    bytes: Arc<std::sync::Mutex<Vec<u8>>>,
    total: Arc<AtomicUsize>,
    exceeded: Arc<AtomicBool>,
    limit: usize,
}

fn reader_thread(
    mut reader: impl Read + Send + 'static,
    shared: SharedBuffer,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    let total = shared.total.fetch_add(read, Ordering::SeqCst) + read;
                    if total > shared.limit {
                        shared.exceeded.store(true, Ordering::SeqCst);
                        break;
                    }
                    if let Ok(mut buffer) = shared.bytes.lock() {
                        buffer.extend_from_slice(&chunk[..read]);
                    }
                }
            }
        }
    })
}

fn supervise(
    child: &mut Child,
    limits: &ResourceLimits,
    cancel: &CancelToken,
) -> Result<CommandOutput, SandboxError> {
    let stdout = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stderr = Arc::new(std::sync::Mutex::new(Vec::new()));
    let total = Arc::new(AtomicUsize::new(0));
    let exceeded = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    if let Some(reader) = child.stdout.take() {
        handles.push(reader_thread(
            reader,
            SharedBuffer {
                bytes: stdout.clone(),
                total: total.clone(),
                exceeded: exceeded.clone(),
                limit: limits.max_output_bytes,
            },
        ));
    }
    if let Some(reader) = child.stderr.take() {
        handles.push(reader_thread(
            reader,
            SharedBuffer {
                bytes: stderr.clone(),
                total: total.clone(),
                exceeded: exceeded.clone(),
                limit: limits.max_output_bytes,
            },
        ));
    }
    let deadline = Instant::now() + Duration::from_millis(limits.max_wall_ms);
    let mut killed: Option<SandboxError> = None;
    loop {
        if cancel.is_cancelled() {
            killed = Some(SandboxError::Cancelled);
            break;
        }
        if exceeded.load(Ordering::SeqCst) {
            killed = Some(SandboxError::OutputLimitExceeded);
            break;
        }
        if Instant::now() >= deadline {
            killed = Some(SandboxError::Timeout);
            break;
        }
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => {
                killed = Some(SandboxError::ProcessFailed);
                break;
            }
        }
    }
    if let Some(error) = killed {
        let _ = child.kill();
        let _ = child.wait();
        for handle in handles {
            let _ = handle.join();
        }
        return Err(error);
    }
    for handle in handles {
        let _ = handle.join();
    }
    let status = child.wait().map_err(|_| SandboxError::ProcessFailed)?;
    Ok(CommandOutput {
        code: status.code(),
        stdout: stdout.lock().map(|b| b.clone()).unwrap_or_default(),
        stderr: stderr.lock().map(|b| b.clone()).unwrap_or_default(),
    })
}

/// Audit decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Action allowed.
    Allowed,
    /// Action denied.
    Denied,
}

/// One audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    /// Monotonic sequence.
    pub seq: u64,
    /// Action kind (sanitized, bounded).
    pub action: String,
    /// Decision.
    pub decision: Decision,
    /// Sanitized detail (no file contents or secrets).
    pub detail: String,
}

/// Append-only JSONL audit log.
#[derive(Debug)]
pub struct AuditLog {
    path: PathBuf,
    seq: AtomicU64,
}

impl AuditLog {
    /// Create a log at `path`, starting at sequence 1.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            seq: AtomicU64::new(1),
        }
    }

    /// Record an action. Detail is truncated and control characters removed.
    pub fn record(
        &self,
        action: &str,
        decision: Decision,
        detail: &str,
    ) -> Result<AuditEvent, SandboxError> {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let event = AuditEvent {
            seq,
            action: sanitize(action, 64),
            decision,
            detail: sanitize(detail, 256),
        };
        let line = serde_json::to_vec(&event).map_err(|_| SandboxError::AuditIo)?;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|_| SandboxError::AuditIo)?;
        file.write_all(&line).map_err(|_| SandboxError::AuditIo)?;
        file.write_all(b"\n").map_err(|_| SandboxError::AuditIo)?;
        file.sync_data().map_err(|_| SandboxError::AuditIo)?;
        Ok(event)
    }
}

fn sanitize(value: &str, max: usize) -> String {
    let filtered: String = value
        .chars()
        .filter(|c| !c.is_control() && *c != '\n' && *c != '\r')
        .collect();
    if filtered.len() <= max {
        return filtered;
    }
    let mut end = max;
    while end > 0 && !filtered.is_char_boundary(end) {
        end -= 1;
    }
    filtered[..end].to_string()
}
