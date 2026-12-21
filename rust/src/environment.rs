use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read;

pub(crate) const MAX_READ: usize = 64 * 1024;

/// Where detection reads its signals from. [`SystemEnvironment`] is the real machine;
/// [`FakeEnvironment`] lets you test code that calls [`detect_with`](crate::detect_with).
pub trait Environment {
    /// An environment variable, if set.
    fn getenv(&self, name: &str) -> Option<String>;
    /// Up to 64 KiB of an absolute path's contents, or `None` if unreadable. Never writes.
    fn read_file(&self, path: &str) -> Option<String>;
    /// `gethostname()`, never a DNS lookup.
    fn hostname(&self) -> Option<String>;
    /// Whether a path exists (any type), from its metadata only.
    fn exists(&self, path: &str) -> bool;
    /// Whether a path is an executable regular file.
    fn is_executable(&self, path: &str) -> bool;
    /// Separator of the entries of `PATH`.
    fn path_separator(&self) -> char {
        ':'
    }
    /// Suffixes tried when looking for executables on `PATH` (Windows: `PATHEXT`).
    fn executable_suffixes(&self) -> Vec<String> {
        vec![String::new()]
    }
}

/// The real machine: environment variables, read-only file access and `gethostname()`. It
/// sends no network traffic and writes nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemEnvironment;

impl Environment for SystemEnvironment {
    fn getenv(&self, name: &str) -> Option<String> {
        std::env::var_os(name).map(|v| v.to_string_lossy().into_owned())
    }

    fn read_file(&self, path: &str) -> Option<String> {
        // File::open is read-only (O_RDONLY | O_CLOEXEC).
        let file = std::fs::File::open(path).ok()?;
        let mut buf = Vec::new();
        file.take(MAX_READ as u64).read_to_end(&mut buf).ok()?;
        Some(String::from_utf8_lossy(&buf).into_owned())
    }

    fn hostname(&self) -> Option<String> {
        crate::sys::hostname()
    }

    fn exists(&self, path: &str) -> bool {
        std::fs::metadata(path).is_ok()
    }

    fn is_executable(&self, path: &str) -> bool {
        std::fs::metadata(path).is_ok_and(|m| m.is_file()) && crate::sys::can_execute(path)
    }

    fn path_separator(&self) -> char {
        if cfg!(windows) {
            ';'
        } else {
            ':'
        }
    }

    fn executable_suffixes(&self) -> Vec<String> {
        let mut out = vec![String::new()];
        if cfg!(windows) {
            let exts = self.getenv("PATHEXT").unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".into());
            out.extend(exts.split(';').filter(|e| !e.is_empty()).map(String::from));
        }
        out
    }
}

/// A fully controlled [`Environment`], for tests of code that calls
/// [`detect_with`](crate::detect_with):
///
/// ```
/// use bigtechdetector::{detect_with, FakeEnvironment, Options};
/// let lambda = FakeEnvironment::new().with_env("AWS_LAMBDA_FUNCTION_NAME", "my-fn");
/// let where_ = detect_with(&Options { environment: Some(&lambda), public_cloud: true, ..Default::default() });
/// assert_eq!(where_.company, Some("amazon"));
/// assert!(where_.is_public_cloud);
/// ```
///
/// A path in `files` exists, and counts as an executable file; `PATH` is split on `:`.
#[derive(Debug, Clone, Default)]
pub struct FakeEnvironment {
    /// Environment variables.
    pub env: HashMap<String, String>,
    /// Absolute path -> contents.
    pub files: HashMap<String, String>,
    /// The host name; `None` means `gethostname()` fails.
    pub hostname: Option<String>,
    reads: RefCell<Vec<String>>,
}

impl FakeEnvironment {
    /// An empty environment: nothing set, no files, no host name.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets an environment variable.
    pub fn with_env(mut self, name: &str, value: &str) -> Self {
        self.env.insert(name.into(), value.into());
        self
    }

    /// Adds a file.
    pub fn with_file(mut self, path: &str, contents: &str) -> Self {
        self.files.insert(path.into(), contents.into());
        self
    }

    /// Sets the host name.
    pub fn with_hostname(mut self, hostname: &str) -> Self {
        self.hostname = Some(hostname.into());
        self
    }

    /// Every path `read_file` was asked for, in order.
    pub fn reads(&self) -> Vec<String> {
        self.reads.borrow().clone()
    }
}

impl Environment for FakeEnvironment {
    fn getenv(&self, name: &str) -> Option<String> {
        self.env.get(name).cloned()
    }

    fn read_file(&self, path: &str) -> Option<String> {
        self.reads.borrow_mut().push(path.into());
        self.files.get(path).map(|v| {
            let mut end = v.len().min(MAX_READ);
            while !v.is_char_boundary(end) {
                end -= 1;
            }
            v[..end].to_string()
        })
    }

    fn hostname(&self) -> Option<String> {
        self.hostname.clone()
    }

    fn exists(&self, path: &str) -> bool {
        self.files.contains_key(path)
    }

    fn is_executable(&self, path: &str) -> bool {
        self.files.contains_key(path)
    }
}
