//! The one error type used across the crate.

use std::fmt;
use std::io;

/// Everything that can go wrong. No variant is ever produced by a panic.
#[derive(Debug)]
pub enum Error {
    /// An operating-system or backend failure, with what was being attempted.
    Io { context: String, source: io::Error },
    /// A named object does not exist.
    NotFound(String),
    /// An object failed authentication or does not parse. The repository (or
    /// the storage under it) has been damaged or tampered with.
    Corrupt(String),
    /// The passphrase did not unlock the repository key.
    WrongPassphrase,
    /// A configured or declared limit was exceeded (size, depth, count).
    Limit(String),
    /// The repository changed underneath an operation in a way that makes it
    /// unsafe to continue. Nothing was committed; run the command again.
    Conflict(String),
    /// Bad input from the caller.
    Usage(String),
    /// Raised by the fault-injection storage wrapper.
    Injected,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn corrupt(msg: impl Into<String>) -> Self {
        Self::Corrupt(msg.into())
    }

    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// True for the failure classes that mean "the stored bytes are not what
    /// was written", as opposed to environmental failures.
    pub fn is_integrity(&self) -> bool {
        matches!(
            self,
            Self::Corrupt(_) | Self::NotFound(_) | Self::WrongPassphrase
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::NotFound(name) => write!(f, "object not found: {name}"),
            Self::Corrupt(msg) => write!(f, "corrupt or tampered data: {msg}"),
            Self::WrongPassphrase => {
                f.write_str("wrong passphrase, or the repository config is damaged")
            }
            Self::Limit(msg) => write!(f, "limit exceeded: {msg}"),
            Self::Conflict(msg) => write!(f, "repository changed during the operation: {msg}"),
            Self::Usage(msg) => f.write_str(msg),
            Self::Injected => f.write_str("injected storage fault"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Attach context to an `io::Result`.
pub(crate) trait IoContext<T> {
    fn ctx(self, what: impl FnOnce() -> String) -> Result<T>;
}

impl<T> IoContext<T> for io::Result<T> {
    fn ctx(self, what: impl FnOnce() -> String) -> Result<T> {
        self.map_err(|e| Error::io(what(), e))
    }
}
