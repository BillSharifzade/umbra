use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::{Entry, Storage};
use crate::error::{Error, Result};

/// What a [`FaultStorage`] does.
pub enum FaultPlan {
    /// Pass everything through and only count operations.
    Count,
    /// Simulate a crash at operation number `op` (counting from 1). Every
    /// operation from then on fails, as if the process had died. With
    /// `after`, operation `op` takes effect first and only its result is lost.
    Crash { op: u64, after: bool },
    /// Run `hook` just before operation number `op`, once. The hook runs
    /// code "concurrently" with the operation under test, for example a
    /// second `save` against the same underlying storage.
    Hook {
        op: u64,
        hook: Box<dyn FnOnce() + Send>,
    },
}

impl fmt::Debug for FaultPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Count => f.write_str("Count"),
            Self::Crash { op, after } => write!(f, "Crash {{ op: {op}, after: {after} }}"),
            Self::Hook { op, .. } => write!(f, "Hook {{ op: {op} }}"),
        }
    }
}

/// Wraps a storage and injects faults at a chosen operation. Every call,
/// reads included, counts as one operation.
#[derive(Debug, Clone)]
pub struct FaultStorage {
    inner: Arc<dyn Storage>,
    ops: Arc<AtomicU64>,
    dead: Arc<AtomicBool>,
    plan: Arc<Mutex<FaultPlan>>,
}

enum Step {
    Run,
    FailBefore,
    RunThenFail,
}

impl FaultStorage {
    pub fn new(inner: Arc<dyn Storage>, plan: FaultPlan) -> Self {
        Self {
            inner,
            ops: Arc::new(AtomicU64::new(0)),
            dead: Arc::new(AtomicBool::new(false)),
            plan: Arc::new(Mutex::new(plan)),
        }
    }

    /// Operations performed so far.
    pub fn ops(&self) -> u64 {
        self.ops.load(Ordering::SeqCst)
    }

    /// Whether the simulated crash has happened.
    pub fn crashed(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    fn step(&self) -> Step {
        if self.dead.load(Ordering::SeqCst) {
            return Step::FailBefore;
        }
        let n = self.ops.fetch_add(1, Ordering::SeqCst) + 1;
        let mut plan = self
            .plan
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*plan {
            FaultPlan::Crash { op, after } if *op == n => {
                self.dead.store(true, Ordering::SeqCst);
                if *after {
                    Step::RunThenFail
                } else {
                    Step::FailBefore
                }
            }
            FaultPlan::Hook { op, .. } if *op == n => {
                if let FaultPlan::Hook { hook, .. } =
                    std::mem::replace(&mut *plan, FaultPlan::Count)
                {
                    drop(plan);
                    hook();
                }
                Step::Run
            }
            _ => Step::Run,
        }
    }

    fn run<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        match self.step() {
            Step::Run => f(),
            Step::FailBefore => Err(Error::Injected),
            Step::RunThenFail => {
                let _ = f();
                Err(Error::Injected)
            }
        }
    }
}

impl Storage for FaultStorage {
    fn get(&self, name: &str) -> Result<Vec<u8>> {
        self.run(|| self.inner.get(name))
    }
    fn get_range(&self, name: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        self.run(|| self.inner.get_range(name, offset, len))
    }
    fn put(&self, name: &str, data: &[u8]) -> Result<()> {
        self.run(|| self.inner.put(name, data))
    }
    fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.run(|| self.inner.rename(from, to))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.run(|| self.inner.delete(name))
    }
    fn list(&self, prefix: &str) -> Result<Vec<Entry>> {
        self.run(|| self.inner.list(prefix))
    }
    fn size(&self, name: &str) -> Result<Option<u64>> {
        self.run(|| self.inner.size(name))
    }
    fn remove_stale_temporaries(&self, cutoff: i64) -> Result<usize> {
        self.run(|| self.inner.remove_stale_temporaries(cutoff))
    }
}
