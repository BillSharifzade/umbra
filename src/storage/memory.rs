use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use super::{Entry, Storage, check_name, check_prefix};
use crate::error::{Error, Result};

/// Objects in a map. Clones share the same contents, so one clone can play
/// "another process" in a test.
#[derive(Debug, Clone, Default)]
pub struct MemoryStorage {
    objects: Arc<Mutex<BTreeMap<String, Arc<Vec<u8>>>>>,
}

impl MemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Arc<Vec<u8>>>> {
        // A panic while holding the lock cannot leave the map half-updated:
        // every critical section is a single map call.
        self.objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// An independent copy of the current contents.
    pub fn deep_clone(&self) -> Self {
        Self {
            objects: Arc::new(Mutex::new(self.lock().clone())),
        }
    }

    /// Every object name and its bytes, for tests that tamper with storage.
    pub fn snapshot(&self) -> BTreeMap<String, Vec<u8>> {
        self.lock()
            .iter()
            .map(|(k, v)| (k.clone(), v.to_vec()))
            .collect()
    }
}

impl Storage for MemoryStorage {
    fn get(&self, name: &str) -> Result<Vec<u8>> {
        check_name(name)?;
        self.lock()
            .get(name)
            .map(|v| v.to_vec())
            .ok_or_else(|| Error::NotFound(name.to_string()))
    }

    fn get_range(&self, name: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        check_name(name)?;
        let obj = self
            .lock()
            .get(name)
            .cloned()
            .ok_or_else(|| Error::NotFound(name.to_string()))?;
        let start = usize::try_from(offset).ok();
        let end = offset
            .checked_add(len)
            .and_then(|e| usize::try_from(e).ok());
        match (start, end) {
            (Some(s), Some(e)) if e <= obj.len() => Ok(obj.get(s..e).unwrap_or_default().to_vec()),
            _ => Err(Error::corrupt(format!("{name}: range outside object"))),
        }
    }

    fn put(&self, name: &str, data: &[u8]) -> Result<()> {
        check_name(name)?;
        self.lock()
            .insert(name.to_string(), Arc::new(data.to_vec()));
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> Result<()> {
        check_name(from)?;
        check_name(to)?;
        let mut g = self.lock();
        let v = g
            .remove(from)
            .ok_or_else(|| Error::NotFound(from.to_string()))?;
        g.insert(to.to_string(), v);
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<()> {
        check_name(name)?;
        self.lock().remove(name);
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<Entry>> {
        check_prefix(prefix)?;
        Ok(self
            .lock()
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| Entry {
                name: k.clone(),
                size: v.len() as u64,
            })
            .collect())
    }

    fn size(&self, name: &str) -> Result<Option<u64>> {
        check_name(name)?;
        Ok(self.lock().get(name).map(|v| v.len() as u64))
    }
}
