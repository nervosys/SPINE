//! Durable backing for the replica records of the mesh name service.
//!
//! [`crate::naming::NameService`] holds, beside its succession log book, the
//! records other nodes announced to it and a tombstone (revocation) among them.
//! Before this module they lived in memory only: a restart forgot them, and with
//! them every tombstone, so the names they revoked could be admitted again by
//! anyone replaying the older record while it lived (at most 7 days; spec 02,
//! 3.7 and 10.10 decision 54).
//!
//! `spine-mesh` has no storage dependency, so the backend is a small trait the
//! embedding daemon implements (`spine-core` does, over its `StorageBackend`),
//! as for [`crate::logbook_store::LogBookStore`]. Nothing read from it is
//! trusted: [`crate::naming::NameService::restore_replicas`] judges every row
//! as it would an announcement. The node's own published records are kept by
//! the local resolver (`spine-name-publishers-v1`) and are not written here.
//!
//! This is local durability only. No remote node acknowledges storing a record
//! (`ReplicationReport::is_durable` stays false): a row here says that this
//! node will still hold what it accepted after a restart, not that any replica
//! holds a publisher's record.

use spine_name::{NameKey, NameRecord};

/// A storage failure, as text: the service does not act on its kind.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ReplicaStoreError(pub String);

/// What a [`ReplicaStore`] holds, as read at start-up. Nothing here is trusted.
#[derive(Debug, Default)]
pub struct ReplicaRows {
    /// The decoded records, each from a row whose key is the record's routing
    /// key.
    pub records: Vec<NameRecord>,
    /// Rows the implementation could not decode (a value that is not the JSON
    /// of a record, or a key that is not the record's routing key). They are
    /// counted as dropped by the service. An implementation that knows the raw
    /// key of such a row deletes it as it loads, so the next start does not
    /// count it again.
    pub unreadable: usize,
    /// How many of the `unreadable` rows the implementation tried to delete and
    /// could not. The service counts them in its failure counter.
    pub delete_failures: usize,
}

/// A durable home for the replica records of one [`crate::naming::NameService`].
///
/// Calls are synchronous and are made with the service locked, as the log
/// book's are: an implementation must not block for long or call back into the
/// service. A write that fails returns the error; the service then keeps the
/// record in memory only and counts the failure, it does not refuse the record.
pub trait ReplicaStore: Send + Sync + std::fmt::Debug {
    /// Every stored row.
    fn load(&self) -> Result<ReplicaRows, ReplicaStoreError>;
    /// Store `record` under its routing key, replacing any earlier row.
    fn save(&self, record: &NameRecord) -> Result<(), ReplicaStoreError>;
    /// Delete the row of `key`, if any.
    fn remove(&self, key: &NameKey) -> Result<(), ReplicaStoreError>;
}

/// An in-memory store, with a switch that makes every write fail, for tests.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct MemoryReplicaStore {
    pub(crate) rows: std::sync::Mutex<std::collections::HashMap<[u8; 32], NameRecord>>,
    /// Extra undecodable rows reported by `load`, which deletes them as a real
    /// store does: a second `load` reports none, unless writes are failing.
    pub(crate) unreadable: std::sync::atomic::AtomicUsize,
    /// While set, `save` and `remove` fail.
    pub(crate) failing: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl MemoryReplicaStore {
    pub(crate) fn fail_writes(&self, on: bool) {
        self.failing.store(on, std::sync::atomic::Ordering::SeqCst);
    }

    fn check(&self) -> Result<(), ReplicaStoreError> {
        if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
            Err(ReplicaStoreError("disk full".into()))
        } else {
            Ok(())
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.rows.lock().unwrap().len()
    }
}

#[cfg(test)]
impl ReplicaStore for MemoryReplicaStore {
    fn load(&self) -> Result<ReplicaRows, ReplicaStoreError> {
        let unreadable = self.unreadable.load(std::sync::atomic::Ordering::SeqCst);
        let delete_failures = if self.check().is_err() {
            unreadable
        } else {
            self.unreadable
                .store(0, std::sync::atomic::Ordering::SeqCst);
            0
        };
        Ok(ReplicaRows {
            records: self.rows.lock().unwrap().values().cloned().collect(),
            unreadable,
            delete_failures,
        })
    }

    fn save(&self, record: &NameRecord) -> Result<(), ReplicaStoreError> {
        self.check()?;
        self.rows
            .lock()
            .unwrap()
            .insert(*record.name.key().as_bytes(), record.clone());
        Ok(())
    }

    fn remove(&self, key: &NameKey) -> Result<(), ReplicaStoreError> {
        self.check()?;
        self.rows.lock().unwrap().remove(key.as_bytes());
        Ok(())
    }
}
