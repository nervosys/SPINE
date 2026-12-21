//! # SPINE Storage
//!
//! Persistent storage backends for the SPINE knowledge base and cluster state.
//! Provides a trait-based abstraction over multiple storage engines:
//!
//! - **In-Memory**: Fast ephemeral storage for testing
//! - **SQLite**: Embedded relational storage (default feature)
//! - **RocksDB**: High-performance LSM-tree storage (optional feature)
//!
//! ## Architecture
//!
//! ```text
//! ┌──────────────────────────────────────────┐
//! │           StorageBackend trait            │
//! │  get / put / delete / scan / keys        │
//! │  batch_put / count / clear               │
//! ├──────────┬──────────┬────────────────────┤
//! │ InMemory │  SQLite  │     RocksDB        │
//! │ HashMap  │ rusqlite │ rocksdb crate      │
//! └──────────┴──────────┴────────────────────┘
//! ```

#![allow(dead_code)]

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ============================================================================
// Storage Backend Trait
// ============================================================================

/// Key-value storage backend trait.
///
/// All keys and values are byte slices for maximum flexibility.
/// Higher-level types (knowledge entries, sessions, etc.) are serialized
/// before storage.
pub trait StorageBackend: Send + Sync {
    /// Get a value by key. Returns None if key doesn't exist.
    fn get(&self, namespace: &str, key: &[u8]) -> Result<Option<Vec<u8>>>;

    /// Put a key-value pair. Overwrites existing values.
    fn put(&self, namespace: &str, key: &[u8], value: &[u8]) -> Result<()>;

    /// Delete a key. No-op if key doesn't exist.
    fn delete(&self, namespace: &str, key: &[u8]) -> Result<()>;

    /// Scan all key-value pairs in a namespace with an optional key prefix.
    fn scan(&self, namespace: &str, prefix: Option<&[u8]>) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;

    /// List all keys in a namespace.
    fn keys(&self, namespace: &str) -> Result<Vec<Vec<u8>>>;

    /// Batch put multiple key-value pairs atomically.
    fn batch_put(&self, namespace: &str, entries: &[(&[u8], &[u8])]) -> Result<()> {
        for (key, value) in entries {
            self.put(namespace, key, value)?;
        }
        Ok(())
    }

    /// Count entries in a namespace.
    fn count(&self, namespace: &str) -> Result<usize> {
        Ok(self.keys(namespace)?.len())
    }

    /// Clear all entries in a namespace.
    fn clear(&self, namespace: &str) -> Result<()> {
        let keys = self.keys(namespace)?;
        for key in &keys {
            self.delete(namespace, key)?;
        }
        Ok(())
    }

    /// Check if a key exists.
    fn exists(&self, namespace: &str, key: &[u8]) -> Result<bool> {
        Ok(self.get(namespace, key)?.is_some())
    }
}

/// Typed storage helper for serializable values.
pub struct TypedStorage<B: StorageBackend> {
    backend: B,
    namespace: String,
}

impl<B: StorageBackend> TypedStorage<B> {
    pub fn new(backend: B, namespace: &str) -> Self {
        Self {
            backend,
            namespace: namespace.to_string(),
        }
    }

    /// Get and deserialize a value.
    pub fn get<T: for<'de> Deserialize<'de>>(&self, key: &str) -> Result<Option<T>> {
        match self.backend.get(&self.namespace, key.as_bytes())? {
            Some(data) => Ok(Some(serde_json::from_slice(&data)?)),
            None => Ok(None),
        }
    }

    /// Serialize and put a value.
    pub fn put<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        let data = serde_json::to_vec(value)?;
        self.backend.put(&self.namespace, key.as_bytes(), &data)
    }

    /// Delete a key.
    pub fn delete(&self, key: &str) -> Result<()> {
        self.backend.delete(&self.namespace, key.as_bytes())
    }

    /// List all keys as strings.
    pub fn keys(&self) -> Result<Vec<String>> {
        let raw_keys = self.backend.keys(&self.namespace)?;
        Ok(raw_keys
            .into_iter()
            .filter_map(|k| String::from_utf8(k).ok())
            .collect())
    }

    /// Get all entries.
    pub fn all<T: for<'de> Deserialize<'de>>(&self) -> Result<Vec<(String, T)>> {
        let entries = self.backend.scan(&self.namespace, None)?;
        let mut result = Vec::new();
        for (key, value) in entries {
            if let (Ok(k), Ok(v)) = (String::from_utf8(key), serde_json::from_slice::<T>(&value)) {
                result.push((k, v));
            }
        }
        Ok(result)
    }
}

// ============================================================================
// In-Memory Backend
// ============================================================================

/// Namespace data type alias.
type NamespaceMap = HashMap<String, HashMap<Vec<u8>, Vec<u8>>>;

/// In-memory storage backend using nested HashMaps.
/// Fast but not persistent.
pub struct InMemoryBackend {
    data: std::sync::RwLock<NamespaceMap>,
}

impl InMemoryBackend {
    pub fn new() -> Self {
        Self {
            data: std::sync::RwLock::new(HashMap::new()),
        }
    }
}

impl Default for InMemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageBackend for InMemoryBackend {
    fn get(&self, namespace: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let data = self
            .data
            .read()
            .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
        Ok(data.get(namespace).and_then(|ns| ns.get(key)).cloned())
    }

    fn put(&self, namespace: &str, key: &[u8], value: &[u8]) -> Result<()> {
        let mut data = self
            .data
            .write()
            .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
        data.entry(namespace.to_string())
            .or_default()
            .insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn delete(&self, namespace: &str, key: &[u8]) -> Result<()> {
        let mut data = self
            .data
            .write()
            .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
        if let Some(ns) = data.get_mut(namespace) {
            ns.remove(key);
        }
        Ok(())
    }

    fn scan(&self, namespace: &str, prefix: Option<&[u8]>) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let data = self
            .data
            .read()
            .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
        let Some(ns) = data.get(namespace) else {
            return Ok(Vec::new());
        };

        let result = match prefix {
            Some(pfx) => ns
                .iter()
                .filter(|(k, _)| k.starts_with(pfx))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            None => ns.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        };
        Ok(result)
    }

    fn keys(&self, namespace: &str) -> Result<Vec<Vec<u8>>> {
        let data = self
            .data
            .read()
            .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
        Ok(data
            .get(namespace)
            .map(|ns| ns.keys().cloned().collect())
            .unwrap_or_default())
    }

    fn clear(&self, namespace: &str) -> Result<()> {
        let mut data = self
            .data
            .write()
            .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
        data.remove(namespace);
        Ok(())
    }
}

// ============================================================================
// SQLite Backend
// ============================================================================

#[cfg(feature = "sqlite")]
pub mod sqlite {
    use super::*;
    use rusqlite::{params, Connection};
    use std::sync::Mutex;

    /// SQLite-backed persistent storage.
    ///
    /// Uses a single table per namespace with key-value columns.
    /// All operations use transactions for atomicity.
    pub struct SqliteBackend {
        conn: Mutex<Connection>,
    }

    impl SqliteBackend {
        /// Open or create a SQLite database at the given path.
        pub fn open(path: &str) -> Result<Self> {
            let conn = Connection::open(path)?;
            conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=NORMAL;
                 PRAGMA cache_size=10000;
                 PRAGMA temp_store=MEMORY;",
            )?;
            Ok(Self {
                conn: Mutex::new(conn),
            })
        }

        /// Create an in-memory SQLite database.
        pub fn in_memory() -> Result<Self> {
            let conn = Connection::open_in_memory()?;
            Ok(Self {
                conn: Mutex::new(conn),
            })
        }

        /// Ensure the table for a namespace exists.
        fn ensure_table(&self, conn: &Connection, namespace: &str) -> Result<()> {
            let table_name = Self::sanitize_namespace(namespace);
            conn.execute(
                &format!(
                    "CREATE TABLE IF NOT EXISTS {} (
                        key BLOB NOT NULL PRIMARY KEY,
                        value BLOB NOT NULL
                    )",
                    table_name
                ),
                [],
            )?;
            Ok(())
        }

        /// Sanitize namespace to a valid SQL identifier.
        fn sanitize_namespace(namespace: &str) -> String {
            let sanitized: String = namespace
                .chars()
                .map(|c| {
                    if c.is_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            format!("ns_{}", sanitized)
        }
    }

    impl StorageBackend for SqliteBackend {
        fn get(&self, namespace: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
            let conn = self
                .conn
                .lock()
                .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
            self.ensure_table(&conn, namespace)?;
            let table = Self::sanitize_namespace(namespace);

            let mut stmt = conn.prepare(&format!("SELECT value FROM {} WHERE key = ?1", table))?;
            let result = stmt
                .query_row(params![key], |row| row.get::<_, Vec<u8>>(0))
                .ok();
            Ok(result)
        }

        fn put(&self, namespace: &str, key: &[u8], value: &[u8]) -> Result<()> {
            let conn = self
                .conn
                .lock()
                .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
            self.ensure_table(&conn, namespace)?;
            let table = Self::sanitize_namespace(namespace);

            conn.execute(
                &format!(
                    "INSERT OR REPLACE INTO {} (key, value) VALUES (?1, ?2)",
                    table
                ),
                params![key, value],
            )?;
            Ok(())
        }

        fn delete(&self, namespace: &str, key: &[u8]) -> Result<()> {
            let conn = self
                .conn
                .lock()
                .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
            self.ensure_table(&conn, namespace)?;
            let table = Self::sanitize_namespace(namespace);

            conn.execute(
                &format!("DELETE FROM {} WHERE key = ?1", table),
                params![key],
            )?;
            Ok(())
        }

        fn scan(&self, namespace: &str, prefix: Option<&[u8]>) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
            let conn = self
                .conn
                .lock()
                .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
            self.ensure_table(&conn, namespace)?;
            let table = Self::sanitize_namespace(namespace);

            let mut result = Vec::new();

            match prefix {
                Some(pfx) => {
                    // Range scan over [prefix, successor(prefix)). The successor
                    // is the prefix with trailing 0xFF bytes dropped and the last
                    // remaining byte incremented. Wrapping the last byte instead
                    // would put the bound *below* a prefix ending in 0xFF and
                    // return nothing. An empty or all-0xFF prefix has no
                    // successor, so it is bounded below only.
                    let mut upper = pfx.to_vec();
                    while upper.last() == Some(&0xFF) {
                        upper.pop();
                    }
                    if let Some(last) = upper.last_mut() {
                        *last += 1;
                        let mut stmt = conn.prepare(&format!(
                            "SELECT key, value FROM {} WHERE key >= ?1 AND key < ?2",
                            table
                        ))?;
                        let rows = stmt.query_map(params![pfx, upper], |row| {
                            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                        })?;
                        for row in rows {
                            result.push(row?);
                        }
                    } else {
                        let mut stmt = conn.prepare(&format!(
                            "SELECT key, value FROM {} WHERE key >= ?1",
                            table
                        ))?;
                        let rows = stmt.query_map(params![pfx], |row| {
                            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                        })?;
                        for row in rows {
                            result.push(row?);
                        }
                    }
                }
                None => {
                    let mut stmt = conn.prepare(&format!("SELECT key, value FROM {}", table))?;
                    let rows = stmt.query_map([], |row| {
                        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                    })?;
                    for row in rows {
                        result.push(row?);
                    }
                }
            }

            Ok(result)
        }

        fn keys(&self, namespace: &str) -> Result<Vec<Vec<u8>>> {
            let conn = self
                .conn
                .lock()
                .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
            self.ensure_table(&conn, namespace)?;
            let table = Self::sanitize_namespace(namespace);

            let mut stmt = conn.prepare(&format!("SELECT key FROM {}", table))?;
            let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
            let mut result = Vec::new();
            for row in rows {
                result.push(row?);
            }
            Ok(result)
        }

        fn batch_put(&self, namespace: &str, entries: &[(&[u8], &[u8])]) -> Result<()> {
            let conn = self
                .conn
                .lock()
                .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
            self.ensure_table(&conn, namespace)?;
            let table = Self::sanitize_namespace(namespace);

            let tx = conn.unchecked_transaction()?;
            {
                let mut stmt = tx.prepare(&format!(
                    "INSERT OR REPLACE INTO {} (key, value) VALUES (?1, ?2)",
                    table
                ))?;
                for (key, value) in entries {
                    stmt.execute(params![key, value])?;
                }
            }
            tx.commit()?;
            Ok(())
        }

        fn count(&self, namespace: &str) -> Result<usize> {
            let conn = self
                .conn
                .lock()
                .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
            self.ensure_table(&conn, namespace)?;
            let table = Self::sanitize_namespace(namespace);

            let count: i64 =
                conn.query_row(&format!("SELECT COUNT(*) FROM {}", table), [], |row| {
                    row.get(0)
                })?;
            Ok(count as usize)
        }

        fn clear(&self, namespace: &str) -> Result<()> {
            let conn = self
                .conn
                .lock()
                .map_err(|e| anyhow::anyhow!("Lock poisoned: {}", e))?;
            let table = Self::sanitize_namespace(namespace);
            conn.execute(&format!("DROP TABLE IF EXISTS {}", table), [])?;
            Ok(())
        }
    }
}

// ============================================================================
// RocksDB Backend
// ============================================================================

#[cfg(feature = "rocksdb-backend")]
pub mod rocks {
    use super::*;
    use rocksdb::{ColumnFamilyDescriptor, Options, DB};
    use std::path::Path;
    use std::sync::Mutex;

    /// RocksDB-backed persistent storage.
    ///
    /// Uses column families for namespace isolation.
    pub struct RocksDbBackend {
        db: Mutex<DB>,
    }

    impl RocksDbBackend {
        /// Open or create a RocksDB database at the given path.
        pub fn open(path: &str) -> Result<Self> {
            let mut opts = Options::default();
            opts.create_if_missing(true);
            opts.create_missing_column_families(true);
            opts.set_max_open_files(256);
            opts.set_write_buffer_size(64 * 1024 * 1024); // 64 MB

            let db = DB::open(&opts, path)?;
            Ok(Self { db: Mutex::new(db) })
        }

        fn cf_name(namespace: &str) -> String {
            format!("ns_{}", namespace)
        }
    }

    impl StorageBackend for RocksDbBackend {
        fn get(&self, namespace: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
            let db = self.db.lock().map_err(|e| anyhow::anyhow!("Lock: {}", e))?;
            let cf_name = Self::cf_name(namespace);
            match db.cf_handle(&cf_name) {
                Some(cf) => Ok(db.get_cf(&cf, key)?),
                None => Ok(None),
            }
        }

        fn put(&self, namespace: &str, key: &[u8], value: &[u8]) -> Result<()> {
            let db = self.db.lock().map_err(|e| anyhow::anyhow!("Lock: {}", e))?;
            let cf_name = Self::cf_name(namespace);
            if db.cf_handle(&cf_name).is_none() {
                let opts = Options::default();
                db.create_cf(&cf_name, &opts)?;
            }
            let cf = db.cf_handle(&cf_name).unwrap();
            db.put_cf(&cf, key, value)?;
            Ok(())
        }

        fn delete(&self, namespace: &str, key: &[u8]) -> Result<()> {
            let db = self.db.lock().map_err(|e| anyhow::anyhow!("Lock: {}", e))?;
            let cf_name = Self::cf_name(namespace);
            if let Some(cf) = db.cf_handle(&cf_name) {
                db.delete_cf(&cf, key)?;
            }
            Ok(())
        }

        fn scan(&self, namespace: &str, prefix: Option<&[u8]>) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
            let db = self.db.lock().map_err(|e| anyhow::anyhow!("Lock: {}", e))?;
            let cf_name = Self::cf_name(namespace);
            let Some(cf) = db.cf_handle(&cf_name) else {
                return Ok(Vec::new());
            };

            let iter = db.iterator_cf(&cf, rocksdb::IteratorMode::Start);
            let mut result = Vec::new();

            for item in iter {
                let (key, value) = item?;
                if let Some(pfx) = prefix {
                    if key.starts_with(pfx) {
                        result.push((key.to_vec(), value.to_vec()));
                    }
                } else {
                    result.push((key.to_vec(), value.to_vec()));
                }
            }

            Ok(result)
        }

        fn keys(&self, namespace: &str) -> Result<Vec<Vec<u8>>> {
            let db = self.db.lock().map_err(|e| anyhow::anyhow!("Lock: {}", e))?;
            let cf_name = Self::cf_name(namespace);
            let Some(cf) = db.cf_handle(&cf_name) else {
                return Ok(Vec::new());
            };

            let iter = db.iterator_cf(&cf, rocksdb::IteratorMode::Start);
            let mut result = Vec::new();

            for item in iter {
                let (key, _) = item?;
                result.push(key.to_vec());
            }

            Ok(result)
        }
    }
}

// ============================================================================
// Storage Manager
// ============================================================================

/// Storage engine type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageEngine {
    InMemory,
    #[cfg(feature = "sqlite")]
    Sqlite,
    #[cfg(feature = "rocksdb-backend")]
    RocksDb,
}

/// Storage configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    pub engine: StorageEngine,
    pub path: Option<String>,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            engine: StorageEngine::InMemory,
            path: None,
        }
    }
}

/// Create a storage backend from configuration.
pub fn create_backend(config: &StorageConfig) -> Result<Box<dyn StorageBackend>> {
    match config.engine {
        StorageEngine::InMemory => Ok(Box::new(InMemoryBackend::new())),
        #[cfg(feature = "sqlite")]
        StorageEngine::Sqlite => {
            let path = config.path.as_deref().unwrap_or("spine_data.db");
            Ok(Box::new(sqlite::SqliteBackend::open(path)?))
        }
        #[cfg(feature = "rocksdb-backend")]
        StorageEngine::RocksDb => {
            let path = config.path.as_deref().unwrap_or("spine_data_rocks");
            Ok(Box::new(rocks::RocksDbBackend::open(path)?))
        }
    }
}

// ============================================================================
// Schema Metadata & Migration
// ============================================================================

/// Storage namespace reserved for engine/schema metadata.
pub const META_NAMESPACE: &str = "spine-meta-v1";

/// Key holding the 4-byte big-endian storage schema version in [`META_NAMESPACE`].
pub const SCHEMA_VERSION_KEY: &[u8] = b"schema_version";

/// Current persistent storage schema version for SPINE 3.0.0.
///
/// * `0` (absent): legacy unversioned 2.0.x SQLite database.
/// * `1`: early versioned layout.
/// * `2`: 3.0.0 unified namespace layout (`spine-meta-v1`, durable receipts,
///   mesh replicas, and v3 resource rows).
pub const CURRENT_SCHEMA_VERSION: u32 = 2;

/// Outcome of [`migrate_storage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReport {
    pub from_version: u32,
    pub to_version: u32,
    pub migrated: bool,
}

/// Read the storage schema version from `backend` (`0` when unversioned).
pub fn schema_version(backend: &dyn StorageBackend) -> Result<u32> {
    match backend.get(META_NAMESPACE, SCHEMA_VERSION_KEY)? {
        None => Ok(0),
        Some(bytes) => {
            let arr: [u8; 4] = bytes.as_slice().try_into().map_err(|_| {
                anyhow::anyhow!(
                    "corrupt storage schema_version row: expected 4 bytes, got {}",
                    bytes.len()
                )
            })?;
            Ok(u32::from_be_bytes(arr))
        }
    }
}

/// Idempotently migrate `backend` forward to [`CURRENT_SCHEMA_VERSION`].
///
/// Existing namespace rows are preserved verbatim. Refuses to downgrade a
/// database written by a newer SPINE release (`from > CURRENT_SCHEMA_VERSION`).
pub fn migrate_storage(backend: &dyn StorageBackend) -> Result<MigrationReport> {
    let from = schema_version(backend)?;
    if from > CURRENT_SCHEMA_VERSION {
        anyhow::bail!(
            "storage schema version {from} is newer than supported version {CURRENT_SCHEMA_VERSION}; refusing downgrade"
        );
    }
    if from == CURRENT_SCHEMA_VERSION {
        return Ok(MigrationReport {
            from_version: from,
            to_version: from,
            migrated: false,
        });
    }
    // v0 (unversioned 2.0.x) and v1 rows remain wire-compatible across every
    // versioned namespace (`spine-name-publishers-v1`, `spine-resources-v3`,
    // `spine-authority-*-v1`, `spine-tasks-v1`, etc.); recording the target
    // schema version establishes forward/backward version fencing.
    backend.put(
        META_NAMESPACE,
        SCHEMA_VERSION_KEY,
        &CURRENT_SCHEMA_VERSION.to_be_bytes(),
    )?;
    Ok(MigrationReport {
        from_version: from,
        to_version: CURRENT_SCHEMA_VERSION,
        migrated: true,
    })
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn run_backend_tests(backend: &dyn StorageBackend) {
        // Put and get
        backend.put("test", b"key1", b"value1").unwrap();
        assert_eq!(
            backend.get("test", b"key1").unwrap(),
            Some(b"value1".to_vec())
        );

        // Non-existent key
        assert_eq!(backend.get("test", b"missing").unwrap(), None);

        // Overwrite
        backend.put("test", b"key1", b"value2").unwrap();
        assert_eq!(
            backend.get("test", b"key1").unwrap(),
            Some(b"value2".to_vec())
        );

        // Delete
        backend.delete("test", b"key1").unwrap();
        assert_eq!(backend.get("test", b"key1").unwrap(), None);

        // Multiple keys
        backend.put("test", b"a1", b"v1").unwrap();
        backend.put("test", b"a2", b"v2").unwrap();
        backend.put("test", b"b1", b"v3").unwrap();

        // Keys
        let mut keys = backend.keys("test").unwrap();
        keys.sort();
        assert_eq!(keys.len(), 3);

        // Scan with prefix
        let scan = backend.scan("test", Some(b"a")).unwrap();
        assert_eq!(scan.len(), 2);

        // Count
        assert_eq!(backend.count("test").unwrap(), 3);

        // Exists
        assert!(backend.exists("test", b"a1").unwrap());
        assert!(!backend.exists("test", b"missing").unwrap());

        // Clear
        backend.clear("test").unwrap();
        assert_eq!(backend.count("test").unwrap_or(0), 0);
    }

    #[test]
    fn test_in_memory_backend() {
        let backend = InMemoryBackend::new();
        run_backend_tests(&backend);
    }

    #[test]
    fn test_in_memory_namespaces() {
        let backend = InMemoryBackend::new();
        backend.put("ns1", b"key", b"val1").unwrap();
        backend.put("ns2", b"key", b"val2").unwrap();

        assert_eq!(backend.get("ns1", b"key").unwrap(), Some(b"val1".to_vec()));
        assert_eq!(backend.get("ns2", b"key").unwrap(), Some(b"val2".to_vec()));

        backend.clear("ns1").unwrap();
        assert_eq!(backend.get("ns1", b"key").unwrap(), None);
        assert_eq!(backend.get("ns2", b"key").unwrap(), Some(b"val2".to_vec()));
    }

    #[test]
    fn test_batch_put() {
        let backend = InMemoryBackend::new();
        backend
            .batch_put("batch", &[(b"k1", b"v1"), (b"k2", b"v2"), (b"k3", b"v3")])
            .unwrap();

        assert_eq!(backend.count("batch").unwrap(), 3);
        assert_eq!(backend.get("batch", b"k2").unwrap(), Some(b"v2".to_vec()));
    }

    #[test]
    fn test_typed_storage() {
        let backend = InMemoryBackend::new();
        let store = TypedStorage::new(backend, "typed");

        #[derive(Serialize, Deserialize, Debug, PartialEq)]
        struct TestData {
            name: String,
            value: i32,
        }

        let data = TestData {
            name: "test".to_string(),
            value: 42,
        };

        store.put("item1", &data).unwrap();
        let retrieved: TestData = store.get("item1").unwrap().unwrap();
        assert_eq!(retrieved, data);

        let keys = store.keys().unwrap();
        assert_eq!(keys, vec!["item1"]);

        store.delete("item1").unwrap();
        assert!(store.get::<TestData>("item1").unwrap().is_none());
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn test_sqlite_backend() {
        let backend = sqlite::SqliteBackend::in_memory().unwrap();
        run_backend_tests(&backend);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_prefix_scan_handles_prefixes_ending_in_0xff() {
        let backend = sqlite::SqliteBackend::in_memory().unwrap();
        for key in [
            &[0x01u8, 0xFE, 0x00][..],
            &[0x01, 0xFF],
            &[0x01, 0xFF, 0x00],
            &[0x01, 0xFF, 0xFF],
            &[0x02, 0x00],
            &[0xFF, 0xFF],
            &[0xFF, 0xFF, 0x07],
        ] {
            backend.put("scan", key, b"v").unwrap();
        }
        let keys = |prefix: &[u8]| {
            let mut found: Vec<Vec<u8>> = backend
                .scan("scan", Some(prefix))
                .unwrap()
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            found.sort();
            found
        };
        assert_eq!(
            keys(&[0x01, 0xFF]),
            vec![
                vec![0x01, 0xFF],
                vec![0x01, 0xFF, 0x00],
                vec![0x01, 0xFF, 0xFF]
            ]
        );
        assert_eq!(
            keys(&[0xFF, 0xFF]),
            vec![vec![0xFF, 0xFF], vec![0xFF, 0xFF, 0x07]]
        );
        assert_eq!(keys(&[]).len(), 7);
        assert_eq!(keys(&[0x01, 0xFE]), vec![vec![0x01, 0xFE, 0x00]]);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn test_sqlite_batch_put() {
        let backend = sqlite::SqliteBackend::in_memory().unwrap();
        backend
            .batch_put("batch", &[(b"k1", b"v1"), (b"k2", b"v2"), (b"k3", b"v3")])
            .unwrap();

        assert_eq!(backend.count("batch").unwrap(), 3);
        assert_eq!(backend.get("batch", b"k2").unwrap(), Some(b"v2".to_vec()));
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn test_sqlite_namespaces() {
        let backend = sqlite::SqliteBackend::in_memory().unwrap();
        backend.put("ns1", b"key", b"val1").unwrap();
        backend.put("ns2", b"key", b"val2").unwrap();

        assert_eq!(backend.get("ns1", b"key").unwrap(), Some(b"val1".to_vec()));
        assert_eq!(backend.get("ns2", b"key").unwrap(), Some(b"val2".to_vec()));
    }

    #[test]
    fn test_storage_config_default() {
        let config = StorageConfig::default();
        assert_eq!(config.engine, StorageEngine::InMemory);
        assert!(config.path.is_none());
    }

    #[test]
    fn test_create_backend_in_memory() {
        let config = StorageConfig::default();
        let backend = create_backend(&config).unwrap();
        backend.put("test", b"k", b"v").unwrap();
        assert_eq!(backend.get("test", b"k").unwrap(), Some(b"v".to_vec()));
    }

    #[test]
    fn test_put_overwrites_value() {
        let backend = InMemoryBackend::new();
        backend.put("ns", b"key", b"value1").unwrap();
        backend.put("ns", b"key", b"value2").unwrap();
        assert_eq!(backend.get("ns", b"key").unwrap(), Some(b"value2".to_vec()));
    }

    #[test]
    fn test_delete_nonexistent_is_noop() {
        let backend = InMemoryBackend::new();
        let result = backend.delete("ns", b"missing");
        assert!(result.is_ok());
    }

    #[test]
    fn test_scan_empty_namespace() {
        let backend = InMemoryBackend::new();
        let results = backend.scan("empty_ns", Some(b"a")).unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn test_scan_no_prefix_returns_all() {
        let backend = InMemoryBackend::new();
        backend.put("ns", b"a1", b"v1").unwrap();
        backend.put("ns", b"b1", b"v2").unwrap();
        let results = backend.scan("ns", None).unwrap();
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn test_scan_prefix_filtering() {
        let backend = InMemoryBackend::new();
        backend.put("ns", b"apple", b"v1").unwrap();
        backend.put("ns", b"apricot", b"v2").unwrap();
        backend.put("ns", b"banana", b"v3").unwrap();
        let results = backend.scan("ns", Some(b"ap")).unwrap();
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn test_count_empty_namespace() {
        let backend = InMemoryBackend::new();
        assert_eq!(backend.count("empty").unwrap(), 0);
    }

    #[test]
    fn test_exists_returns_false_for_missing() {
        let backend = InMemoryBackend::new();
        assert!(!backend.exists("ns", b"missing").unwrap());
    }

    #[test]
    fn test_exists_returns_true_after_put() {
        let backend = InMemoryBackend::new();
        backend.put("ns", b"key", b"val").unwrap();
        assert!(backend.exists("ns", b"key").unwrap());
    }

    #[test]
    fn test_clear_and_reuse_namespace() {
        let backend = InMemoryBackend::new();
        backend.put("ns", b"k1", b"v1").unwrap();
        backend.put("ns", b"k2", b"v2").unwrap();
        backend.clear("ns").unwrap();
        assert_eq!(backend.count("ns").unwrap(), 0);
        // Can still put after clear
        backend.put("ns", b"k3", b"v3").unwrap();
        assert_eq!(backend.count("ns").unwrap(), 1);
    }

    #[test]
    fn test_typed_storage_all() {
        let backend = InMemoryBackend::new();
        let store = TypedStorage::new(backend, "typed");

        #[derive(Serialize, Deserialize, Debug, PartialEq)]
        struct Item {
            value: i32,
        }

        store.put("a", &Item { value: 1 }).unwrap();
        store.put("b", &Item { value: 2 }).unwrap();
        store.put("c", &Item { value: 3 }).unwrap();

        let all: Vec<(String, Item)> = store.all().unwrap();
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn test_typed_storage_get_nonexistent() {
        let backend = InMemoryBackend::new();
        let store = TypedStorage::new(backend, "typed");

        let result: Option<String> = store.get("missing").unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_batch_put_empty() {
        let backend = InMemoryBackend::new();
        let entries: Vec<(&[u8], &[u8])> = vec![];
        backend.batch_put("ns", &entries).unwrap();
        assert_eq!(backend.count("ns").unwrap(), 0);
    }

    #[test]
    fn test_keys_returns_all_keys() {
        let backend = InMemoryBackend::new();
        backend.put("ns", b"alpha", b"v").unwrap();
        backend.put("ns", b"beta", b"v").unwrap();
        backend.put("ns", b"gamma", b"v").unwrap();
        let keys = backend.keys("ns").unwrap();
        assert_eq!(keys.len(), 3);
    }

    #[test]
    fn test_storage_config_sqlite() {
        let config = StorageConfig {
            engine: StorageEngine::Sqlite,
            path: Some("test.db".into()),
        };
        assert_eq!(config.engine, StorageEngine::Sqlite);
        assert_eq!(config.path.unwrap(), "test.db");
    }

    #[test]
    fn test_multiple_namespaces_isolated() {
        let backend = InMemoryBackend::new();
        backend.put("ns1", b"key", b"val1").unwrap();
        backend.put("ns2", b"key", b"val2").unwrap();
        backend.put("ns3", b"key", b"val3").unwrap();
        assert_eq!(backend.count("ns1").unwrap(), 1);
        assert_eq!(backend.count("ns2").unwrap(), 1);
        assert_eq!(backend.count("ns3").unwrap(), 1);
        backend.clear("ns2").unwrap();
        assert_eq!(backend.get("ns1", b"key").unwrap(), Some(b"val1".to_vec()));
        assert!(backend.get("ns2", b"key").unwrap().is_none());
        assert_eq!(backend.get("ns3", b"key").unwrap(), Some(b"val3".to_vec()));
    }

    #[test]
    fn schema_migration_upgrades_idempotently_and_refuses_downgrade() {
        let backend = InMemoryBackend::new();
        backend
            .put("spine-name-publishers-v1", b"n1", b"rec")
            .unwrap();
        assert_eq!(schema_version(&backend).unwrap(), 0);

        let first = migrate_storage(&backend).unwrap();
        assert_eq!(
            first,
            MigrationReport {
                from_version: 0,
                to_version: CURRENT_SCHEMA_VERSION,
                migrated: true,
            }
        );
        assert_eq!(schema_version(&backend).unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(
            backend.get("spine-name-publishers-v1", b"n1").unwrap(),
            Some(b"rec".to_vec())
        );

        let second = migrate_storage(&backend).unwrap();
        assert!(!second.migrated);
        assert_eq!(second.from_version, CURRENT_SCHEMA_VERSION);

        // Simulate a newer version and confirm downgrade is refused.
        backend
            .put(META_NAMESPACE, SCHEMA_VERSION_KEY, &99u32.to_be_bytes())
            .unwrap();
        assert!(migrate_storage(&backend).is_err());

        // Corrupt row length is refused.
        backend
            .put(META_NAMESPACE, SCHEMA_VERSION_KEY, &[1, 2])
            .unwrap();
        assert!(schema_version(&backend).is_err());
    }
}
