//! Uniquely owned thread-safe `RedbStorageError` confining `redb` vendor handles locally while preserving inner `FilesystemError` causes and unconsumed `StorageUnconsumedInputs` by move.
//!
//! Cross-references [`crate::declaration`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`storage_port::declaration`], and [`storage_port::error`].
