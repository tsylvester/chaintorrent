//! macOS Application Support, Caches, and Logs process-boundary adapter package for
//! `platform-paths-port` (`IPlatformPathsPort`).
//!
//! Resolves distinct principal-exclusive macOS defaults across all six `ST-02` store roots
//! (`PosixAbsolute`, `NonIrreversibleReadOnly`, `has_inner_family_selections == false`),
//! confines macOS directory resolution errors privately, reports adapter operations directly
//! via `tracing` spans and structured outcome events with zero measured durations, and is
//! imported in production code only by composition roots.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
