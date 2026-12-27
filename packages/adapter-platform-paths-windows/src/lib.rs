//! Windows KnownFolders (`LocalAppData`/`ProgramData`) operating-system process-boundary adapter package implementing `platform-paths-port` over `boundary-wrappers`, `protocol-products`, and `tokio`.
//!
//! Owns holder-scoped `PlatformPathsCallBounds`, Windows path-byte ceiling, and non-coincidence override configuration admission narrowing untrusted JSON documents for `PlatformPathsIdentifier::Windows`, the static `PlatformPathsMemberDeclaration` (`WindowsAbsolute`, `NonIrreversibleReadOnly`, `has_inner_family_selections == false`), and the uniquely owned thread-safe `WindowsPlatformPathsError` confining Win32 directory-resolution failures locally with zero vendor type leakage (`XA-01`, `SI-03`, `SI-05`, `ST-02`, `XA-04`).
//! Exposes the `Send`-future `IPlatformPathsPort` adapter resolving distinct principal-exclusive Windows defaults across all six `ST-02` repointable store roots with ASCII case-folding non-coincidence and direct secret-free `tracing` spans and outcome events (zero measured durations), verified against `platform-paths-port` `test-support` producer, consumer, and port contract runners and `telemetry-capture` (`RO-04`, `RO-05@v2`), and is imported in production code only by composition roots.

pub mod settings;

pub mod declaration;

pub mod error;

pub mod adapter;
