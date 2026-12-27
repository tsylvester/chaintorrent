//! Windows named-pipe process-boundary adapter package implementing `ipc-port` over `boundary-wrappers`, `canonical-codec`, `protocol-products`, `entropy-port`, and `tokio`.
//!
//! Owns bounded named-pipe endpoint label, pre-parse frame and queue ceilings, presence TTL, and call-deadline configuration admission narrowing untrusted JSON documents for `IpcIdentifier::NamedPipe`, the static `IpcMemberDeclaration` (`performs_irreversible_effect == false`, countered `XA-09` threats, inner `entropy-port` selection), and the uniquely owned thread-safe `NamedPipeIpcError` confining Win32 pipe handles locally, preserving inner `EntropyError` unchanged, and carrying unconsumed control and presence wrappers by move (`XA-01@v2`, `XA-02@v2`, `XA-04`, `XA-09@v2`).
//! Exposes the `Send`-future `IIpcPort` adapter over private Windows named pipes with ACL/token-file control-principal authentication, `canonical-codec` framing, `entropy-port/call` single-use presence nonces, and daemon-owned `XA-02` local-presence confirmation with direct secret-free `tracing` spans and outcome events (zero measured durations), verified against `ipc-port` `test-support` producer, consumer, and port contract runners and `telemetry-capture` (`RO-04`, `RO-05@v2`).

pub mod settings;

pub mod declaration;

pub mod error;

pub mod adapter;
