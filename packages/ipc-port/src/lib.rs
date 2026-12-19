//! Family-port package for authenticated, least-authority local inter-process communication and interactive `XA-02` local-presence confirmation across process boundaries.
//!
//! Owns the closed `IpcIdentifier` member identifier (`unix_socket`, `named_pipe`), pre-parse frame size bounds, control-principal capability and `XA-02` local-presence nonce form descriptors, member declarations, and concrete-independent `IpcDisposition` and `IpcRefusalDetail` failure classifications with thread-safe `IpcError` carrying opaque member sources and single-use input recovery (`XA-01`, `XA-02`, `XA-04`, `XA-09`).
//! Exposes the dynamically dispatchable `Send`-future `IIpcPort` trait enforcing package-caller isolation, control-principal authentication, and interactive `XA-02` local-presence nonce confirmation without leaking concrete or adapter types, the IPC frame-bound, principal-capability, and presence-confirmation form acceptance function (`IC-05`), the single `ipc-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IIpcPort` substitute simulating unprivileged callers, size-bound refusals, and `XA-02` nonce confirmation over `boundary-wrappers` and `protocol-products`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
