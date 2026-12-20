//! Family-port package for `root`-confined `holder_seed` and `R_Z`-erased issuance-secret keyring custody, held-envelope upgrade verification, fresh-profile recovery, and lapsed-lease reconciliation across process boundaries.
//!
//! Owns the closed `CustodyIdentifier` member identifier (`keyring`), `DeviceRole` (`root`, `reader`), additive blob-version, `R_Z`-erased issuance-secret, and `IW-04` upgrade-verification form descriptors, member declarations including `compensable` and `resumable` finality modes, and concrete-independent `CustodyDisposition` and `CustodyRefusalDetail` failure classifications with thread-safe `CustodyError` carrying opaque member sources and returning unconsumed secret and single-use wrappers on pre-effect refusal (`IW-02`, `IW-04`, `IW-05`, `CR-07`, `XA-04`).
//!
//! Exposes the dynamically dispatchable `Send`-future `ICustodyPort` trait for `root`-confined `holder_seed`, single-use issuance-secret custody, held-envelope upgrade checks before retiring old blobs (`IW-04`), and fresh-profile `root` recovery (`IW-05`) without leaking concrete or adapter types, the custody device-role, blob-version, and finality acceptance function (`IC-05`), the single `custody-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes, the lapsed-lease custody upgrade and rotation reconciliation entrypoint over `idempotency-store-port` and `ICustodyPort` (`XA-03`), and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `ICustodyPort` substitute simulating locked keyrings, failed upgrade decryption checks, and fresh-profile recovery over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
