//! Separated cohesive non-irreversible family-port package for domain-separated nonce-unique derivation contexts, pre-decapsulation manifest and header-sidecar validation, per-live-parameter-set header-sidecar construction, and piece-group key wrapping and unwrapping.
//!
//! Owns `DerivationContext` over 64-byte roots, registry-assigned `bytes64` `deployment_id`, suite and parameter-set identifiers, `GroupIndex`, and `PieceGeometry` enforcing `(IV, counter)` nonce-invariant uniqueness over `boundary-wrappers`, `protocol-products`, and `hashing-port`, the closed `SidecarStageIdentifier` member identifier, per-live-set header-sidecar wrap, unwrap, build, and pre-decapsulation validation product form descriptors, and static member declarations without `reconcile` or concrete or vendor types on the port, together with concrete-independent `SidecarStageDisposition` and `SidecarStageRefusalDetail` failure classifications and thread-safe `SidecarStageError` carrying opaque member sources and returning unconsumed single-use piece-group key wrappers by move on pre-effect refusal.
//! Exposes the cohesive dynamically dispatchable `ISidecarStagePort` trait (piece-group key wrap and unwrap, per-live-set header-sidecar build, and pre-decapsulation sidecar and manifest validation before any credential decapsulation), the sidecar commitment-scheme, parameter-set liveness, and KDF form acceptance function, the single `sidecar-stage-port` family call entrypoint, and `test-support` form generators and reusable producer and consumer contract runners.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod derivation_context;
pub mod error;
pub mod port;
