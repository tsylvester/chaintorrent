//! Separated cohesive non-irreversible read-path in-process family-port package for per-attempt 2-of-3 quorum authorization, envelope unwrap, streaming decryption, and `HARD`-tier zeroization (zero `reconcile` and zero `port_substitute`).
//!
//! Owns the closed `ConsumptionStageIdentifier` member identifier (`read_path`), pre-decapsulation and piece receipt forms (`EC-01`, `EC-02`), `AttemptContext`, 2-of-3 quorum and `HARD`-tier zeroization forms, static member declarations, and concrete-independent `ConsumptionStageDisposition` and `ConsumptionStageRefusalDetail` failure classifications with thread-safe `ConsumptionStageError` carrying opaque member sources and returning unconsumed single-use decrypt inputs by move on pre-effect refusal (`EC-01` to `EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-04`, `XA-06`, `XA-10`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IConsumptionStagePort` trait enforcing per-attempt 2-of-3 quorum authorization, envelope unwrap, streaming decrypt, and `HARD`-tier zeroization without leaking concrete or adapter types, the consumption-stage sidecar, quorum, tier-freshness, and cipher-geometry acceptance function (`IC-05`), the single `consumption-stage-port` family call entrypoint, and `test-support` producer and consumer contract runners over `boundary-wrappers` and `protocol-products`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;
