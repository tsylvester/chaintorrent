//! Stage-1 `Base` chain process-boundary adapter package implementing `chain-port` for `$0.00` public-plaintext and public dogfood settlement (`LC-03`, `S23`) with mandatory Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87` rotation guard `X33@v2`), PoP envelope-key registration, and private ownership of the EVM Solidity Foundry `contracts/evm` counterpart suite.
//!
//! Depends strictly inward on `chain-port`, declared inner-call family ports (`clock-port`, `hashing-port`, `signature-port`, `chain-forms-port`, `envelope-port`, `proof-port`), Ring 1 `boundary-wrappers`, `canonical-codec`, `protocol-products`, `pairing-capability`, and lockfile-pinned transport/codec crates, with zero production edges to sibling concrete or adapter packages and zero vendor or contract-counterpart leakage across its public API.
//! Planned across seven flat child node folders (`settings`, `service_declaration`, `error`, internal `rpc_transport`, `abi_bindings`, `archive_decoder`, and `adapter`) plus four coverage-guided fuzz targets (`settings`, `rpc_transport`, `abi_bindings`, `archive_decoder`), reporting secret-free direct `tracing` spans and structured outcome events with zero measured durations verified in `#[cfg(test)]` exclusively via `telemetry-capture/capture` alongside real inner concretes wired strictly in `[dev-dependencies]`.

#[cfg(feature = "test-support")]
pub mod abi_bindings;
#[cfg(not(feature = "test-support"))]
pub(crate) mod abi_bindings;
pub mod adapter;
#[cfg(feature = "test-support")]
pub mod archive_decoder;
#[cfg(not(feature = "test-support"))]
pub(crate) mod archive_decoder;
pub mod error;
#[cfg(feature = "test-support")]
pub mod rpc_transport;
#[cfg(not(feature = "test-support"))]
pub(crate) mod rpc_transport;
pub mod service_declaration;
pub mod settings;
