//! Family-port package for signing-only external wallet connections across `Base` `eip155` EIP-712 and `Chain_PQ` `CAIP-2` `chainpq:<chain_id>` `ct_signIntent` (`BS32`) outside-service process boundaries (zero `reconcile`, with `test-support` stateful `port_substitute`).
//!
//! Owns the closed `WalletIdentifier` member identifier (`eip1193`, `walletconnect`), `Base` EIP-712 and `Chain_PQ` `CAIP-2` `chainpq:<chain_id>` `ct_signIntent` (`BS32`) signing-only form descriptors, member declarations, and concrete-independent `WalletDisposition` and `WalletRefusalDetail` failure classifications with thread-safe `WalletError` carrying opaque member sources (`IW-07`, `XA-04`, `BS32`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IWalletPort` trait requesting external intent signatures only — never holding envelope secrets, issuance secrets, or publisher derivation seeds — without leaking concrete or adapter types, the wallet chain-namespace, signing-scheme, and intent-form acceptance function (`IC-05`), the single `wallet-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IWalletPort` substitute simulating user rejection, chain mismatch, and signed intents over `boundary-wrappers` and `protocol-products`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
