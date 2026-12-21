//! Family-port package for `CAIP-19` `bytes64` `payment_asset_id` payment lock creation, delivery-gated settlement release, lapsed/`B_freeze` expiry auto-refund, and lapsed-lease reconciliation across outside-service settlement boundaries (`BS28`).
//!
//! Owns the closed `PaymentIdentifier` member identifier (`native`, `contract_asset`), `CAIP-19` `bytes64` `payment_asset_id` (`BS28`) and lock/release/expiry-refund form descriptors, member declarations including `compensable` and `terminal` finality modes, and concrete-independent `PaymentDisposition` and `PaymentRefusalDetail` failure classifications with thread-safe `PaymentError` carrying opaque member sources and returning unconsumed single-use lock and settlement inputs on pre-effect refusal (`LC-05`, `LC-10`, `RO-02`, `XA-04`, `BS28`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IPaymentPort` trait for payment lock creation, delivery-gated release, and lapsed/`B_freeze` expiry auto-refund without leaking concrete or adapter types, the payment asset-id, checked-amount, and `compensable`/`terminal` finality acceptance function (`IC-05`), the single `payment-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes, the lapsed-lease payment lock, release, and refund reconciliation entrypoint over `idempotency-store-port` and `IPaymentPort` (`XA-03`), and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IPaymentPort` substitute simulating lock expiry, insufficient balance, and settled release over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
