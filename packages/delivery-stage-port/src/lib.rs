//! Write-path irreversible in-process application stage family-port package for mint (`CD-01`), resale and asset-scope grant transfer (`CD-02`, `CD-05`, `CD-08`), archive `E_n` pickup (`CD-04`), claim-lineage (`CD-06`) deliveries, and lapsed-lease delivery settlement reconciliation (`+ reconcile`, zero `port_substitute`).
//!
//! Owns the closed `DeliveryStageIdentifier` member identifier (`settlement_delivery`), mint (`CD-01`), resale and asset-scope grant (`CD-02`, `CD-05`, `CD-08` entitlement refusal), archive `E_n` (`CD-04`), and claim-lineage (`CD-06`) form descriptors, static member declarations with `compensable`, `terminal`, and `resumable` finality modes (`LC-05`, `LC-11`), and concrete-independent `DeliveryStageDisposition` and `DeliveryStageRefusalDetail` failure classifications with thread-safe `DeliveryStageError` carrying opaque member sources and returning unconsumed single-use credential and witness wrappers by move on pre-effect refusal (`CD-01` to `CD-06`, `CD-08`, `XA-04`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IDeliveryStagePort` trait authoring `issue` mint, `reissue` resale, asset-scope grant, archive `E_n` pickup, and claim-lineage deliveries without leaking concrete or adapter types, the delivery-stage `IdentityScope` (`CD-08` entitlement refusal), verifier-form, and finality ordering acceptance function (`IC-05`, `LC-11`), the single `delivery-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes with `test-support` producer and consumer contract runners, and the lapsed-lease delivery settlement reconciliation entrypoint over `idempotency-store-port` and `IDeliveryStagePort` (`XA-03`) over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;
