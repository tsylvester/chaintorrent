//! Write-path irreversible in-process application stage family-port package for compensable clean-machine onboarding and installation, 6-store-root migration, consent, repair, signed atomic update, reversible redirect, state-preserving uninstall saga, and lapsed-lease install, update, and uninstall saga reconciliation (`+ reconcile`, zero `port_substitute`).
//!
//! Owns the closed `InstallStageIdentifier` member identifier (`coordinator`), clean-machine onboarding, 6-store-root, consent, repair, signed update, redirect, and state-preserving uninstall form descriptors (`SI-01` to `SI-20`, `IC-01` to `IC-08`), static member declarations with `compensable` and `resumable` finality modes, and concrete-independent `InstallStageDisposition` and `InstallStageRefusalDetail` failure classifications with thread-safe `InstallStageError` carrying opaque member sources and returning unconsumed single-use onboarding inputs by move on pre-effect refusal (`SI-01` to `SI-20`, `IC-01` to `IC-08`, `XA-04`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IInstallStagePort` trait executing clean-machine install, store-root migration, repair, signed atomic update, reversible redirect, and state-preserving uninstall without leaking concrete or adapter types, the install-stage platform, store-root non-coincidence, consent, and `compensable` finality acceptance function (`IC-05`), the single `install-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes with `test-support` producer and consumer contract runners, and the lapsed-lease install, update, and uninstall saga reconciliation entrypoint over `idempotency-store-port` and `IInstallStagePort` (`XA-03`, `SI-06`, `SI-08`, `SI-14` to `SI-18`, `IC-03`, `IC-06`, `IC-07`) over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;
