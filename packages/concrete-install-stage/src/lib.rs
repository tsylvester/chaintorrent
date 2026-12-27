//! In-process write-path irreversible install-stage concrete package implementing `install-stage-port` for `InstallStageIdentifier::Coordinator` (`SI-01` to `SI-20`, `IC-01` to `IC-08`) over `boundary-wrappers`, `protocol-products`, `install-stage-port`, and all `32` declared inner family ports, carrying zero sibling-concrete or peer-stage production dependencies and zero `tracing` or `telemetry-capture` dependency.
//!
//! Planned flat child node folders (`settings`, `declaration`, `error`, `host_provisioning`, `concrete`):
//! - `settings`: untrusted JSON configuration admission for active probe timeout, checkpoint lease TTL, six-store-root defaults, service elevation policy, artifact ceiling, and `CacheOnly`/`FullNetworked` defaults, paired with `fuzz/fuzz_targets/settings.rs` (`XA-01`, `SI-03` to `SI-06`, `SI-13`, `SI-15`, `SI-19`, `SI-20`, `IC-02` to `IC-04`, `IC-07`, `IC-08`).
//! - `declaration`: static `InstallStageMemberDeclaration` for `InstallStageIdentifier::Coordinator` across all `10` input slots, `6` output slots, `9` slot relations, `32` inner families, `7` operations, `9` checkpoints, and `Compensable`/`Resumable` lease-fenced finality (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
//! - `error`: uniquely owned thread-safe secret-free `InstallCoordinatorError` confining inner errors across all `32` declared inner families and projecting into `InstallStageError` with by-move `UnconsumedInstallStageInputs` recovery (`SI-01` to `SI-20`, `IC-01` to `IC-08`, `XA-04`).
//! - `host_provisioning`: `pub(crate)` platform/artifact verification, atomic six-store-root creation/permissioning and migration, OS service lifecycle and consented firewall rules, reversible npm redirect with pre-change backup, and active 5-state end-to-end health probing (`SI-03` to `SI-08`, `SI-13`, `SI-14`, `SI-16` to `SI-18`, `IC-02`, `IC-03`, `IC-06` to `IC-08`).
//! - `concrete`: `Send`-future `IInstallStagePort::invoke` (`Fresh` and `ResumeByKey`) across all `7` `InstallOperationKind`s converging `VsCodeExtension` and `postinstall`-free `NpmBootstrap`, enforcing pre-decode acceptance, lease-fenced 9-checkpoint `idempotency-store-port`/`at-rest-cipher-port` custody, `SI-20` `CacheOnly` isolation vs. `FullNetworked` onboarding, and passing `install-stage-port/call` producer/consumer contract runners (`SI-01@v3` to `SI-20@v3`, `SI-15@v4`, `IC-01@v3` to `IC-08@v3`, `IC-07@v4`, `XA-03@v4`, `XA-04`).

pub mod settings;

pub mod declaration;

pub mod error;

pub(crate) mod host_provisioning;

pub mod concrete;
