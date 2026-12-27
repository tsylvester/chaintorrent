//! In-process write-path irreversible package-resolution stage concrete package implementing `resolution-stage-port` for `ResolutionStageIdentifier::HedgedResolution` (`PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-03@v3`, `XA-04`) over `boundary-wrappers`, `protocol-products`, `resolution-stage-port`, all `12` declared `ResolutionInnerFamilySlot` ports (including `consumption-stage-port` and `chain-port`), `hashing-port`, and `chain-forms-port`, carrying zero sibling-concrete or peer-stage production dependencies and zero `tracing` or `telemetry-capture` dependency.
//!
//! Planned flat child node folders (`settings`, `declaration`, `error`, `hedged_resolver`, `grant_and_prefetch`, `concrete`):
//! - `settings`: untrusted JSON configuration admission for hedge delay, bounded grant-wait budget, health-probe deadline, grant batch size, prefetch concurrency, outage packument version ceiling, and `DefaultHedged`/`CacheOnly` policy, paired with `fuzz/fuzz_targets/settings.rs` (`XA-01`, `PR-03`, `PR-09` to `PR-11`, `LC-12`, `SI-13`, `SI-20`).
//! - `declaration`: static `ResolutionStageMemberDeclaration` for `ResolutionStageIdentifier::HedgedResolution` matching `ResolutionStageMemberDeclaration::for_member` across both operating modes, `5` operations, `134` input forms, `90` output forms, `10` cross-slot relations, all `12` `ResolutionInnerFamilySlot`s (including `ConsumptionStage`), `Compensable`/`Resumable` finality, and `LeaseFencedReconcileOnLapse` (`IC-05`, `PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
//! - `error`: uniquely owned thread-safe secret-free `HedgedResolutionError` confining inner errors across all `12` declared inner families (including `consumption-stage-port` and `chain-port/quorum_view`) plus `hashing-port` and `chain-forms-port`, projecting into `ResolutionStageError` with by-move `ResolutionStageUnconsumedSingleUseInputs` recovery and `MAX_GRANT_REQUEST_BATCH_SIZE` fallback (`PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-04`).
//! - `hedged_resolver`: `pub(crate)` `ResolvePackage` (`SI-20` `CacheOnly` `[LocalPlaintextCas, IngestSource]` zero-remote-traffic bypass vs. `DefaultHedged` strict 5-stage hedged `PR-03` source order via `clock-port` timers, `PR-06` plaintext CAS isolation, `PR-07` authenticated `consumption-stage-port` decryption gate, `PR-08` non-blocking upstream serve, dead-root marking, and bounded grant-wait fallback when ingest is unavailable) and `SynthesizeOutagePackument` (`PR-09` zero-metadata-store synthesis failing closed on competing alias roots) (`PR-03`, `PR-06` to `PR-09`, `SI-20`).
//! - `grant_and_prefetch`: `pub(crate)` lease-fenced `EnqueueGrantRequestBatch` (`PR-10`/`LC-12` batched free grants `<= 256`, `$0.00` `Base` guard, key/relayer queuing, skip held/absent/dead, priced notice-only zero-tx, zero-authorization open state, `SignedIntentProduct` custody), lease-fenced `PrefetchSetMatch` (`PR-11` concurrency/bandwidth/metered/battery/quota deferral, pin/seed, `SET_MATCH` refetch), and `EvaluateIndependenceHealth` (`PR-12` per-asset/project independence and `SI-13` active end-to-end health probes) (`PR-10` to `PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-03`).
//! - `concrete`: `Send`-future `IResolutionStagePort::invoke` (`Fresh` and `ResumeByKey`) across all `5` `ResolutionStageOperationKind`s over `hedged_resolver` and `grant_and_prefetch`, enforcing pre-decode acceptance, `SI-20` cache-only isolation, `FencingToken` lease verification and data-only `ObservedSettlementOutcome` settlement via `idempotency-store-port`, lock-free `.await`, and passing `resolution-stage-port/call` producer/consumer contract runners (`PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-03@v3`, `XA-04`).

pub mod settings;

pub mod declaration;

pub mod error;

pub(crate) mod hedged_resolver;

pub(crate) mod grant_and_prefetch;

pub mod concrete;
