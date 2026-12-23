//! Five-phase pre-fold DAG orchestrator, flat topological saga runner, and background lapsed-lease completer over `boundary-wrappers`, `protocol-products`, and all 46 upstream family-port (`*-port`) packages, excluding fixed canonical-format `canonical-codec`, concrete-only algebraic-capability packages, concretes, and adapters.
//!
//! Separates pre-run `ConfigurationRefusal`, `ServiceDeclarationRefusal`, and `CompositionRefusal` from the opaque runtime `OrchestratorError` carrying triggering stage attribution, compensation errors, typed reference downcasting without per-family wrappers, and consuming by-value unconsumed `SingleUseWrapper` move recovery across failed and unexecuted DAG stages with zero wrappers on `ReplayedFailure` (`IC-05`, `SI-10`, `XA-04`).
//!
//! Provides Phase (1) pre-parse JSON document size-ceiling and additive schema-version intake narrowing `serde_json::Value` on entry with total identifier spelling admission across all 46 upstream family ports (`XA-01`, `IC-05`, `IC-09`), alongside static and pre-fold `chain-port` service-read declaration collection and Phase (1) declaration-graph inner-selection cycle checking (`IC-05`, `SI-10`).
//!
//! Provides Phase (3) pre-construction topological DAG folding over declarations and plan parameters enforcing per-stage family `acceptance`, inner service-adapter form expectations, immutable `protocol-products` compatibility-suite alignment, single-use single-consumer uniqueness, stage crash-repetition admission, and `compensable`/`terminal`/`resumable` finality ordering (`IC-05`, `IC-09`, `SI-10`).
//!
//! Provides Phase (5) flat topological saga execution persisting run-level `IdempotencyScopeKind::SagaRun` checkpoints via `idempotency-store-port`, `at-rest-cipher-port`, and `clock-port` with reverse-topological compensation, finalizer execution, and drain-to-deadline lease abandonment without renewal (`XA-03`, `XA-04`, `SI-10`, `NF-R13`), plus background lapsed-lease reconciliation across `StageLeasesAndOutcomes` and `SagaRuns` driving all 18 irreversible family-port `reconcile` entrypoints and escalating unresolvable incidents via `operator-escalation-port` (`XA-03`, `XA-04`, `RO-05`).

pub mod completer;
pub mod declaration_graph;
pub mod error;
pub mod fold;
pub mod plan_intake;
pub mod saga_runner;
