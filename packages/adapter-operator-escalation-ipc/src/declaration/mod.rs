//! Static `OperatorEscalationMemberDeclaration`, least-authority inner `idempotency-store-port` and `clock-port` selections, and settings-bound declaration admission for `OperatorEscalationIdentifier::Ipc` (`OperatorEscalationFinalityMode::Resumable`).
//!
//! This declaration folder sits above [`crate::settings`] inside `adapter-operator-escalation-ipc` with zero OS, network, IPC, concrete, or vendor runtime calls, binding validated local IPC sink settings to `operator-escalation-port`'s canonical `OperatorEscalationIdentifier::Ipc` member declaration and least-authority inner selections.
//! It cross-references [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], [`clock_port::declaration`], [`idempotency_store_port::declaration`], and [`operator_escalation_port::declaration`].
//! Every admitted `IpcOperatorEscalationDeclaration` pairs `OperatorEscalationIdentifier::Ipc`'s canonical `Resumable` and `KeyDeduplicated` member declaration (admitting all six `OperatorEscalationAlertFormDescriptor` variants across `HostOnly`, `BaseEvm`, and `ChainPq` profiles with zero secret or single-use custody slots) with a namespace-confined `IdempotencyStoreIdentifier::Redb` stage-table selection whose in-flight lease duration covers the admitted IPC call deadline and a read-only `ClockIdentifier::OsClock` selection confined to `ClockAuthorityScope::WallAndMonotonicReadOnly`, refusing out-of-scope namespaces or deadline-exceeding leases as a distinct secret-free pre-fold declaration refusal separate from runtime family errors.
//!
//! Requirements:
//! - `XA-03@v2`
//! - `XA-04@v4`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero production `Default` on any production type):
//! - Holder-namespace confinement, lease-headroom, retention, and outcome-slot constants:
//!   - Adapter-scoped idempotency namespace constants: `OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX` (`"adapter.operator_escalation_ipc"`), `OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX` (`"adapter.operator_escalation_ipc."`), and `DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE` (`"adapter.operator_escalation_ipc.incidents"`). Rationale: requiring every admitted holder namespace to equal the exact adapter prefix or begin with its dot-delimited child prefix isolates operator-escalation deduplication keys from sibling adapters and workflows while preventing sibling-prefix collisions such as `"adapter.operator_escalation_ipc_other"`.
//!   - Recommended lease-headroom, outcome-retention, and slot-index constants: `ESCALATION_LEASE_DEADLINE_MULTIPLIER` (`2_u64`, doubling `settings.call_deadline_millis()` in `100..=60_000` ms to `200..=120_000` ms within `idempotency-store-port`'s `100..=3_600_000` ms lease bounds so healthy local IPC dispatches settle well before lease expiry), `DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS` (`86_400_000_u64`, `24` hours within `1_000..=31_536_000_000` ms so crash-recovery and operator-reconciliation retries observe `DeduplicatedReplay` without unbounded storage retention), and `ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX` (`0_u16`, fixed single-slot index for settled `OperatorEscalationReceiptProduct` encodings).
//! - Fixed inner `idempotency-store-port` selection over [`idempotency_store_port::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`operator_escalation_port::declaration`]:
//!   - `IpcEscalationIdempotencyStoreSelectionParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub idempotency_namespace: IdempotencyNamespace, pub timing_policy: RetentionAndLeasePolicy }`).
//!   - `IpcEscalationIdempotencyStoreSelection` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields), constructed exclusively via `IpcEscalationIdempotencyStoreSelection::try_new(params: IpcEscalationIdempotencyStoreSelectionParams) -> IpcEscalationIdempotencyStoreSelectionReturn` (`Result<IpcEscalationIdempotencyStoreSelection, IpcOperatorEscalationDeclarationError>`):
//!     Enforces holder-namespace confinement to `OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX` or `OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX`, then infallibly seals `identifier: IdempotencyStoreIdentifier::Redb`, `timing_policy: params.timing_policy`, and `plan_params` constructed via `IdempotencyStorePlanParams::from_operations` over `DerivedTablePlanParams` admitting solely `IdempotencyRecordTableKind::StageLeasesAndOutcomes` (never `SagaRuns`) and the four least-authority operations `AcquireStageLease`, `ResumeStageByKey`, `RenewStageLease`, and `SettleStageOutcome` (excluding `ClaimSingleUseOutputs`, `CheckpointSagaRun`, `ListLapsedRecords`, and `PurgeExpiredRecords`).
//!     Pairs those store parameters with `input_fingerprint_slot_form: InputFingerprintSlotForm::PublicProductEncoding { declared_max_encoded_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES }` and `outcome_record_form` constructed via `IdempotencyOutcomeRecordForm::from_single_output_slot` with `SettlementOutcomeRecordVersion::V1` and `OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams { slot_index: ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX, slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical) })`.
//!     Rationale: excluding `SagaRuns`, `ClaimSingleUseOutputs`, `CheckpointSagaRun`, `ListLapsedRecords`, and `PurgeExpiredRecords` applies least authority to the escalation adapter's store handle, and fixing the single settled output slot to `PublicCanonical` multi-use encodes the `XA-04` and `RO-05` invariant that escalated alerts and receipts carry zero `SecretWrapper`, zero `SecretCustodyClass::MemoryOnly` material, zero `SingleUseWrapper` custody slots, and zero stored errors.
//!     Exposes `pub const fn identifier(&self) -> IdempotencyStoreIdentifier` (`IdempotencyStoreIdentifier::Redb`), `pub const fn plan_params(&self) -> &IdempotencyStorePlanParams`, `pub const fn timing_policy(&self) -> RetentionAndLeasePolicy`, `pub const fn input_fingerprint_slot_form(&self) -> InputFingerprintSlotForm`, `pub const fn outcome_record_form(&self) -> &IdempotencyOutcomeRecordForm`, `pub const fn requires_single_use_custody(&self) -> bool` (`false`), and `pub const fn requires_secret_custody(&self) -> bool` (`false`).
//! - Fixed inner `clock-port` selection over [`clock_port::declaration`]:
//!   - `IpcEscalationClockSelection` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields), constructed infallibly via `IpcEscalationClockSelection::canonical() -> Self` with zero runtime validation checks and zero `unwrap`, `expect`, or `panic!`:
//!     Seals `identifier: ClockIdentifier::OsClock`, `required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly`, `required_request_forms: BTreeSet::from([ClockRequestForm::WallClockSample, ClockRequestForm::MonotonicSample])`, `expected_timestamp_forms: BTreeSet::from([ClockRequestForm::WallClockSample.expected_output_form(), ClockRequestForm::MonotonicSample.expected_output_form()])` (`{ ClockTimestampForm::WallClock, ClockTimestampForm::Monotonic }`), and `stage_plan_params: BTreeSet::from([ClockStagePlanParams { required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly, requested_form: ClockRequestForm::WallClockSample }, ClockStagePlanParams { required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly, requested_form: ClockRequestForm::MonotonicSample }])`.
//!     Rationale: wall-clock reads stamp receipt and lease timestamps while monotonic reads bound local IPC call deadlines without granting unnecessary `FreshnessWindowCheck` or `RetryBackoffWait` authority.
//!     Exposes `pub const fn identifier(&self) -> ClockIdentifier` (`ClockIdentifier::OsClock`), `pub const fn required_authority_scope(&self) -> ClockAuthorityScope` (`ClockAuthorityScope::WallAndMonotonicReadOnly`), `pub const fn required_request_forms(&self) -> &BTreeSet<ClockRequestForm>`, `pub const fn expected_timestamp_forms(&self) -> &BTreeSet<ClockTimestampForm>`, and `pub const fn stage_plan_params(&self) -> &BTreeSet<ClockStagePlanParams>`.
//! - Settings-bound adapter declaration and standalone four-slot declaration function over [`crate::settings`], [`operator_escalation_port::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`]:
//!   - `IpcOperatorEscalationDeclarationParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub settings: IpcOperatorEscalationSettings, pub idempotency_namespace: IdempotencyNamespace, pub timing_policy: RetentionAndLeasePolicy }`).
//!   - `IpcOperatorEscalationDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields):
//!     - Exposes infallible static family-declaration projection `pub fn canonical_member_declaration() -> OperatorEscalationMemberDeclaration` delegating to `OperatorEscalationIdentifier::Ipc.canonical_declaration()` (admitting all six `OperatorEscalationAlertFormDescriptor::ALL` variants across `HostOnly`, `BaseEvm`, and `ChainPq` protocol profiles, declaring `OperatorEscalationInnerDependencyKind::ALL` `{ IdempotencyStore, ProcessClock }`, `requires_cross_slot_relation == false`, `performs_irreversible_side_effect == true`, `OperatorEscalationFinalityMode::Resumable`, `EscalationCrashRepetition::KeyDeduplicated`, `can_fail_after_plan_admission == true`, and `refusal_can_follow_own_effect == false`).
//!     - Constructed via `IpcOperatorEscalationDeclaration::try_new(params: IpcOperatorEscalationDeclarationParams) -> IpcOperatorEscalationDeclarationReturn` (`Result<IpcOperatorEscalationDeclaration, IpcOperatorEscalationDeclarationError>`), validating holder-namespace confinement through `IpcEscalationIdempotencyStoreSelection::try_new` and enforcing `params.timing_policy.lease_duration_millis() >= params.settings.call_deadline_millis()` (so an in-flight local IPC dispatch still within its configured call deadline cannot lose its fencing lease mid-flight, `XA-03`) before sealing `settings`, `member_declaration`, `idempotency_store_selection`, and `clock_selection`.
//!     - Exposes `pub const fn identifier(&self) -> OperatorEscalationIdentifier` (`OperatorEscalationIdentifier::Ipc`), `pub const fn settings(&self) -> &IpcOperatorEscalationSettings`, `pub const fn member_declaration(&self) -> &OperatorEscalationMemberDeclaration`, `pub const fn idempotency_store_selection(&self) -> &IpcEscalationIdempotencyStoreSelection`, and `pub const fn clock_selection(&self) -> &IpcEscalationClockSelection`.
//!   - Standalone trusted four-slot declaration function `declare_ipc_operator_escalation` with named types `DeclareIpcOperatorEscalationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; fieldless struct `{}` supplying the `deps` slot with zero process-boundary handles), `DeclareIpcOperatorEscalationParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub idempotency_namespace: IdempotencyNamespace, pub timing_policy: RetentionAndLeasePolicy }`), `DeclareIpcOperatorEscalationSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub declaration: IpcOperatorEscalationDeclaration }`), `DeclareIpcOperatorEscalationReturn` (`Result<DeclareIpcOperatorEscalationSuccessReturn, IpcOperatorEscalationDeclarationError>`), and `DeclareIpcOperatorEscalationFn` (`fn(&DeclareIpcOperatorEscalationDeps, DeclareIpcOperatorEscalationParams, IpcOperatorEscalationSettings) -> DeclareIpcOperatorEscalationReturn`).
//! - Distinct pre-fold declaration refusal `IpcOperatorEscalationDeclarationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc`, secret-free, and separate from `operator-escalation-port`'s runtime family error and `IpcOperatorEscalationSettingsError`, `XA-03`, `XA-04`, `RO-05`):
//!   - `NamespaceOutsideAdapterScope` (holder idempotency namespace lies outside `OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX` and `OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX`) and `LeaseShorterThanCallDeadline { lease_duration_millis: u64, call_deadline_millis: u64 }` (idempotency lease duration is shorter than the admitted local IPC call deadline).
//! - `#[cfg(any(test, feature = "test-support"))]` `Option`-override builders (`*Overrides` deriving `Default` + `build_*` for every owned struct, defaulting `idempotency_namespace` to `DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE` and `timing_policy` to `call_deadline_millis * ESCALATION_LEASE_DEADLINE_MULTIPLIER` with `DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS`):
//!   - `IpcEscalationIdempotencyStoreSelectionParams`, `IpcEscalationIdempotencyStoreSelection`, `IpcEscalationClockSelection`, `IpcOperatorEscalationDeclarationParams`, `IpcOperatorEscalationDeclaration`, `DeclareIpcOperatorEscalationDeps`, `DeclareIpcOperatorEscalationParams`, and `DeclareIpcOperatorEscalationSuccessReturn`, plus the production-typed function mock `mock_declare_ipc_operator_escalation` implementing `DeclareIpcOperatorEscalationFn`.
//!
//! Branches (`IpcEscalationIdempotencyStoreSelection::try_new` and inspection accessors):
//! - `BRANCH-STORE-SELECTION-NAMESPACE-OUTSIDE-SCOPE`: Condition: `params.idempotency_namespace.as_str()` neither equals `OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX` (`"adapter.operator_escalation_ipc"`) nor starts with `OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX` (`"adapter.operator_escalation_ipc."`). Decision: rejects namespaces belonging to other adapters or workflows (including sibling prefixes lacking a dot delimiter) fail-closed ahead of `IdempotencyStorePlanParams` construction (`XA-03`). Dependency: `IdempotencyNamespace::as_str`. Outcome: returns `Err(IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope)`.
//! - `BRANCH-STORE-SELECTION-EXACT-ADAPTER-NAMESPACE`: Condition: `params.idempotency_namespace.as_str() == OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX`. Decision: admits the exact adapter-scoped namespace and infallibly constructs `IdempotencyStorePlanParams::from_operations` over `IdempotencyRecordTableKind::StageLeasesAndOutcomes` and `{ AcquireStageLease, ResumeStageByKey, RenewStageLease, SettleStageOutcome }` together with the `MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES` public fingerprint slot and `SettlementOutcomeRecordVersion::V1` `PublicCanonical` multi-use outcome-record form (`XA-03`, `XA-04`, `RO-05`). Dependency: `IdempotencyNamespace::as_str`, `IdempotencyStorePlanParams::from_operations`, `OutcomeOutputSlotDeclaration::from_valid_slot`, and `IdempotencyOutcomeRecordForm::from_single_output_slot`. Outcome: returns `Ok(IpcEscalationIdempotencyStoreSelection)`.
//! - `BRANCH-STORE-SELECTION-SCOPED-CHILD-NAMESPACE`: Condition: `params.idempotency_namespace.as_str().starts_with(OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX)`. Decision: admits a dot-delimited holder-scoped child namespace under `adapter.operator_escalation_ipc.` and infallibly constructs `IdempotencyStorePlanParams::from_operations` over `StageLeasesAndOutcomes` and the four least-authority operations together with the secret-free public fingerprint slot and `V1` `PublicCanonical` outcome-record form (`XA-03`, `XA-04`, `RO-05`). Dependency: `IdempotencyNamespace::as_str`, `IdempotencyStorePlanParams::from_operations`, `OutcomeOutputSlotDeclaration::from_valid_slot`, and `IdempotencyOutcomeRecordForm::from_single_output_slot`. Outcome: returns `Ok(IpcEscalationIdempotencyStoreSelection)`.
//! - `BRANCH-STORE-SELECTION-INSPECT`: Condition: validated `IpcEscalationIdempotencyStoreSelection` borrowed by shared reference. Decision: returns `IdempotencyStoreIdentifier::Redb` from `identifier`, private `&IdempotencyStorePlanParams` from `plan_params`, `RetentionAndLeasePolicy` from `timing_policy`, `InputFingerprintSlotForm::PublicProductEncoding { declared_max_encoded_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES }` from `input_fingerprint_slot_form`, private `&IdempotencyOutcomeRecordForm` from `outcome_record_form`, `false` from `requires_single_use_custody`, and `false` from `requires_secret_custody` without mutation. Dependency: none. Outcome: returns each fixed inner idempotency-store selection value or shared reference.
//!
//! Branches (`IpcEscalationClockSelection::canonical` and inspection accessors):
//! - `BRANCH-CLOCK-SELECTION-CANONICAL`: Condition: `IpcEscalationClockSelection::canonical()` invoked with zero runtime parameters. Decision: seals `ClockIdentifier::OsClock`, `ClockAuthorityScope::WallAndMonotonicReadOnly`, `{ ClockRequestForm::WallClockSample, ClockRequestForm::MonotonicSample }`, expected timestamp forms derived through `ClockRequestForm::expected_output_form`, and the two paired `ClockStagePlanParams` inside `IpcEscalationClockSelection` with zero runtime validation checks and zero `unwrap`, `expect`, or `panic!`. Dependency: `ClockRequestForm::expected_output_form`. Outcome: returns canonical `IpcEscalationClockSelection` by value.
//! - `BRANCH-CLOCK-SELECTION-INSPECT`: Condition: `IpcEscalationClockSelection` borrowed by shared reference. Decision: returns `ClockIdentifier::OsClock` from `identifier`, `ClockAuthorityScope::WallAndMonotonicReadOnly` from `required_authority_scope`, `&BTreeSet<ClockRequestForm>` from `required_request_forms`, `&BTreeSet<ClockTimestampForm>` from `expected_timestamp_forms`, and `&BTreeSet<ClockStagePlanParams>` from `stage_plan_params` without mutation. Dependency: none. Outcome: returns each fixed inner clock selection value or shared reference.
//!
//! Branches (`IpcOperatorEscalationDeclaration::canonical_member_declaration`, `try_new`, and inspection accessors):
//! - `BRANCH-CANONICAL-MEMBER-DECLARATION`: Condition: `IpcOperatorEscalationDeclaration::canonical_member_declaration()` invoked with zero runtime parameters. Decision: delegates directly to `OperatorEscalationIdentifier::Ipc.canonical_declaration()` with zero runtime validation checks and zero `unwrap`, `expect`, or `panic!`. Dependency: `OperatorEscalationIdentifier::canonical_declaration`. Outcome: returns canonical `OperatorEscalationMemberDeclaration` for `OperatorEscalationIdentifier::Ipc` (`Resumable`, `KeyDeduplicated`, all six `OperatorEscalationAlertFormDescriptor::ALL`, and `{ IdempotencyStore, ProcessClock }`).
//! - `BRANCH-DECLARATION-TRY-NEW-NAMESPACE-OUTSIDE-SCOPE`: Condition: `IpcEscalationIdempotencyStoreSelection::try_new` rejects `params.idempotency_namespace`. Decision: propagates the holder-namespace confinement refusal ahead of deadline comparison (`XA-03`). Dependency: `IpcEscalationIdempotencyStoreSelection::try_new`. Outcome: returns `Err(IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope)`.
//! - `BRANCH-DECLARATION-TRY-NEW-LEASE-SHORTER-THAN-DEADLINE`: Condition: `params.idempotency_namespace` passes confinement and `params.timing_policy.lease_duration_millis() < params.settings.call_deadline_millis()`. Decision: refuses a store lease shorter than the admitted local IPC call deadline so healthy in-flight escalation dispatches cannot suffer premature lease lapse (`XA-03`). Dependency: `IpcEscalationIdempotencyStoreSelection::try_new`, `RetentionAndLeasePolicy::lease_duration_millis`, and `IpcOperatorEscalationSettings::call_deadline_millis`. Outcome: returns `Err(IpcOperatorEscalationDeclarationError::LeaseShorterThanCallDeadline { lease_duration_millis: params.timing_policy.lease_duration_millis(), call_deadline_millis: params.settings.call_deadline_millis() })`.
//! - `BRANCH-DECLARATION-TRY-NEW-VALID`: Condition: `params.idempotency_namespace` passes confinement and `params.timing_policy.lease_duration_millis() >= params.settings.call_deadline_millis()`. Decision: binds `params.settings`, `Self::canonical_member_declaration()`, the admitted `IpcEscalationIdempotencyStoreSelection`, and `IpcEscalationClockSelection::canonical()` inside `IpcOperatorEscalationDeclaration`. Dependency: `IpcEscalationIdempotencyStoreSelection::try_new`, `IpcOperatorEscalationDeclaration::canonical_member_declaration`, `IpcEscalationClockSelection::canonical`, `RetentionAndLeasePolicy::lease_duration_millis`, and `IpcOperatorEscalationSettings::call_deadline_millis`. Outcome: returns `Ok(IpcOperatorEscalationDeclaration)`.
//! - `BRANCH-DECLARATION-INSPECT-PROPERTIES`: Condition: validated `IpcOperatorEscalationDeclaration` borrowed by shared reference. Decision: returns `OperatorEscalationIdentifier::Ipc` from `identifier`, `&IpcOperatorEscalationSettings` from `settings`, `&OperatorEscalationMemberDeclaration` from `member_declaration`, `&IpcEscalationIdempotencyStoreSelection` from `idempotency_store_selection`, and `&IpcEscalationClockSelection` from `clock_selection` without mutation. Dependency: none. Outcome: returns each declared property value or shared reference.
//!
//! Branches (`declare_ipc_operator_escalation`):
//! - `BRANCH-DECLARE-ADAPTER-REFUSED`: Condition: `IpcOperatorEscalationDeclaration::try_new` rejects `(payload, params.idempotency_namespace, params.timing_policy)` with `NamespaceOutsideAdapterScope` or `LeaseShorterThanCallDeadline`. Decision: delegates declaration construction to `IpcOperatorEscalationDeclaration::try_new` and propagates its secret-free pre-fold refusal unchanged (`XA-03`, `XA-04`, `RO-05`). Dependency: `IpcOperatorEscalationDeclaration::try_new`. Outcome: returns `Err(IpcOperatorEscalationDeclarationError)`.
//! - `BRANCH-DECLARE-ADAPTER-VALID`: Condition: `IpcOperatorEscalationDeclaration::try_new` admits `(payload, params.idempotency_namespace, params.timing_policy)`. Decision: wraps the sealed `IpcOperatorEscalationDeclaration` inside `DeclareIpcOperatorEscalationSuccessReturn`. Dependency: `IpcOperatorEscalationDeclaration::try_new`. Outcome: returns `Ok(DeclareIpcOperatorEscalationSuccessReturn { declaration })`.
//!
//! Branches (`IpcOperatorEscalationDeclarationError::fmt` for `std::fmt::Display` and `IpcOperatorEscalationDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `IpcOperatorEscalationDeclarationError` variant formatted through `std::fmt::Display`. Decision: exhaustive `match` with zero wildcard arms writes a secret-free diagnostic naming `operator_escalation_ipc` declaration, the required namespace prefix or millisecond values, and the safe corrective expectation without echoing sink endpoints, raw namespaces, secrets, or insecure bypasses (`XA-04`, `RO-05`). Dependency: `std::fmt::Formatter::write_fmt`. Outcome: writes the secret-free diagnostic and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: any `IpcOperatorEscalationDeclarationError` variant queried through `std::error::Error::source`. Decision: returns `None` because every pre-fold declaration refusal originates locally without wrapping a lower-level error. Dependency: none. Outcome: returns `None`.
//!
//! Branches (canonical ordering across `IpcEscalationIdempotencyStoreSelection`, `IpcEscalationClockSelection`, `IpcOperatorEscalationDeclaration`, and `IpcOperatorEscalationDeclarationError`):
//! - `BRANCH-ORDERED-DECLARATION-RECORDS`: Condition: `IpcEscalationIdempotencyStoreSelection`, `IpcEscalationClockSelection`, `IpcOperatorEscalationDeclaration`, or `IpcOperatorEscalationDeclarationError` values are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every record lexicographically across its declared fields and orders `IpcOperatorEscalationDeclarationError` deterministically in variant declaration order (`NamespaceOutsideAdapterScope` before `LeaseShorterThanCallDeadline`). Dependency: none. Outcome: returns deterministic `std::cmp::Ordering`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declaration;

pub use self::interface::{
    DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS, DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE,
    DeclareIpcOperatorEscalationDeps, DeclareIpcOperatorEscalationFn,
    DeclareIpcOperatorEscalationParams, DeclareIpcOperatorEscalationReturn,
    DeclareIpcOperatorEscalationSuccessReturn, ESCALATION_LEASE_DEADLINE_MULTIPLIER,
    ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX, IpcEscalationClockSelection,
    IpcEscalationIdempotencyStoreSelection, IpcEscalationIdempotencyStoreSelectionParams,
    IpcEscalationIdempotencyStoreSelectionReturn, IpcOperatorEscalationDeclaration,
    IpcOperatorEscalationDeclarationError, IpcOperatorEscalationDeclarationParams,
    IpcOperatorEscalationDeclarationReturn, OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX,
    OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeclareIpcOperatorEscalationDepsOverrides, DeclareIpcOperatorEscalationParamsOverrides,
    DeclareIpcOperatorEscalationSuccessReturnOverrides, IpcEscalationClockSelectionOverrides,
    IpcEscalationIdempotencyStoreSelectionOverrides,
    IpcEscalationIdempotencyStoreSelectionParamsOverrides,
    IpcOperatorEscalationDeclarationOverrides, IpcOperatorEscalationDeclarationParamsOverrides,
    build_declare_ipc_operator_escalation_deps, build_declare_ipc_operator_escalation_params,
    build_declare_ipc_operator_escalation_success_return, build_ipc_escalation_clock_selection,
    build_ipc_escalation_idempotency_store_selection,
    build_ipc_escalation_idempotency_store_selection_params,
    build_ipc_operator_escalation_declaration, build_ipc_operator_escalation_declaration_params,
    mock_declare_ipc_operator_escalation,
};

use std::collections::BTreeSet;
use std::fmt;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockStagePlanParams,
    ClockTimestampForm,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    InputFingerprintSlotForm, MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    RetentionAndLeasePolicy, SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams,
};
use operator_escalation_port::declaration::{
    MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES, OperatorEscalationIdentifier,
    OperatorEscalationMemberDeclaration,
};

use crate::settings::IpcOperatorEscalationSettings;

fn is_namespace_within_adapter_scope(namespace: &str) -> bool {
    namespace == OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX
        || namespace.starts_with(OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX)
}

impl IpcEscalationIdempotencyStoreSelection {
    /// Enforces holder-namespace confinement under [`OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX`] and seals the fixed least-authority `IdempotencyStoreIdentifier::Redb` stage-table selection (`XA-03`, `XA-04`, `RO-05`).
    pub fn try_new(
        params: IpcEscalationIdempotencyStoreSelectionParams,
    ) -> IpcEscalationIdempotencyStoreSelectionReturn {
        if !is_namespace_within_adapter_scope(params.idempotency_namespace.as_str()) {
            return Err(IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope);
        }

        let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: params.idempotency_namespace,
            timing_policy: params.timing_policy,
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::RenewStageLease,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
        });
        let input_fingerprint_slot_form = InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
        };
        let outcome_record_form =
            IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(
                    ValidOutcomeOutputSlotParams {
                        slot_index: ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX,
                        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                            MultiUseOutputCustodyMode::PublicCanonical,
                        ),
                    },
                ),
            });

        Ok(Self {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params,
            timing_policy: params.timing_policy,
            input_fingerprint_slot_form,
            outcome_record_form,
        })
    }

    /// Returns the fixed inner store identifier [`IdempotencyStoreIdentifier::Redb`].
    #[must_use]
    pub const fn identifier(&self) -> IdempotencyStoreIdentifier {
        self.identifier
    }

    /// Borrows the least-authority [`IdempotencyStorePlanParams`] scoping namespace, timing policy, `StageLeasesAndOutcomes`, and the four stage operations.
    #[must_use]
    pub const fn plan_params(&self) -> &IdempotencyStorePlanParams {
        &self.plan_params
    }

    /// Returns the admitted holder [`RetentionAndLeasePolicy`].
    #[must_use]
    pub const fn timing_policy(&self) -> RetentionAndLeasePolicy {
        self.timing_policy
    }

    /// Returns the public alert input-fingerprint slot form bound to [`MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES`].
    #[must_use]
    pub const fn input_fingerprint_slot_form(&self) -> InputFingerprintSlotForm {
        self.input_fingerprint_slot_form
    }

    /// Borrows the `V1` single-slot `PublicCanonical` settled receipt [`IdempotencyOutcomeRecordForm`].
    #[must_use]
    pub const fn outcome_record_form(&self) -> &IdempotencyOutcomeRecordForm {
        &self.outcome_record_form
    }

    /// Reports whether operator-escalation storage requires single-use custody (`false`).
    #[must_use]
    pub const fn requires_single_use_custody(&self) -> bool {
        false
    }

    /// Reports whether operator-escalation storage requires secret custody (`false`).
    #[must_use]
    pub const fn requires_secret_custody(&self) -> bool {
        false
    }
}

impl IpcEscalationClockSelection {
    /// Infallibly seals the fixed read-only `ClockIdentifier::OsClock` selection for wall-clock and monotonic sampling (`XA-03`).
    #[must_use]
    pub fn canonical() -> Self {
        let required_authority_scope = ClockAuthorityScope::WallAndMonotonicReadOnly;
        let required_request_forms = BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
        ]);
        let expected_timestamp_forms = BTreeSet::from([
            ClockRequestForm::WallClockSample.expected_output_form(),
            ClockRequestForm::MonotonicSample.expected_output_form(),
        ]);
        let stage_plan_params = BTreeSet::from([
            ClockStagePlanParams {
                required_authority_scope,
                requested_form: ClockRequestForm::WallClockSample,
            },
            ClockStagePlanParams {
                required_authority_scope,
                requested_form: ClockRequestForm::MonotonicSample,
            },
        ]);

        Self {
            identifier: ClockIdentifier::OsClock,
            required_authority_scope,
            required_request_forms,
            expected_timestamp_forms,
            stage_plan_params,
        }
    }

    /// Returns the fixed inner clock identifier [`ClockIdentifier::OsClock`].
    #[must_use]
    pub const fn identifier(&self) -> ClockIdentifier {
        self.identifier
    }

    /// Returns the fixed least-authority scope [`ClockAuthorityScope::WallAndMonotonicReadOnly`].
    #[must_use]
    pub const fn required_authority_scope(&self) -> ClockAuthorityScope {
        self.required_authority_scope
    }

    /// Borrows the ordered set of required [`ClockRequestForm`]s (`WallClockSample` and `MonotonicSample`).
    #[must_use]
    pub const fn required_request_forms(&self) -> &BTreeSet<ClockRequestForm> {
        &self.required_request_forms
    }

    /// Borrows the ordered set of expected [`ClockTimestampForm`]s (`WallClock` and `Monotonic`).
    #[must_use]
    pub const fn expected_timestamp_forms(&self) -> &BTreeSet<ClockTimestampForm> {
        &self.expected_timestamp_forms
    }

    /// Borrows the ordered set of paired [`ClockStagePlanParams`] governing wall-clock and monotonic reads.
    #[must_use]
    pub const fn stage_plan_params(&self) -> &BTreeSet<ClockStagePlanParams> {
        &self.stage_plan_params
    }
}

impl IpcOperatorEscalationDeclaration {
    /// Projects `OperatorEscalationIdentifier::Ipc`'s canonical `Resumable` and `KeyDeduplicated` member declaration infallibly (`XA-03`, `XA-04`, `RO-05`).
    #[must_use]
    pub fn canonical_member_declaration() -> OperatorEscalationMemberDeclaration {
        OperatorEscalationIdentifier::Ipc.canonical_declaration()
    }

    /// Validates holder-namespace confinement and lease-vs-deadline coverage (`lease_duration_millis >= call_deadline_millis`), then seals the adapter declaration (`XA-03`, `XA-04`, `RO-05`).
    pub fn try_new(
        params: IpcOperatorEscalationDeclarationParams,
    ) -> IpcOperatorEscalationDeclarationReturn {
        let idempotency_store_selection = IpcEscalationIdempotencyStoreSelection::try_new(
            IpcEscalationIdempotencyStoreSelectionParams {
                idempotency_namespace: params.idempotency_namespace,
                timing_policy: params.timing_policy,
            },
        )?;

        let lease_duration_millis = params.timing_policy.lease_duration_millis();
        let call_deadline_millis = params.settings.call_deadline_millis();
        if lease_duration_millis < call_deadline_millis {
            return Err(
                IpcOperatorEscalationDeclarationError::LeaseShorterThanCallDeadline {
                    lease_duration_millis,
                    call_deadline_millis,
                },
            );
        }

        Ok(Self {
            settings: params.settings,
            member_declaration: Self::canonical_member_declaration(),
            idempotency_store_selection,
            clock_selection: IpcEscalationClockSelection::canonical(),
        })
    }

    /// Returns the fixed member identifier [`OperatorEscalationIdentifier::Ipc`].
    #[must_use]
    pub const fn identifier(&self) -> OperatorEscalationIdentifier {
        self.member_declaration.identifier()
    }

    /// Borrows the admitted local IPC sink [`IpcOperatorEscalationSettings`].
    #[must_use]
    pub const fn settings(&self) -> &IpcOperatorEscalationSettings {
        &self.settings
    }

    /// Borrows the canonical `Resumable` [`OperatorEscalationMemberDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &OperatorEscalationMemberDeclaration {
        &self.member_declaration
    }

    /// Borrows the fixed least-authority [`IpcEscalationIdempotencyStoreSelection`].
    #[must_use]
    pub const fn idempotency_store_selection(&self) -> &IpcEscalationIdempotencyStoreSelection {
        &self.idempotency_store_selection
    }

    /// Borrows the fixed least-authority [`IpcEscalationClockSelection`].
    #[must_use]
    pub const fn clock_selection(&self) -> &IpcEscalationClockSelection {
        &self.clock_selection
    }
}

/// Standalone trusted four-slot declaration function binding admitted [`IpcOperatorEscalationSettings`] to `OperatorEscalationIdentifier::Ipc`'s canonical declaration and fixed inner store/clock selections (`XA-03`, `XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-DECLARE-ADAPTER-VALID, BRANCH-DECLARE-ADAPTER-REFUSED
/// // Contract: declare_ipc_operator_escalation admits confined namespaces with leases covering call_deadline_millis and propagates NamespaceOutsideAdapterScope or LeaseShorterThanCallDeadline unchanged.
/// // Arrange: fieldless deps, admitted local IPC settings (5_000 ms deadline), a valid params pair, and an out-of-scope params pair.
/// // Act: invoke declare_ipc_operator_escalation on both valid and out-of-scope params.
/// // Assert: valid params return Ok(DeclareIpcOperatorEscalationSuccessReturn) for OperatorEscalationIdentifier::Ipc; out-of-scope returns Err(NamespaceOutsideAdapterScope).
/// use adapter_operator_escalation_ipc::declaration::{
///     DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS, DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE,
///     DeclareIpcOperatorEscalationDeps, DeclareIpcOperatorEscalationParams,
///     IpcOperatorEscalationDeclarationError, declare_ipc_operator_escalation,
/// };
/// use adapter_operator_escalation_ipc::settings::{
///     EscalationSinkEndpoint, EscalationSinkEndpointParams, EscalationSinkTransportKind,
///     IpcOperatorEscalationDefaultSettingsParams, IpcOperatorEscalationSettings,
///     IpcOperatorEscalationSettingsSchemaVersion,
/// };
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use operator_escalation_port::declaration::OperatorEscalationIdentifier;
///
/// // Arrange
/// let deps = DeclareIpcOperatorEscalationDeps {};
/// let endpoint = EscalationSinkEndpoint::try_new(EscalationSinkEndpointParams {
///     transport: EscalationSinkTransportKind::UnixDomainSocket,
///     address: "/run/chaintorrent/escalation.sock".to_owned(),
/// })?;
/// let settings = IpcOperatorEscalationSettings::new_with_defaults(
///     IpcOperatorEscalationDefaultSettingsParams {
///         schema_version: IpcOperatorEscalationSettingsSchemaVersion::V1,
///         sink_endpoint: endpoint,
///     },
/// );
/// let policy = RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
///     lease_duration_millis: 10_000,
///     retention_duration_millis: DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS,
/// })?;
/// let valid_params = DeclareIpcOperatorEscalationParams {
///     idempotency_namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE.to_owned(),
///     })?,
///     timing_policy: policy,
/// };
/// let invalid_params = DeclareIpcOperatorEscalationParams {
///     idempotency_namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "adapter.other_service.stage".to_owned(),
///     })?,
///     timing_policy: policy,
/// };
///
/// // Act
/// let admitted = declare_ipc_operator_escalation(&deps, valid_params, settings.clone())?;
/// let refused = declare_ipc_operator_escalation(&deps, invalid_params, settings);
///
/// // Assert
/// assert_eq!(admitted.declaration.identifier(), OperatorEscalationIdentifier::Ipc);
/// assert_eq!(refused, Err(IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn declare_ipc_operator_escalation(
    deps: &DeclareIpcOperatorEscalationDeps,
    params: DeclareIpcOperatorEscalationParams,
    payload: IpcOperatorEscalationSettings,
) -> DeclareIpcOperatorEscalationReturn {
    let DeclareIpcOperatorEscalationDeps {} = *deps;
    let declaration =
        IpcOperatorEscalationDeclaration::try_new(IpcOperatorEscalationDeclarationParams {
            settings: payload,
            idempotency_namespace: params.idempotency_namespace,
            timing_policy: params.timing_policy,
        })?;

    tracing::debug!(
        member = declaration.identifier().name(),
        idempotency_store = declaration
            .idempotency_store_selection()
            .identifier()
            .name(),
        clock = declaration.clock_selection().identifier().name(),
        call_deadline_millis = declaration.settings().call_deadline_millis(),
        lease_duration_millis = declaration
            .idempotency_store_selection()
            .timing_policy()
            .lease_duration_millis(),
        "IPC operator escalation adapter declaration admitted"
    );

    Ok(DeclareIpcOperatorEscalationSuccessReturn { declaration })
}

const _: DeclareIpcOperatorEscalationFn = declare_ipc_operator_escalation;

impl fmt::Display for IpcOperatorEscalationDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NamespaceOutsideAdapterScope => write!(
                f,
                "operator_escalation_ipc declaration refused: holder idempotency namespace must equal '{OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX}' or begin with '{OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX}'",
            ),
            Self::LeaseShorterThanCallDeadline {
                lease_duration_millis,
                call_deadline_millis,
            } => write!(
                f,
                "operator_escalation_ipc declaration refused: idempotency lease duration ({lease_duration_millis} ms) must be at least the admitted call deadline ({call_deadline_millis} ms)",
            ),
        }
    }
}

impl std::error::Error for IpcOperatorEscalationDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NamespaceOutsideAdapterScope | Self::LeaseShorterThanCallDeadline { .. } => None,
        }
    }
}
