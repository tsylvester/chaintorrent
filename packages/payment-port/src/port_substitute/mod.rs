//! Stateful in-memory `IPaymentPort` substitute simulating lock expiry, insufficient balance, and settled release alongside the reusable port-contract runner over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::call`], [`crate::reconcile`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], and [`idempotency_store_port::port_substitute`].
//!
//! This `test-support` family-port folder sits at the top of `payment-port` behind `#[cfg(any(test, feature = "test-support"))]` with zero concrete, adapter, vendor, wallet, RPC, DEX, or exchange-rate oracle dependencies (`BS28`), zero direct operating-system clock, entropy, or network calls, and zero mock variants added to `PaymentIdentifier`.
//! It provides `PaymentPortSubstitute` (an explicit-state, virtual-clock-driven `IPaymentPort` substitute enforcing `CAIP-19` `bytes64` `payment_asset_id` admission (`BS28`), buyer-funded nonzero balances (`RO-02`), bounded published lock expiry (`LC-10`), delivery-gated settlement release and explicit `IntentNonce` and interval-counter replay protection (`LC-05`), `DeadlineLapsed` and `Base` `B_freeze` `FreezeCutover` auto-refunds (`LC-05`, `LC-10`), monotonic `FencingToken` resume semantics (`XA-03`), and single-use `SignedIntentProduct` move recovery on pre-effect and value refusals) alongside `PaymentSubstituteSubjectFactory` and the reusable `run_payment_port_contract` runner (executed over `PaymentPortSubstitute` in `payment-port` tests and over real `native` and `contract_asset` adapters against deterministic fixtures and out-of-band live services).
//!
//! Requirements:
//! - `LC-05`
//! - `LC-10`
//! - `RO-02`
//! - `XA-03`
//! - `BS28`
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across every closed enum's variants, zero production `Default` implementations, and zero per-function return wrapper structs):
//! - Bounded setup and key-width constants:
//!   - `SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES: usize = 32` (`256`-bit `SecretFormDescriptor::WrappingKey` byte length required for deterministic `KMAC256` `KeyedDigest` settlement digests under `PAYMENT_KEYED_DIGEST_CUSTOMIZATION` from [`crate::declaration`] and [`boundary_wrappers::secret_wrapper`]).
//!   - `MIN_SUBSTITUTE_UNIX_SECONDS: u64 = 1` (minimum nonzero virtual chain clock timestamp refusing uninitialized zero timestamps while remaining below every caller-supplied lock creation time until explicitly advanced).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending derived `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zeroed memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`), each returning its named `*AdmissionReturn` alias over `PaymentSubstituteSetupError`:
//!   - `PaymentSubstituteDomain` (`PaymentSubstituteDomainAdmissionReturn`; `Domain`, `ServiceState`, `ContractCheck`, spellings `"domain"`, `"service_state"`, `"contract_check"`, wire codes `1_u8..=3_u8`) typing unknown-spelling and unknown-wire-code refusals without storing closed-set names as text.
//!   - `PaymentSubstituteServiceState` (`PaymentSubstituteServiceStateAdmissionReturn`; `Healthy`, `BackendOffline`, `PolicyRefused`, `InFlightTimedOut`, `NotificationDropped`, `FreezeCutoverActive`, spellings `"healthy"`, `"backend_offline"`, `"policy_refused"`, `"in_flight_timed_out"`, `"notification_dropped"`, `"freeze_cutover_active"`, wire codes `1_u8..=6_u8`):
//!     Declares explicit initial and transitionable outer-edge refusal, timeout, post-settlement notification-loss, and `Base` `B_freeze` cutover states that no valid request payload reaches on its own without adding mock variants to `PaymentIdentifier`.
//!   - `PaymentPortContractCheck` (`PaymentPortContractCheckAdmissionReturn`; `BaselineProducerAndConsumer`, `InsufficientBalanceAndFunding`, `DeliveryGatedReleaseAndReplay`, `LapsedDeadlineExpiryRefund`, `FreezeCutoverRefundPolicy`, `UnboundPaymentAssetRefusal`, `LockStatusAndKeyOnlyResume`, `LapsedLeaseReconciliation`, spellings `"baseline_producer_and_consumer"` through `"lapsed_lease_reconciliation"`, wire codes `1_u8..=8_u8`) naming every behavioral and reconciliation invariant verified by `run_payment_port_contract`.
//! - Deterministic account-balance key (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`):
//!   - `PaymentAccountAssetKey { pub principal: PrincipalId, pub asset_key: [u8; BYTES64_IDENTIFIER_BYTES] }` keying `BTreeMap<PaymentAccountAssetKey, u128>` balances deterministically over `PrincipalId` (`Ord`) and the decoded `CAIP-19` `bytes64` `asset_id` from [`protocol_products::deployment_identity`].
//! - Uniquely owned secret-free thread-safe error types and named two-arm return aliases (`Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - `PaymentSubstituteSetupError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, delegating `Error::source` solely on `Declaration` and `InvalidInitialBalancePrincipal`):
//!     Enumerates `Declaration(PaymentDeclarationError)`, `UnknownIdentifierName { domain: PaymentSubstituteDomain, unrecognized_name: String }`, `UnknownWireCode { domain: PaymentSubstituteDomain, wire_code: u8 }`, `ZeroInitialTimestamp`, `InvalidDigestKeyForm { actual_form: SecretFormDescriptor }`, `AllZeroDigestKeyMaterial`, `UnadmittedInitialBalanceAsset { asset_key: [u8; BYTES64_IDENTIFIER_BYTES] }`, `InvalidInitialBalancePrincipal(DeploymentIdentityError)`, `MissingChainIdForNamespace { chain_namespace: Caip2ChainNamespace }`, `ChainIdNamespaceMismatch { map_namespace: Caip2ChainNamespace, chain_namespace: Caip2ChainNamespace }`, and `InvertedAmountBounds { min_payment_amount: CheckedPaymentAmount, max_payment_amount: CheckedPaymentAmount }`.
//!     Paired with `PaymentPortSubstituteTryNewReturn = Result<PaymentPortSubstitute, PaymentSubstituteSetupError>` and `PaymentSubstituteSubjectFactoryTryNewReturn = Result<PaymentSubstituteSubjectFactory, PaymentSubstituteSetupError>`.
//!   - `PaymentSubstituteControlError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, delegating `Error::source` solely on `InvalidBalancePrincipal` and `InvalidSeededOperation`):
//!     Enumerates `VirtualClockOverflow { current_unix_seconds: u64, delta_seconds: u64 }`, `UnadmittedBalanceAsset { asset_key: [u8; BYTES64_IDENTIFIER_BYTES] }`, `InvalidBalancePrincipal(DeploymentIdentityError)`, `TargetLockNotFound { lock_id: PaymentLockId }`, `InvalidSeededOperation(PaymentDeclarationError)`, and `SeededOperationParametersMismatch { operation_kind: PaymentOperationKind }`.
//!     Paired with `AdvancePaymentClockReturn = Result<PaymentClockAdvanced, PaymentSubstituteControlError>`, `SetPaymentAccountBalanceReturn = Result<PaymentAccountBalanceUpdated, PaymentSubstituteControlError>`, `SetPaymentSettlementTierReturn = Result<PaymentSettlementTierUpdated, PaymentSubstituteControlError>`, and `SeedResumablePaymentReturn = Result<ResumablePaymentSeeded, PaymentSubstituteControlError>`.
//!   - `PaymentSubstituteMemberError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Error::source` delegating solely on `DigestDerivationFailed` and `OutcomeEnvelopeConstructionFailed`), boxed inside `PaymentError` as opaque `PaymentOpaqueMemberError` (recoverable by reference via `PaymentError::downcast_member_source::<PaymentSubstituteMemberError>()`):
//!     - Outer-edge service-state and policy variants: `SettlementBackendUnavailable { operation_kind: PaymentOperationKind }`, `AdapterPolicyRefused { operation_kind: PaymentOperationKind }`, `InFlightSettlementTimeout { operation_kind: PaymentOperationKind }`, `PostSettlementNotificationLost { operation_kind: PaymentOperationKind }`, `FreezeCutoverBlocksOperation { operation_kind: PaymentOperationKind }`, `UnboundPaymentAsset { member_id: PaymentIdentifier }`, `SettlementTierBelowMinimum { observed_tier: SettlementTierIdentifier, minimum_tier: SettlementTierIdentifier }`, and `SupersededFencingToken { presented: FencingToken, current_grant: FencingToken }`.
//!     - Balance and lock-lifecycle variants: `InsufficientBuyerBalance { available_minor_units: u128, required_minor_units: u128 }`, `LockAlreadyExists { lock_id: PaymentLockId }`, `LockNotFound { lock_id: PaymentLockId }`, `LockAlreadyTerminal { lock_id: PaymentLockId, lifecycle_state: PaymentLockLifecycleState }`, `LockConstraintMismatch { lock_id: PaymentLockId, mismatched_slot: PaymentReceiptSlot }`, `LockExpired { lock_id: PaymentLockId, expires_at_unix_seconds: u64, observed_at_unix_seconds: u64 }`, and `LockNotYetLapsed { lock_id: PaymentLockId, expires_at_unix_seconds: u64, observed_at_unix_seconds: u64 }`.
//!     - Replay, resume, overflow, and digest/outcome variants: `IntentNonceReplayed { chain_id: u64, intent_nonce: IntentNonce }`, `DeliveryIntervalReplayed { old_interval: u64, new_interval: u64 }`, `UnknownLockForResume { lock_id: PaymentLockId, operation_kind: PaymentOperationKind }`, `BalanceOverflow`, `DigestDerivationFailed(SecretWrapperError)`, and `OutcomeEnvelopeConstructionFailed(IdempotencyPrimitiveError)`.
//!   - `PaymentPortContractViolation` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, delegating `Error::source` on `SubjectPreparation`, `DriverFailure`, `BaselineContract`, `Composition`, `UnexpectedPaymentError`, `ReconcileFailure`, `IdempotencyStoreSetup`, `IdempotencyStore`, and `IdempotencyStoreControl`):
//!     - Runner setup, harness, baseline, and composition-error variants: `ZeroInitialTimestampConfigured`, `InvalidIdempotencyWrappingKey { actual_form: SecretFormDescriptor }`, `AllZeroIdempotencyWrappingKey`, `SubjectPreparation { check: PaymentPortContractCheck, source: Box<PaymentError> }`, `DriverFailure { check: PaymentPortContractCheck, source: Box<PaymentError> }`, `BaselineContract(Box<PaymentContractViolation>)`, and `Composition { check: PaymentPortContractCheck, source: Box<PaymentCompositionRefusal> }`.
//!     - Payment, reconciliation, and idempotency-store error variants: `UnexpectedPaymentError { check: PaymentPortContractCheck, operation_kind: PaymentOperationKind, source: Box<PaymentError> }`, `ReconcileFailure { check: PaymentPortContractCheck, source: Box<PaymentReconcileError> }`, `IdempotencyStoreSetup { check: PaymentPortContractCheck, source: IdempotencyStoreSubstituteSetupError }`, `IdempotencyStore { check: PaymentPortContractCheck, source: Box<IdempotencyStoreError> }`, and `IdempotencyStoreControl { check: PaymentPortContractCheck, source: IdempotencyStoreSubstituteControlError }`.
//!     - Refusal and single-use recovery variants: `ExpectedRefusalMissing { check: PaymentPortContractCheck, operation_kind: PaymentOperationKind }`, `WrongRefusalDisposition { check: PaymentPortContractCheck, operation_kind: PaymentOperationKind, expected_disposition: PaymentDisposition, actual_disposition: PaymentDisposition }`, `MissingUnconsumedInputRecovery { check: PaymentPortContractCheck, operation_kind: PaymentOperationKind }`, and `UnexpectedUnconsumedInputsOnResume { check: PaymentPortContractCheck, operation_kind: PaymentOperationKind }`.
//!     - Balance, snapshot, state, and reconciliation-assertion variants: `StateInvariantMismatch { check: PaymentPortContractCheck, operation_kind: PaymentOperationKind }`, `BalanceInvariantMismatch { check: PaymentPortContractCheck, expected_minor_units: u128, actual_minor_units: u128 }`, `SnapshotInvariantMismatch { check: PaymentPortContractCheck, expected_state: PaymentLockLifecycleState, actual_state: PaymentLockLifecycleState }`, and `ReconciliationOutcomeMismatch { check: PaymentPortContractCheck, operation_kind: PaymentOperationKind }`.
//! - Stateful in-memory substitute `PaymentPortSubstitute` (`Clone`, metadata-only `std::fmt::Debug`, `Send + Sync + 'static`) implementing `IPaymentPort` from [`crate::port`]:
//!   - Constructed via `PaymentPortSubstitute::try_new(params: PaymentPortSubstituteConstructorParams) -> PaymentPortSubstituteTryNewReturn` over `PaymentPortSubstituteConstructorParams { pub declaration: PaymentMemberDeclaration, pub initial_state: PaymentSubstituteServiceState, pub initial_unix_seconds: u64, pub observed_settlement_tier: SettlementTierIdentifier, pub default_unseeded_buyer_balance: u128, pub initial_balances: std::collections::BTreeMap<PaymentAccountAssetKey, u128>, pub digest_key: SecretWrapper }` (`Clone`, form-descriptor-only `Debug`, `PartialEq`, `Eq`).
//!   - Synchronizes mutable state under one single owning `Arc<std::sync::Mutex<...>>` (recovering poisoned guards via `std::sync::PoisonError::into_inner` with zero `unwrap`/`expect`/`panic!` and dropping the guard before returning `Box::pin(std::future::ready(...))` so zero lock guard ever spans `.await`), maintaining deterministic `BTreeMap` and `BTreeSet` tables for `active_state`, `current_unix_seconds`, `observed_settlement_tier`, `balances`, `locks`, `executions`, `resumable_templates`, `spent_intent_replay_keys` (keyed strictly by `(Caip2ChainId, PrincipalId, IntentNonce)`, never signature bytes), and `spent_delivery_intervals` (keyed by `(Caip2ChainId, EntitlementIdFormDescriptor, Vec<u8>, u64, u64)` holding the decoded `EvmUint256` or `ProtocolBytes64` entitlement bytes from `EntitlementId::decode_receipt` alongside `(old_interval, new_interval)` because `EntitlementId` omits `Ord`).
//!   - Emits direct workspace `tracing` spans (`"payment_port_substitute_invoke"` and `"payment_port_substitute_inspect_lock_status"`) carrying `member_id`, `operation_kind`, `service_state`, `call_deadline_millis`, and run/stage `execution_scope` plus `fencing_token` with zero raw secret or signed-intent bytes, structured outcome events, and setting-named events for `"payment_plan_params.call_deadline_millis"` and `"payment_plan_params.max_lock_expiry_window_seconds"`.
//!   - Fixed three-argument control and inspection methods (`(&self, params, payload)`):
//!     - `transition_service_state(&self, params: TransitionPaymentServiceStateParams, payload: TransitionPaymentServiceStatePayload) -> PaymentServiceStateTransitioned` (`TransitionPaymentServiceStateParams { pub target_state: PaymentSubstituteServiceState }`, fieldless `TransitionPaymentServiceStatePayload {}`, returning `PaymentServiceStateTransitioned { pub previous_state: PaymentSubstituteServiceState, pub active_state: PaymentSubstituteServiceState }`).
//!     - `advance_virtual_clock(&self, params: AdvancePaymentClockParams, payload: AdvancePaymentClockPayload) -> AdvancePaymentClockReturn` (`AdvancePaymentClockParams { pub delta_seconds: u64 }`, fieldless `AdvancePaymentClockPayload {}`, advancing `current_unix_seconds` via `u64::checked_add` without wall-clock sleeps and returning `PaymentClockAdvanced { pub previous_unix_seconds: u64, pub current_unix_seconds: u64 }`).
//!     - `set_account_balance(&self, params: SetPaymentAccountBalanceParams, payload: SetPaymentAccountBalancePayload) -> SetPaymentAccountBalanceReturn` (`SetPaymentAccountBalanceParams { pub account_key: PaymentAccountAssetKey, pub minor_units: u128 }`, fieldless `SetPaymentAccountBalancePayload {}`, returning `PaymentAccountBalanceUpdated { pub previous_balance_minor_units: u128, pub current_balance_minor_units: u128 }`).
//!     - `set_observed_settlement_tier(&self, params: SetPaymentSettlementTierParams, payload: SetPaymentSettlementTierPayload) -> SetPaymentSettlementTierReturn` (`SetPaymentSettlementTierParams { pub settled_tier: SettlementTierIdentifier, pub target_lock_id: Option<PaymentLockId> }`, fieldless `SetPaymentSettlementTierPayload {}`, returning `PaymentSettlementTierUpdated { pub previous_tier: SettlementTierIdentifier, pub active_tier: SettlementTierIdentifier }`).
//!     - `seed_resumable_lock_operation(&self, params: SeedResumablePaymentParams, payload: SeedResumablePaymentPayload) -> SeedResumablePaymentReturn` over fieldless `SeedResumablePaymentPayload {}` and `SeedResumablePaymentParams` (`execution_key`, `input_fingerprint`, `input_form`, `lock_id`, `payment_asset_id`, `amount`, `buyer_principal`, `seller_principal`, `entitlement_id`, `deployment_id`, `expiry_window`, optional `old_interval`/`new_interval`, optional `refund_trigger`, and optional `pre_recorded_observed_failure: Option<ObservedSettlementOutcome>`).
//!       Returns `ResumablePaymentSeeded { pub lock_id: PaymentLockId, pub operation_kind: PaymentOperationKind }` so `reconcile_payment_lease` tests exercise `ResumeByKey` re-execution and `ReplayedFailure` deterministically after simulated crashes.
//!     - `inspect_substitute_snapshot(&self, params: InspectPaymentSubstituteParams, payload: InspectPaymentSubstitutePayload) -> PaymentSubstituteSnapshot` (`InspectPaymentSubstituteParams { pub account_filter: Option<PaymentAccountAssetKey>, pub lock_filter: Option<PaymentLockId> }`, fieldless `InspectPaymentSubstitutePayload {}`, projecting secret-free `declaration`, `active_state`, `current_unix_seconds`, `observed_settlement_tier`, `default_unseeded_buyer_balance`, `tracked_account_count`, `tracked_lock_count`, `spent_intent_nonce_count`, `spent_delivery_interval_count`, `queried_account_balance`, and `queried_lock_snapshot`).
//! - Cohesive `dyn`-compatible port-contract harness, `PaymentSubstituteSubjectFactory`, reusable `run_payment_port_contract`, and `mock.rs` builders:
//!   - `IPaymentPortContractDriver: Send + Sync` (`SharedPaymentPortContractDriver = std::sync::Arc<dyn IPaymentPortContractDriver>`) declaring fixed three-argument environment-control methods:
//!     - `advance_settlement_clock(&self, params: AdvancePortContractClockParams, payload: AdvancePortContractClockPayload) -> AdvancePortContractClockReturn` (`Result<u64, PaymentError>` over `AdvancePortContractClockParams { pub delta_seconds: u64 }` and fieldless `AdvancePortContractClockPayload {}`).
//!     - `configure_buyer_balance(&self, params: ConfigurePortContractBalanceParams, payload: ConfigurePortContractBalancePayload) -> ConfigurePortContractBalanceReturn` (`Result<u128, PaymentError>` over `ConfigurePortContractBalanceParams { pub account_key: PaymentAccountAssetKey, pub minor_units: u128 }` and fieldless `ConfigurePortContractBalancePayload {}`).
//!     - `query_account_balance(&self, params: QueryPortContractBalanceParams, payload: QueryPortContractBalancePayload) -> QueryPortContractBalanceReturn` (`Result<u128, PaymentError>` over `QueryPortContractBalanceParams { pub account_key: PaymentAccountAssetKey }` and fieldless `QueryPortContractBalancePayload {}`).
//!   - `IPaymentPortContractSubjectFactory: Send + Sync` (`SharedPaymentPortContractSubjectFactory = std::sync::Arc<dyn IPaymentPortContractSubjectFactory>`) declaring `prepare_port_contract_subject(&self, params: PreparePaymentPortContractSubjectParams, payload: PreparePaymentPortContractSubjectPayload) -> PreparePaymentPortContractSubjectReturn` (`Result<PreparedPaymentPortContractSubject, PaymentError>` over `PreparePaymentPortContractSubjectParams { pub initial_unix_seconds: u64, pub default_unseeded_buyer_balance: u128 }`, fieldless `PreparePaymentPortContractSubjectPayload {}`, and `PreparedPaymentPortContractSubject { pub declaration: PaymentMemberDeclaration, pub port: SharedPaymentPort, pub chain_ids_by_namespace: std::collections::BTreeMap<Caip2ChainNamespace, Caip2ChainId>, pub min_payment_amount: CheckedPaymentAmount, pub max_payment_amount: CheckedPaymentAmount, pub current_unix_seconds: u64, pub driver: SharedPaymentPortContractDriver }` with metadata-only `Debug`).
//!   - `PaymentSubstituteSubjectFactory` (`Clone`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`), constructed via `PaymentSubstituteSubjectFactory::try_new(params: PaymentSubstituteSubjectFactoryConstructorParams) -> PaymentSubstituteSubjectFactoryTryNewReturn` (`{ pub declaration: PaymentMemberDeclaration, pub chain_ids_by_namespace: std::collections::BTreeMap<Caip2ChainNamespace, Caip2ChainId>, pub min_payment_amount: CheckedPaymentAmount, pub max_payment_amount: CheckedPaymentAmount, pub observed_settlement_tier: SettlementTierIdentifier, pub digest_key: SecretWrapper }`) and implementing `IPaymentPortContractSubjectFactory` over freshly isolated `PaymentPortSubstitute` instances.
//!   - Four-slot reusable port-contract runner types:
//!     - `PaymentPortContractRunnerDeps { pub subject_factory: SharedPaymentPortContractSubjectFactory }` (`Clone`, metadata-only `Debug`, `Send + Sync + 'static`).
//!     - `PaymentPortContractRunnerParams { pub sample_seed: u64, pub initial_unix_seconds: u64, pub idempotency_wrapping_key: SecretWrapper }` (`Clone`, form-descriptor-only `Debug`, `PartialEq`, `Eq`) and fieldless `PaymentPortContractRunnerPayload {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`).
//!     - `PaymentPortContractReport { pub member_id: PaymentIdentifier, pub verified_checks: std::collections::BTreeSet<PaymentPortContractCheck>, pub producer_report: PaymentProducerContractReport, pub consumer_report: PaymentConsumerContractReport, pub reconciliation_cases_verified: usize }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!     - Named aliases `PaymentPortContractReturn = Result<PaymentPortContractReport, PaymentPortContractViolation>`, `PaymentPortContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = PaymentPortContractReturn> + Send + 'a>>`, and `RunPaymentPortContractFn = for<'a> fn(&'a PaymentPortContractRunnerDeps, PaymentPortContractRunnerParams, PaymentPortContractRunnerPayload) -> PaymentPortContractFuture<'a>`, implemented by `pub fn run_payment_port_contract<'a>(deps: &'a PaymentPortContractRunnerDeps, params: PaymentPortContractRunnerParams, payload: PaymentPortContractRunnerPayload) -> PaymentPortContractFuture<'a>`.
//!   - Builders and function mock in `mock.rs` (zero `unsafe`, zero `panic!`/`unwrap`/`expect`, zero mock variants on `PaymentIdentifier`):
//!     - Substitute setup, control, and snapshot `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders: `PaymentAccountAssetKey`, `PaymentPortSubstituteConstructorParams` (plus `build_payment_port_substitute`), `TransitionPaymentServiceStateParams`, `TransitionPaymentServiceStatePayload`, `PaymentServiceStateTransitioned`, `AdvancePaymentClockParams`, `AdvancePaymentClockPayload`, `PaymentClockAdvanced`, `SetPaymentAccountBalanceParams`, `SetPaymentAccountBalancePayload`, `PaymentAccountBalanceUpdated`, `SetPaymentSettlementTierParams`, `SetPaymentSettlementTierPayload`, `PaymentSettlementTierUpdated`, `SeedResumablePaymentParams`, `SeedResumablePaymentPayload`, `ResumablePaymentSeeded`, `InspectPaymentSubstituteParams`, `InspectPaymentSubstitutePayload`, and `PaymentSubstituteSnapshot`.
//!     - Harness, factory, and runner `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders: `AdvancePortContractClockParams`, `AdvancePortContractClockPayload`, `ConfigurePortContractBalanceParams`, `ConfigurePortContractBalancePayload`, `QueryPortContractBalanceParams`, `QueryPortContractBalancePayload`, `PreparePaymentPortContractSubjectParams`, `PreparePaymentPortContractSubjectPayload`, handed-collaborator `PreparedPaymentPortContractSubject`, `PaymentSubstituteSubjectFactoryConstructorParams` (plus `build_payment_substitute_subject_factory`), handed-collaborator `PaymentPortContractRunnerDeps`, `PaymentPortContractRunnerParams`, `PaymentPortContractRunnerPayload`, and `PaymentPortContractReport`, plus production-typed function mock `mock_run_payment_port_contract` implementing `RunPaymentPortContractFn` with zero extra parameters and zero call-recording state.
//!
//! Branches (`PaymentSubstituteDomain`, `PaymentSubstituteServiceState`, and `PaymentPortContractCheck` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `ALL` on `PaymentSubstituteDomain`, `PaymentSubstituteServiceState`, and `PaymentPortContractCheck` is inspected across adjacent pairs and `BTreeSet` insertion, and `PaymentAccountAssetKey` values are compared across distinct principals and asset keys.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`) and orders `PaymentAccountAssetKey` deterministically by `(principal, asset_key)`.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending wire codes and deterministic account-key ordering.
//!
//! Branches (`PaymentSubstituteDomain::name`, `PaymentSubstituteServiceState::name`, `PaymentPortContractCheck::name`):
//! - `BRANCH-IDENTIFIER-SPELLING`:
//!   Condition: any closed variant of `PaymentSubstituteDomain`, `PaymentSubstituteServiceState`, or `PaymentPortContractCheck` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//!
//! Branches (`PaymentSubstituteDomain::wire_code`, `PaymentSubstituteServiceState::wire_code`, `PaymentPortContractCheck::wire_code`):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`:
//!   Condition: any closed variant of `PaymentSubstituteDomain`, `PaymentSubstituteServiceState`, or `PaymentPortContractCheck` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`1_u8..=N_u8`, with `0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`PaymentSubstituteDomain::try_from_name`, `PaymentSubstituteServiceState::try_from_name`, `PaymentPortContractCheck::try_from_name`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one declared spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(PaymentSubstituteSetupError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`PaymentSubstituteDomain::try_from_wire_code`, `PaymentSubstituteServiceState::try_from_wire_code`, `PaymentPortContractCheck::try_from_wire_code`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` equals a declared nonzero `u8` wire code in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` is `0_u8` or outside the target identifier's declared range.
//!   Decision: boundary admission fails closed on unrecognized wire code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(PaymentSubstituteSetupError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (secret-free `Debug`, `Display`, and `std::error::Error::source` across substitute, harness, runner, and error types):
//! - `BRANCH-FORMAT-SECRET-FREE-AND-ERROR-SOURCE`:
//!   Condition: `PaymentPortSubstitute`, `PaymentPortSubstituteConstructorParams`, `PaymentSubstituteSubjectFactory`, `PaymentSubstituteSubjectFactoryConstructorParams`, `PreparedPaymentPortContractSubject`, `PaymentPortContractRunnerDeps`, `PaymentPortContractRunnerParams`, `PaymentSubstituteSetupError`, `PaymentSubstituteControlError`, `PaymentSubstituteMemberError`, or `PaymentPortContractViolation` is formatted via `Debug` or `Display` or inspected via `std::error::Error::source`.
//!   Decision: formats declarations, closed identifiers (`name()`), `SecretWrapper::form_descriptor()`, and numeric counters without reading raw secret bytes, raw signed-intent bytes, or opaque port handles, and delegates `Error::source` solely on wrapped callee-error variants (`Declaration`, `InvalidInitialBalancePrincipal`, `InvalidBalancePrincipal`, `InvalidSeededOperation`, `DigestDerivationFailed`, `OutcomeEnvelopeConstructionFailed`, `SubjectPreparation`, `DriverFailure`, `BaselineContract`, `Composition`, `UnexpectedPaymentError`, `ReconcileFailure`, `IdempotencyStoreSetup`, `IdempotencyStore`, and `IdempotencyStoreControl`) while returning `None` on all owned leaf variants.
//!   Dependency: `std::fmt::Formatter`, closed identifier `name` methods, and `SecretWrapper::form_descriptor` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: writes secret-free diagnostic text and preserves exact callee error chains.
//!
//! Branches (`PaymentPortSubstitute::try_new`):
//! - `BRANCH-SETUP-INVALID-DECLARATION`:
//!   Condition: `params.declaration.validate()` returns `Err(error)`.
//!   Decision: refuses malformed or incomplete `PaymentMemberDeclaration` ahead of initializing substitute state (`BS28`, `LC-05`, `LC-10`).
//!   Dependency: `PaymentMemberDeclaration::validate` from [`crate::declaration`].
//!   Outcome: returns `Err(PaymentSubstituteSetupError::Declaration(error))`.
//! - `BRANCH-SETUP-ZERO-TIMESTAMP`:
//!   Condition: `params.declaration.validate()` succeeds and `params.initial_unix_seconds < MIN_SUBSTITUTE_UNIX_SECONDS` (`0`).
//!   Decision: refuses uninitialized zero virtual chain clock timestamp (`LC-10`).
//!   Dependency: none.
//!   Outcome: returns `Err(PaymentSubstituteSetupError::ZeroInitialTimestamp)`.
//! - `BRANCH-SETUP-INVALID-DIGEST-KEY`:
//!   Condition: `params.digest_key.form_descriptor()` is not `SecretFormDescriptor::WrappingKey { declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES }` (`32`), or every byte of `params.digest_key.expose_secret_bytes()` is `0_u8`.
//!   Decision: refuses wrong-form or all-zero settlement digest key material prior to state creation.
//!   Dependency: `SecretWrapper::form_descriptor` and `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(PaymentSubstituteSetupError::InvalidDigestKeyForm { actual_form })` or `Err(PaymentSubstituteSetupError::AllZeroDigestKeyMaterial)`.
//! - `BRANCH-SETUP-INVALID-INITIAL-BALANCE`:
//!   Condition: any `PaymentAccountAssetKey` in `params.initial_balances` names an `asset_key` absent from `params.declaration.admitted_payment_assets`, or its `principal` fails `PrincipalId::decode_receipt(PrincipalIdReceiptParams { accepted_form: principal.form_descriptor() })`.
//!   Decision: enforces `BS28` payment-asset admission and `PrincipalId` receipt conformance across initial buyer balances (`RO-02`, `BS28`).
//!   Dependency: `PrincipalId::form_descriptor` and `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(PaymentSubstituteSetupError::UnadmittedInitialBalanceAsset { asset_key })` or `Err(PaymentSubstituteSetupError::InvalidInitialBalancePrincipal(error))`.
//! - `BRANCH-SETUP-SUBSTITUTE-CREATED`:
//!   Condition: declaration, initial timestamp, `32`-byte non-all-zero `WrappingKey`, and all `initial_balances` entries validate cleanly.
//!   Decision: initializes `PaymentPortSubstitute` under a single `Arc<std::sync::Mutex<...>>` holding initial balances, `initial_state`, `initial_unix_seconds`, `observed_settlement_tier`, and empty lock, execution, and replay tables (`LC-05`, `LC-10`, `RO-02`, `XA-03`, `BS28`).
//!   Dependency: `PaymentMemberDeclaration::validate`, `SecretWrapper::form_descriptor`, `SecretWrapper::expose_secret_bytes`, and `PrincipalId::decode_receipt`.
//!   Outcome: returns `Ok(PaymentPortSubstitute)`.
//!
//! Branches (`PaymentSubstituteSubjectFactory::try_new`):
//! - `BRANCH-FACTORY-SETUP-INVALID`:
//!   Condition: `params.declaration.validate()` fails (`Declaration`), `params.digest_key` is wrong form or all-zero (`InvalidDigestKeyForm`, `AllZeroDigestKeyMaterial`), `params.max_payment_amount.checked_remaining_after_debit(params.min_payment_amount)` fails (`InvertedAmountBounds`), `params.chain_ids_by_namespace` omits a namespace in `params.declaration.supported_chain_namespaces` (`MissingChainIdForNamespace`), or any `(map_namespace, chain_id)` entry has `chain_id.namespace() != *map_namespace` (`ChainIdNamespaceMismatch`).
//!   Decision: fails closed ahead of subject factory creation so port-contract runs start from validated declarations, chain IDs, and checked amount bounds (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `PaymentMemberDeclaration::validate`, `CheckedPaymentAmount::checked_remaining_after_debit`, `Caip2ChainId::namespace`, `SecretWrapper::form_descriptor`, and `SecretWrapper::expose_secret_bytes`.
//!   Outcome: returns `Err(PaymentSubstituteSetupError)`.
//! - `BRANCH-FACTORY-SETUP-VALID`:
//!   Condition: declaration, digest key, non-inverted checked amount bounds, and complete namespace-aligned `chain_ids_by_namespace` all validate cleanly.
//!   Decision: stores validated factory state for isolated `PaymentPortSubstitute` preparation.
//!   Dependency: `PaymentMemberDeclaration::validate`, `CheckedPaymentAmount::checked_remaining_after_debit`, and `Caip2ChainId::namespace`.
//!   Outcome: returns `Ok(PaymentSubstituteSubjectFactory)`.
//!
//! Branches (`PaymentPortSubstitute::transition_service_state`, `PaymentPortSubstitute::advance_virtual_clock`, `PaymentPortSubstitute::set_account_balance`, `PaymentPortSubstitute::set_observed_settlement_tier`, `PaymentPortSubstitute::seed_resumable_lock_operation`, `PaymentPortSubstitute::inspect_substitute_snapshot`):
//! - `BRANCH-CONTROL-TRANSITION-SERVICE-STATE`:
//!   Condition: `transition_service_state` is invoked with any closed `PaymentSubstituteServiceState` target.
//!   Decision: acquires the single state mutex, replaces `active_state` with `params.target_state`, and releases the mutex before returning.
//!   Dependency: `std::sync::Mutex::lock`.
//!   Outcome: returns `PaymentServiceStateTransitioned { previous_state, active_state }`.
//! - `BRANCH-CONTROL-CLOCK-OVERFLOW`:
//!   Condition: `advance_virtual_clock` computes `current_unix_seconds.checked_add(params.delta_seconds)` returning `None`.
//!   Decision: traps `u64` clock overflow without mutating virtual chain time (`LC-10`).
//!   Dependency: `u64::checked_add`.
//!   Outcome: returns `Err(PaymentSubstituteControlError::VirtualClockOverflow { current_unix_seconds, delta_seconds: params.delta_seconds })`.
//! - `BRANCH-CONTROL-CLOCK-ADVANCED`:
//!   Condition: `advance_virtual_clock` computes `current_unix_seconds.checked_add(params.delta_seconds)` returning `Some(next_unix_seconds)`.
//!   Decision: advances virtual chain time deterministically without wall-clock sleeps so lock expiry and `B_freeze` refund tests trigger on demand (`LC-05`, `LC-10`).
//!   Dependency: `u64::checked_add`.
//!   Outcome: returns `Ok(PaymentClockAdvanced { previous_unix_seconds, current_unix_seconds: next_unix_seconds })`.
//! - `BRANCH-CONTROL-BALANCE-REFUSED`:
//!   Condition: `set_account_balance` receives an `account_key.asset_key` absent from `declaration.admitted_payment_assets`, or `account_key.principal.decode_receipt(...)` fails.
//!   Decision: refuses setting balances for unadmitted `CAIP-19` assets or malformed principals (`BS28`, `RO-02`).
//!   Dependency: `PrincipalId::form_descriptor` and `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(PaymentSubstituteControlError::UnadmittedBalanceAsset { asset_key })` or `Err(PaymentSubstituteControlError::InvalidBalancePrincipal(error))`.
//! - `BRANCH-CONTROL-BALANCE-UPDATED`:
//!   Condition: `set_account_balance` receives an admitted `asset_key` and valid `PrincipalId`.
//!   Decision: updates `balances` to `params.minor_units` (including `0_u128` for `RO-02` unfunded-buyer refusal tests) and reports the previous effective balance (`balances.get` or `default_unseeded_buyer_balance`).
//!   Dependency: `PrincipalId::decode_receipt`.
//!   Outcome: returns `Ok(PaymentAccountBalanceUpdated { previous_balance_minor_units, current_balance_minor_units: params.minor_units })`.
//! - `BRANCH-CONTROL-SETTLEMENT-TIER-UPDATED`:
//!   Condition: `set_observed_settlement_tier` is invoked with `target_lock_id: None`, or `target_lock_id: Some(lock_id)` matching an existing lock in `locks`.
//!   Decision: updates `observed_settlement_tier` (and the targeted lock's `settled_tier` when `Some(lock_id)` matches) so tests exercise `Soft`/`Hard`/`Settled` confirmation and below-minimum tier reconciliation escalation (`LC-05`, `XA-03`).
//!   Dependency: none.
//!   Outcome: returns `Ok(PaymentSettlementTierUpdated { previous_tier, active_tier: params.settled_tier })`.
//! - `BRANCH-CONTROL-SETTLEMENT-TIER-LOCK-MISSING`:
//!   Condition: `set_observed_settlement_tier` is invoked with `target_lock_id: Some(lock_id)` absent from `locks`.
//!   Decision: fails closed without modifying `observed_settlement_tier`.
//!   Dependency: none.
//!   Outcome: returns `Err(PaymentSubstituteControlError::TargetLockNotFound { lock_id })`.
//! - `BRANCH-CONTROL-SEED-RESUMABLE-INVALID`:
//!   Condition: `seed_resumable_lock_operation` receives an `input_form` failing `validate_form()`, disagreeing with `declaration.member_id`, or naming a `payment_asset_id` outside `declaration.admitted_payment_assets`, or `ReleaseOnDelivery` lacking `old_interval`/`new_interval`, or `RefundOnExpiry` lacking `refund_trigger` (or disagreeing with `ExpiryRefund.refund_trigger`).
//!   Decision: refuses inconsistent crash-resume templates ahead of storing them (`XA-03`, `LC-05`, `BS28`).
//!   Dependency: `PaymentInputFormDescriptor::validate_form` and `PaymentAssetId::decode_receipt`.
//!   Outcome: returns `Err(PaymentSubstituteControlError::InvalidSeededOperation(error))`, `Err(PaymentSubstituteControlError::UnadmittedBalanceAsset { asset_key })`, or `Err(PaymentSubstituteControlError::SeededOperationParametersMismatch { operation_kind })`.
//! - `BRANCH-CONTROL-SEED-RESUMABLE-STORED`:
//!   Condition: `seed_resumable_lock_operation` receives a valid declaration-aligned operation template (optionally carrying `pre_recorded_observed_failure`).
//!   Decision: stores the resumable template keyed by `params.execution_key` (and `params.lock_id`) for key-only `ResumeByKey` crash reconciliation (`XA-03`, `LC-05`, `LC-10`, `BS28`).
//!   Dependency: `PaymentInputFormDescriptor::validate_form` and `PaymentAssetId::decode_receipt`.
//!   Outcome: returns `Ok(ResumablePaymentSeeded { lock_id: params.lock_id, operation_kind: params.input_form.operation_kind() })`.
//! - `BRANCH-CONTROL-INSPECT-SNAPSHOT`:
//!   Condition: `inspect_substitute_snapshot` is invoked with optional `account_filter` and `lock_filter`.
//!   Decision: reads current state, clock, settlement tier, counts, optional account balance, and optional lock snapshot under one brief mutex lock without mutating state or exposing raw secret bytes.
//!   Dependency: `std::sync::Mutex::lock`.
//!   Outcome: returns `PaymentSubstituteSnapshot`.
//!
//! Branches (`IPaymentPort::invoke` on `PaymentPortSubstitute`):
//! - `BRANCH-INVOKE-PLAN-OR-MEMBER-INVALID`:
//!   Condition: `params.plan_params.validate()` returns `Err(error)`, `params.plan_params.member_id != declaration.member_id`, `params.plan_params.chain_id.namespace()` is absent from `declaration.supported_chain_namespaces`, `max_lock_expiry_window_seconds > declaration.max_lock_expiry_window_seconds`, `call_deadline_millis > declaration.max_call_deadline_millis`, or `outcome_record_version` is absent from `declaration.supported_outcome_record_versions`.
//!   Decision: refuses invalid or out-of-declaration plan parameters before mutating state and moves any `Fresh` single-use signed intent into `UnconsumedPaymentInputs` (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `PaymentPlanParams::validate`, `PaymentCallEnvelope::try_into_unconsumed_inputs` from [`crate::declaration`], `Caip2ChainId::namespace` from [`protocol_products::intent_and_voucher_forms`], and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `PaymentDisposition::PreEffectFailure`, `PaymentRefusalDetail::Declaration(error)`, and `Some(UnconsumedPaymentInputs)` on `Fresh` or `None` on `ResumeByKey`.
//! - `BRANCH-INVOKE-UNBOUND-PAYMENT-ASSET`:
//!   Condition: `params.plan_params` passes basic validation, and decoding `params.plan_params.payment_asset_id` yields an `asset_id` absent from `declaration.admitted_payment_assets` (or whose admitted entry disagrees with `params.plan_params.payment_asset_id`).
//!   Decision: enforces `BS28` and `LC-10` payment-asset admission directly on `IPaymentPort::invoke` without mutating state and recovers any `Fresh` single-use signed intent by move.
//!   Dependency: `PaymentAssetId::decode_receipt` from [`protocol_products::deployment_identity`], `PaymentCallEnvelope::try_into_unconsumed_inputs`, and `PaymentError::try_from_member_source`.
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `PaymentDisposition::ValueRefusal`, opaque `PaymentSubstituteMemberError::UnboundPaymentAsset { member_id }`, and `Some(UnconsumedPaymentInputs)` on `Fresh` or `None` on `ResumeByKey`.
//! - `BRANCH-INVOKE-OPERATION-MISMATCH`:
//!   Condition: plan parameters and asset admission succeed, and `payload.envelope.operation_kind() != params.plan_params.operation_kind`.
//!   Decision: fails closed on operation-envelope disagreement ahead of lock or balance access and moves any `Fresh` signed intent into `UnconsumedPaymentInputs`.
//!   Dependency: `PaymentCallEnvelope::operation_kind`, `PaymentCallEnvelope::try_into_unconsumed_inputs`, and `PaymentError::try_from_refusal_detail`.
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `PaymentDisposition::ValueRefusal`, `PaymentRefusalDetail::ReceiptFormRefusal { expected_slot: InputForm | OutputForm }`, and `Some(UnconsumedPaymentInputs)` on `Fresh` or `None` on `ResumeByKey`.
//! - `BRANCH-INVOKE-OUTER-EDGE-SERVICE-STATE`:
//!   Condition: `active_state` is `BackendOffline`, `PolicyRefused`, `InFlightTimedOut`, or `FreezeCutoverActive` on `Caip2ChainNamespace::Eip155` for `CreateLock` or `ReleaseOnDelivery`.
//!   Decision: simulates the configured outer-edge refusal or timeout with zero balance or lock mutation, emitting `"payment_plan_params.call_deadline_millis"` on `BackendOffline` and `InFlightTimedOut`, returning `UnconsumedPaymentInputs` on `Fresh` for `BackendOffline`, `PolicyRefused`, and `FreezeCutoverActive`, and returning `unconsumed_inputs: None` for `InFlightTimedOut` (`XA-03`, `LC-05`, `LC-10`, `RO-02`).
//!   Dependency: `PaymentCallEnvelope::try_into_unconsumed_inputs` and `PaymentError::try_from_member_source`.
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `PreEffectFailure` (`SettlementBackendUnavailable`), `ValueRefusal` (`AdapterPolicyRefused` or `FreezeCutoverBlocksOperation`), or `AmbiguousInFlightFailure` (`InFlightSettlementTimeout`).
//! - `BRANCH-INVOKE-IDEMPOTENCY-CONFLICT-OR-SUPERSEDED-TOKEN`:
//!   Condition: an existing execution record for `payload.context.idempotency_key` has `input_fingerprint != payload.context.input_fingerprint`, or `payload.context.fencing_token.is_superseded_by(record.last_fencing_token)` is `true`.
//!   Decision: enforces key-payload consistency and monotonic `FencingToken` authority ahead of external mutation and recovers any `Fresh` signed intent by move (`XA-03`).
//!   Dependency: `FencingToken::is_superseded_by` from [`boundary_wrappers::idempotency_primitives`], `PaymentError::try_from_refusal_detail`, and `PaymentError::try_from_member_source`.
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `ValueRefusal` (`PaymentRefusalDetail::KeyPayloadMismatch`) or `PreEffectFailure` (opaque `PaymentSubstituteMemberError::SupersededFencingToken`), carrying `Some(UnconsumedPaymentInputs)` on `Fresh` or `None` on `ResumeByKey`.
//! - `BRANCH-INVOKE-FRESH-FORM-OR-RECEIPT-REFUSED`:
//!   Condition: `payload.envelope` is `PaymentCallEnvelope::Fresh(fresh)` and any pre-effect check fails: `input_form.validate_form()`, `declaration.accepted_input_forms.contains(&input_form)`, variant/member/namespace/tier/trigger alignment, `fresh.payment_asset_id() != &params.plan_params.payment_asset_id`, `observed_settlement_tier.satisfies_minimum(params.plan_params.minimum_settlement_tier)`, `CreateLock` `BuyerSelfFunded` (`RO-02`) or expiry ceiling (`LC-10`), `RefundOnExpiry` nonzero `observed_at_unix_seconds` or `FreezeCutover` namespace check, any boundary product `decode_receipt` (`PaymentAssetId`, `PrincipalId`, `EntitlementId`, `DeploymentId`, `IntervalIndex`, `DeliveryStatementProduct`, relational `DeliveryProofProduct`, `SignedIntentProduct`), `SignedIntentView` `caip2_chain_id` or `admits_intent_action`, or `DeliveryStatementCommonContext` alignment (`chain_id`, `old_interval`, `new_interval`, `target_entitlement`, `author_principal`, `recipient_principal`).
//!   Decision: refuses malformed, misaligned, sponsored, cross-chain, or below-tier inputs before mutating balances or committing `SignedIntentProduct` and returns `UnconsumedPaymentInputs` intact by move (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `PaymentInputFormDescriptor::validate_form`, `PaymentOperationKind::admits_intent_action`, `SettlementTierIdentifier::satisfies_minimum`, `PaymentAssetId::decode_receipt`, `PrincipalId::decode_receipt`, `EntitlementId::decode_receipt`, `DeploymentId::decode_receipt`, `IntervalIndex::decode_receipt`, `DeliveryStatementProduct::decode_receipt`, `DeliveryProofProduct::decode_receipt`, `SignedIntentProduct::decode_receipt`, `PaymentFreshInput::into_unconsumed_inputs`, and `PaymentError::try_from_refusal_detail` / `try_from_member_source`.
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `PaymentDisposition::ValueRefusal`, `PaymentRefusalDetail::Declaration`, `PaymentRefusalDetail::ReceiptFormRefusal { expected_slot }`, or opaque `PaymentSubstituteMemberError::SettlementTierBelowMinimum`, carrying `Some(UnconsumedPaymentInputs)`.
//! - `BRANCH-INVOKE-FRESH-REPLAY-REFUSED`:
//!   Condition: `PaymentCallEnvelope::Fresh(fresh)` passes form and receipt decoding, and either `(params.plan_params.chain_id, acting_identity, intent_nonce)` is already recorded in `spent_intent_replay_keys` (independent of signature bytes) or `ReleaseOnDelivery` presents `(params.plan_params.chain_id, entitlement_form, decoded_entitlement_bytes, old_interval, new_interval)` already recorded in `spent_delivery_intervals`.
//!   Decision: enforces explicit nonce and interval-counter replay protection (`LC-05`) before mutating state and moves the unconsumed `SignedIntentProduct` into `UnconsumedPaymentInputs`.
//!   Dependency: `SignedIntentView::intent_nonce` from [`protocol_products::intent_and_voucher_forms`], `PaymentFreshInput::into_unconsumed_inputs`, and `PaymentError::try_from_member_source`.
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `PaymentDisposition::ValueRefusal`, opaque `PaymentSubstituteMemberError::IntentNonceReplayed` or `DeliveryIntervalReplayed`, and `Some(UnconsumedPaymentInputs)`.
//! - `BRANCH-INVOKE-CREATE-LOCK-REFUSED-OR-INSUFFICIENT-BALANCE`:
//!   Condition: `PaymentFreshInput::Lock(req)` passes receipt and replay checks, and either `locks` already contains `req.lock_id` or the buyer's effective balance in `(req.buyer_principal, asset_key)` fails `balance.checked_sub(req.amount.minor_units())`.
//!   Decision: refuses duplicate lock IDs or unfunded buyer accounts (`RO-02`, `LC-10`) with zero balance or lock mutation and returns `req.buyer_signed_intent` intact by move inside `UnconsumedPaymentInputs`.
//!   Dependency: `u128::checked_sub`, `PaymentFreshInput::into_unconsumed_inputs`, and `PaymentError::try_from_member_source`.
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `PaymentDisposition::ValueRefusal`, opaque `PaymentSubstituteMemberError::LockAlreadyExists` or `InsufficientBuyerBalance`, and `Some(UnconsumedPaymentInputs)`.
//! - `BRANCH-INVOKE-CREATE-LOCK-SETTLED`:
//!   Condition: `PaymentFreshInput::Lock(req)` passes all validation, replay, uniqueness, and buyer-funding checks.
//!   Decision: commits `req.buyer_signed_intent` via `SingleUseCommitMode::OutputEmission`, debits buyer balance via `u128::checked_sub`, inserts `ProvisionalLocked` lock record, records `spent_intent_replay_keys`, derives `KeyedDigest` via `SecretWrapper::keyed_digest` under `PAYMENT_KEYED_DIGEST_CUSTOMIZATION`, builds `SettlementOutcomeEnvelope` (`OutputProducts`, `slot_index: 0`, `PublicMultiUse`, `payload.context.fencing_token`, `params.plan_params.outcome_record_version`), stores the execution record, and releases the mutex before returning (`LC-05`, `LC-10`, `RO-02`, `XA-03`, `BS28`).
//!   Dependency: `SignedIntentProduct::commit`, `SecretWrapper::keyed_digest`, `SettledOutputSlot::try_new`, `SettlementOutcomeEnvelope::try_new`, and `PaymentInputFormDescriptor::expected_output_form`.
//!   Outcome: returns a ready future resolving to `Ok(PaymentSettlementOutput::Locked(Box::new(receipt)))` in `Healthy` state, or `Err(PaymentError)` with `PaymentDisposition::SettledPostEffectFailure`, opaque `PaymentSubstituteMemberError::PostSettlementNotificationLost`, and `unconsumed_inputs: None` when `active_state == NotificationDropped`.
//! - `BRANCH-INVOKE-RELEASE-ON-DELIVERY-REFUSED`:
//!   Condition: `PaymentFreshInput::Release(req)` passes receipt and replay checks, and any lock-state or overflow check fails: `req.lock_id` is absent (`LockNotFound`), `lock.lifecycle_state != ProvisionalLocked` (`LockAlreadyTerminal`), `req` disagrees with `lock` on asset, amount, principals, or entitlement (`LockConstraintMismatch`), `lock.expiry_window.is_lapsed_at(current_unix_seconds.max(payload.context.observed_at_unix_seconds))` is `true` (`LockExpired`, emitting `"payment_plan_params.max_lock_expiry_window_seconds"`), or `seller_balance.checked_add(lock.amount.minor_units())` overflows (`PreEffectFailure`, `BalanceOverflow`).
//!   Decision: refuses delivery release without mutating balances or lock state and recovers `req.release_signed_intent` intact by move inside `UnconsumedPaymentInputs` (`LC-05`, `LC-10`, `BS28`).
//!   Dependency: `PublishedLockExpiryWindow::is_lapsed_at`, `u128::checked_add`, `PaymentFreshInput::into_unconsumed_inputs`, and `PaymentError::try_from_member_source`.
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `ValueRefusal` (`LockNotFound`, `LockAlreadyTerminal`, `LockConstraintMismatch`, or `LockExpired`) or `PreEffectFailure` (`BalanceOverflow`), carrying `Some(UnconsumedPaymentInputs)`.
//! - `BRANCH-INVOKE-RELEASE-ON-DELIVERY-SETTLED`:
//!   Condition: `PaymentFreshInput::Release(req)` matches an unlapsed `ProvisionalLocked` lock and passes delivery-statement, relational delivery-proof, replay, and seller-credit checks.
//!   Decision: commits `req.release_signed_intent` via `SingleUseCommitMode::OutputEmission`, credits `seller_principal` balance via `u128::checked_add`, transitions the lock to `ReleasedToSeller`, records `spent_intent_replay_keys` and `spent_delivery_intervals`, derives `KeyedDigest` and `SettlementOutcomeEnvelope`, stores the execution record, and releases the mutex before returning (`LC-05`, `LC-10`, `RO-02`, `XA-03`, `BS28`).
//!   Dependency: `SignedIntentProduct::commit`, `SecretWrapper::keyed_digest`, `SettledOutputSlot::try_new`, `SettlementOutcomeEnvelope::try_new`, and `PaymentInputFormDescriptor::expected_output_form`.
//!   Outcome: returns a ready future resolving to `Ok(PaymentSettlementOutput::Released(Box::new(receipt)))` in `Healthy` state, or `Err(PaymentError)` with `PaymentDisposition::SettledPostEffectFailure`, opaque `PaymentSubstituteMemberError::PostSettlementNotificationLost`, and `unconsumed_inputs: None` when `active_state == NotificationDropped`.
//! - `BRANCH-INVOKE-REFUND-ON-EXPIRY-REFUSED`:
//!   Condition: `PaymentFreshInput::Refund(req)` passes receipt and replay checks, and any lock-state or overflow check fails: `req.lock_id` is absent (`LockNotFound`), `lock.lifecycle_state != ProvisionalLocked` (`LockAlreadyTerminal`), `req` disagrees with `lock` on asset, amount, principals, or entitlement (`LockConstraintMismatch`), `req.refund_trigger == ExpiryRefundTrigger::DeadlineLapsed` with `!lock.expiry_window.is_lapsed_at(current_unix_seconds.max(req.observed_at_unix_seconds).max(payload.context.observed_at_unix_seconds))` (`LockNotYetLapsed`), or `buyer_balance.checked_add(lock.amount.minor_units())` overflows (`PreEffectFailure`, `BalanceOverflow`).
//!   Decision: refuses premature or conflicting expiry refunds without mutating balances or lock state and recovers `req.refund_signed_intent` intact by move inside `UnconsumedPaymentInputs` (`LC-05`, `LC-10`, `BS28`).
//!   Dependency: `PublishedLockExpiryWindow::is_lapsed_at`, `u128::checked_add`, `PaymentFreshInput::into_unconsumed_inputs`, and `PaymentError::try_from_member_source`.
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `ValueRefusal` (`LockNotFound`, `LockAlreadyTerminal`, `LockConstraintMismatch`, or `LockNotYetLapsed`) or `PreEffectFailure` (`BalanceOverflow`), carrying `Some(UnconsumedPaymentInputs)`.
//! - `BRANCH-INVOKE-REFUND-ON-EXPIRY-SETTLED`:
//!   Condition: `PaymentFreshInput::Refund(req)` matches a `ProvisionalLocked` lock eligible for refund (`DeadlineLapsed` at or past `expires_at_unix_seconds`, or `FreezeCutover` on `Caip2ChainNamespace::Eip155`) and passes buyer-credit checks.
//!   Decision: commits `req.refund_signed_intent` via `SingleUseCommitMode::OutputEmission`, restores `buyer_principal` balance via `u128::checked_add`, transitions the lock to `RefundedToBuyer`, emits `"payment_plan_params.max_lock_expiry_window_seconds"` on `DeadlineLapsed`, records `spent_intent_replay_keys`, derives `KeyedDigest` and `SettlementOutcomeEnvelope`, stores the execution record, and releases the mutex before returning (`LC-05`, `LC-10`, `XA-03`, `BS28`).
//!   Dependency: `SignedIntentProduct::commit`, `SecretWrapper::keyed_digest`, `SettledOutputSlot::try_new`, `SettlementOutcomeEnvelope::try_new`, and `PaymentInputFormDescriptor::expected_output_form`.
//!   Outcome: returns a ready future resolving to `Ok(PaymentSettlementOutput::Refunded(Box::new(receipt)))` in `Healthy` or `FreezeCutoverActive` state, or `Err(PaymentError)` with `PaymentDisposition::SettledPostEffectFailure`, opaque `PaymentSubstituteMemberError::PostSettlementNotificationLost`, and `unconsumed_inputs: None` when `active_state == NotificationDropped`.
//! - `BRANCH-INVOKE-RESUME-BY-KEY-REFUSED-OR-REPLAYED-FAILURE`:
//!   Condition: `payload.envelope` is `PaymentCallEnvelope::ResumeByKey(resume)` and any of the following holds: `resume.expected_output_form.validate_form()` fails or disagrees with `params.plan_params` (`PreEffectFailure`); a recorded execution or seeded template carries a pre-recorded `ObservedSettlementOutcome` (`SettledPostEffectFailure`, `PaymentRefusalDetail::ReplayedFailure { outcome }`); no matching lock execution or seeded template exists (`ValueRefusal`, `UnknownLockForResume`); or re-execution hits insufficient balance, lock expiry, premature refund, conflicting terminal state, or below-minimum tier (`ValueRefusal`, opaque `PaymentSubstituteMemberError`).
//!   Decision: fails closed or surfaces data-only `ReplayedFailure` without re-supplying or returning single-use inputs (`XA-03`, `LC-05`, `LC-10`, `BS28`).
//!   Dependency: `PaymentOutputFormDescriptor::validate_form`, `PaymentError::try_from_refusal_detail`, and `PaymentError::try_from_member_source`.
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `unconsumed_inputs: None`.
//! - `BRANCH-INVOKE-RESUME-BY-KEY-SETTLED`:
//!   Condition: `PaymentCallEnvelope::ResumeByKey(resume)` passes output-form alignment and either matches an already-applied external lock state (re-stamping `SettlementOutcomeEnvelope` with authoritative `payload.context.fencing_token` and `settled_at_unix_millis >= payload.context.idempotency_key.issued_at_unix_millis()`) or executes a valid seeded resumable operation atomically under `payload.context.fencing_token` without re-supplying moved single-use inputs.
//!   Decision: updates lock and balance state where not yet applied, records the authoritative `FencingToken`, constructs the conformant `PaymentSettlementOutput` receipt, and releases the mutex before returning (`XA-03`, `LC-05`, `LC-10`, `BS28`).
//!   Dependency: `SecretWrapper::keyed_digest`, `SettledOutputSlot::try_new`, and `SettlementOutcomeEnvelope::try_new`.
//!   Outcome: returns a ready future resolving to `Ok(PaymentSettlementOutput)` in `Healthy` or `FreezeCutoverActive` state, or `Err(PaymentError)` with `PaymentDisposition::SettledPostEffectFailure`, opaque `PaymentSubstituteMemberError::PostSettlementNotificationLost`, and `unconsumed_inputs: None` when `active_state == NotificationDropped`.
//!
//! Branches (`IPaymentPort::inspect_lock_status` on `PaymentPortSubstitute`):
//! - `BRANCH-INSPECT-LOCK-INVALID-OR-UNAVAILABLE`:
//!   Condition: `params.plan_params` fails validation, member/namespace/asset/cap checks, `payload.observed_at_unix_seconds == 0`, or `active_state` is `BackendOffline` or `InFlightTimedOut`.
//!   Decision: fails closed on invalid query parameters or unavailable service state without mutating state or consuming single-use inputs (`XA-03`, `LC-05`, `BS28`).
//!   Dependency: `PaymentPlanParams::validate`, `PaymentAssetId::decode_receipt`, `PaymentError::try_from_refusal_detail`, and `PaymentError::try_from_member_source`.
//!   Outcome: returns a ready future resolving to `Err(PaymentError)` with `unconsumed_inputs: None`.
//! - `BRANCH-INSPECT-LOCK-ABSENT`:
//!   Condition: validation succeeds, `active_state` permits read-only status inspection, and `locks.get(&payload.lock_id)` is `None`.
//!   Decision: returns an `Absent` lock snapshot with `None` asset, amount, expiry, and tier fields at `current_unix_seconds.max(payload.observed_at_unix_seconds)` (`XA-03`, `LC-05`).
//!   Dependency: none.
//!   Outcome: returns a ready future resolving to `Ok(PaymentLockStatusSnapshot)` with `PaymentLockLifecycleState::Absent`.
//! - `BRANCH-INSPECT-LOCK-PRESENT`:
//!   Condition: validation succeeds, `active_state` permits read-only status inspection, and `locks.get(&payload.lock_id)` is `Some(lock)`.
//!   Decision: returns the observed lock's lifecycle state, `CAIP-19` `payment_asset_id`, `CheckedPaymentAmount`, `PublishedLockExpiryWindow`, and `SettlementTierIdentifier` at `current_unix_seconds.max(payload.observed_at_unix_seconds)` without mutating state (`XA-03`, `LC-05`, `LC-10`, `BS28`).
//!   Dependency: none.
//!   Outcome: returns a ready future resolving to `Ok(PaymentLockStatusSnapshot)` carrying all `Some(_)` lock attributes.
//!
//! Branches (`IPaymentPortContractSubjectFactory::prepare_port_contract_subject` and `IPaymentPortContractDriver` on `PaymentSubstituteSubjectFactory` and `PaymentPortSubstitute`):
//! - `BRANCH-FACTORY-PREPARE-ZERO-TIMESTAMP`:
//!   Condition: `prepare_port_contract_subject` receives `params.initial_unix_seconds < MIN_SUBSTITUTE_UNIX_SECONDS` (`0`).
//!   Decision: refuses uninitialized zero virtual clock timestamp before allocating a substitute instance.
//!   Dependency: `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::PreEffectFailure`, `PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroExpiryTimestamp)`, and `unconsumed_inputs: None`.
//! - `BRANCH-FACTORY-PREPARE-SUBJECT-READY`:
//!   Condition: `prepare_port_contract_subject` receives `params.initial_unix_seconds >= MIN_SUBSTITUTE_UNIX_SECONDS`.
//!   Decision: constructs a fresh isolated `PaymentPortSubstitute` in `PaymentSubstituteServiceState::Healthy` with `default_unseeded_buyer_balance: params.default_unseeded_buyer_balance`, sharing its handle across `SharedPaymentPort` and `SharedPaymentPortContractDriver`.
//!   Dependency: `PaymentPortSubstitute::try_new`.
//!   Outcome: returns `Ok(PreparedPaymentPortContractSubject)`.
//! - `BRANCH-DRIVER-ADVANCE-CLOCK`:
//!   Condition: `IPaymentPortContractDriver::advance_settlement_clock` is called on the substitute driver.
//!   Decision: delegates to `PaymentPortSubstitute::advance_virtual_clock`, returning the updated `current_unix_seconds` or converting `VirtualClockOverflow` into `PaymentError` (`PreEffectFailure`) with zero wall-clock sleep (`LC-10`).
//!   Dependency: `PaymentPortSubstitute::advance_virtual_clock` and `PaymentError::try_from_member_source`.
//!   Outcome: returns `Ok(current_unix_seconds)` or `Err(PaymentError)`.
//! - `BRANCH-DRIVER-CONFIGURE-AND-QUERY-BALANCE`:
//!   Condition: `IPaymentPortContractDriver::configure_buyer_balance` or `query_account_balance` is called on the substitute driver.
//!   Decision: delegates balance updates to `PaymentPortSubstitute::set_account_balance` (mapping control errors into `PaymentError` with `ValueRefusal`) and balance reads to `PaymentPortSubstitute::inspect_substitute_snapshot` (`RO-02`, `BS28`).
//!   Dependency: `PaymentPortSubstitute::set_account_balance`, `PaymentPortSubstitute::inspect_substitute_snapshot`, and `PaymentError::try_from_member_source`.
//!   Outcome: returns `Ok(minor_units)` or `Err(PaymentError)`.
//!
//! Branches (`run_payment_port_contract`):
//! - `BRANCH-PORT-CONTRACT-INVALID-RUNNER-PARAMS`:
//!   Condition: `params.initial_unix_seconds < MIN_SUBSTITUTE_UNIX_SECONDS` (`0`), `params.idempotency_wrapping_key.form_descriptor()` is not `SecretFormDescriptor::WrappingKey { declared_byte_length: 32 }`, or every byte of `params.idempotency_wrapping_key.expose_secret_bytes()` is `0_u8`.
//!   Decision: fails closed ahead of subject preparation so port-contract reconciliation runs start with valid virtual clock and at-rest wrapping-key parameters (`XA-03`, `LC-10`).
//!   Dependency: `SecretWrapper::form_descriptor` and `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: resolves to `Err(PaymentPortContractViolation::ZeroInitialTimestampConfigured | InvalidIdempotencyWrappingKey { .. } | AllZeroIdempotencyWrappingKey)`.
//! - `BRANCH-PORT-CONTRACT-SUBJECT-OR-DRIVER-FAILURE`:
//!   Condition: `deps.subject_factory.prepare_port_contract_subject(...)` or any `IPaymentPortContractDriver` clock or balance call returns `Err(error)`.
//!   Decision: halts verification immediately pinpointing the active `PaymentPortContractCheck` and preserving `error` unchanged.
//!   Dependency: `IPaymentPortContractSubjectFactory::prepare_port_contract_subject` and `IPaymentPortContractDriver`.
//!   Outcome: resolves to `Err(PaymentPortContractViolation::SubjectPreparation { .. } | DriverFailure { .. })`.
//! - `BRANCH-PORT-CONTRACT-BASELINE-FAILED`:
//!   Condition: `run_payment_producer_contract` or `run_payment_consumer_contract` from [`crate::call`] returns `Err(violation)` during `PaymentPortContractCheck::BaselineProducerAndConsumer`.
//!   Decision: halts port-contract verification and surfaces the baseline contract violation unchanged (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `run_payment_producer_contract` and `run_payment_consumer_contract` from [`crate::call`].
//!   Outcome: resolves to `Err(PaymentPortContractViolation::BaselineContract(Box::new(violation)))`.
//! - `BRANCH-PORT-CONTRACT-BEHAVIORAL-OR-RECONCILE-VIOLATION`:
//!   Condition: any check across `InsufficientBalanceAndFunding`, `DeliveryGatedReleaseAndReplay`, `LapsedDeadlineExpiryRefund`, `FreezeCutoverRefundPolicy`, `UnboundPaymentAssetRefusal`, `LockStatusAndKeyOnlyResume`, or `LapsedLeaseReconciliation` observes an unexpected `PaymentCompositionRefusal` (`Composition`), `PaymentError` (`UnexpectedPaymentError`), `PaymentReconcileError` (`ReconcileFailure`), `IdempotencyStoreSubstituteSetupError` (`IdempotencyStoreSetup`), `IdempotencyStoreError` (`IdempotencyStore`), or `IdempotencyStoreSubstituteControlError` (`IdempotencyStoreControl`),
//!   or observes a missing refusal (`ExpectedRefusalMissing`), wrong disposition (`WrongRefusalDisposition`), missing move recovery of `UnconsumedPaymentInputs` (`MissingUnconsumedInputRecovery`), unexpected unconsumed inputs on `ResumeByKey` (`UnexpectedUnconsumedInputsOnResume`), balance disagreement (`BalanceInvariantMismatch`), lock-snapshot disagreement (`SnapshotInvariantMismatch`), lock-state disagreement (`StateInvariantMismatch`), or unexpected reconciliation outcome (`ReconciliationOutcomeMismatch`).
//!   Decision: halts verification pinpointing the exact `PaymentPortContractCheck` and protocol defect (`LC-05`, `LC-10`, `RO-02`, `XA-03`, `BS28`).
//!   Dependency: `call_payment` from [`crate::call`], `admit_payment_composition` from [`crate::acceptance`], `reconcile_payment_lease` from [`crate::reconcile`], `IPaymentPort::inspect_lock_status` from [`crate::port`], `call_idempotency_store` from [`idempotency_store_port::call`], and `IdempotencyStorePortSubstitute` from [`idempotency_store_port::port_substitute`].
//!   Outcome: resolves to `Err(PaymentPortContractViolation)`.
//! - `BRANCH-PORT-CONTRACT-PASSED`:
//!   Condition: all eight `PaymentPortContractCheck` checks succeed over freshly prepared subjects: `BaselineProducerAndConsumer`; `InsufficientBalanceAndFunding` (unfunded refusal with move recovery and funded settlement under `RO-02`); `DeliveryGatedReleaseAndReplay` (seller credit and malformed, cross-entitlement, replayed-nonce, and replayed-interval refusals under `LC-05`); `LapsedDeadlineExpiryRefund` (premature-refund refusal, post-lapse release refusal, and buyer balance restoration under `LC-05` and `LC-10`); `FreezeCutoverRefundPolicy` (`Eip155` `B_freeze` refund and `ChainPq` refusal); `UnboundPaymentAssetRefusal` (`BS28`); `LockStatusAndKeyOnlyResume` (`Absent`/`ProvisionalLocked`/`ReleasedToSeller`/`RefundedToBuyer` snapshots and key-only resume);
//!   and `LapsedLeaseReconciliation` (pairing the prepared `IPaymentPort` with `IdempotencyStorePortSubstitute` over `reconcile_payment_lease` across settled replay, existing-external-state settlement, `DeadlineElapsedUnfulfilled`, `CounterpartyStateOccupied`, `NoEffectObserved` single-use recovery, and `EscalationRequired(PreconditionLockAbsent)` under `XA-03`).
//!   Decision: collects `member_id`, all verified `PaymentPortContractCheck` entries, baseline producer and consumer reports, and `reconciliation_cases_verified` into `PaymentPortContractReport` (`LC-05`, `LC-10`, `RO-02`, `XA-03`, `BS28`).
//!   Dependency: `run_payment_producer_contract`, `run_payment_consumer_contract`, `call_payment`, `admit_payment_composition`, `reconcile_payment_lease`, `IPaymentPort::inspect_lock_status`, `call_idempotency_store`, and `IdempotencyStorePortSubstitute`.
//!   Outcome: resolves to `Ok(PaymentPortContractReport)`.

mod contract_checks;
mod contract_checks_expiry;
mod contract_checks_status;
mod contract_helpers;
mod contract_payloads;
mod contract_reconcile;
mod contract_reconcile_store;
mod contract_runner;
mod error_fmt;
mod identifiers_and_errors;
mod interface;
mod interface_contract;
mod interface_identifiers_and_errors;
mod interface_substitute;
mod mock;
mod mock_contract;
mod mock_control;
mod setup_and_control;
mod substitute_fresh;
mod substitute_fresh_settlement;
mod substitute_helpers;
mod substitute_invoke;
mod substitute_resume;
mod substitute_resume_exec;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_control_plane;
#[cfg(test)]
mod test_format_and_sources;
#[cfg(test)]
mod test_invoke_guards;
#[cfg(test)]
mod test_invoke_lifecycle;
#[cfg(test)]
mod test_invoke_release_refund;
#[cfg(test)]
mod test_invoke_replay;
#[cfg(test)]
mod test_invoke_resume;
#[cfg(test)]
mod test_port_contract;
#[cfg(test)]
mod test_setup_and_control;

pub use self::contract_runner::run_payment_port_contract;
pub use self::interface::{
    AdvancePaymentClockParams, AdvancePaymentClockPayload, AdvancePaymentClockReturn,
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractClockReturn, ConfigurePortContractBalanceParams,
    ConfigurePortContractBalancePayload, ConfigurePortContractBalanceReturn,
    IPaymentPortContractDriver, IPaymentPortContractSubjectFactory, InspectPaymentSubstituteParams,
    InspectPaymentSubstitutePayload, MIN_SUBSTITUTE_UNIX_SECONDS, PaymentAccountAssetKey,
    PaymentAccountBalanceUpdated, PaymentClockAdvanced, PaymentPortContractCheck,
    PaymentPortContractCheckAdmissionReturn, PaymentPortContractFuture, PaymentPortContractReport,
    PaymentPortContractReturn, PaymentPortContractRunnerDeps, PaymentPortContractRunnerParams,
    PaymentPortContractRunnerPayload, PaymentPortContractViolation, PaymentPortSubstitute,
    PaymentPortSubstituteConstructorParams, PaymentPortSubstituteTryNewReturn,
    PaymentServiceStateTransitioned, PaymentSettlementTierUpdated, PaymentSubstituteControlError,
    PaymentSubstituteDomain, PaymentSubstituteDomainAdmissionReturn, PaymentSubstituteMemberError,
    PaymentSubstituteServiceState, PaymentSubstituteServiceStateAdmissionReturn,
    PaymentSubstituteSetupError, PaymentSubstituteSnapshot, PaymentSubstituteSubjectFactory,
    PaymentSubstituteSubjectFactoryConstructorParams, PaymentSubstituteSubjectFactoryTryNewReturn,
    PreparePaymentPortContractSubjectParams, PreparePaymentPortContractSubjectPayload,
    PreparePaymentPortContractSubjectReturn, PreparedPaymentPortContractSubject,
    QueryPortContractBalanceParams, QueryPortContractBalancePayload,
    QueryPortContractBalanceReturn, ResumablePaymentSeeded, RunPaymentPortContractFn,
    SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES, SeedResumablePaymentParams,
    SeedResumablePaymentPayload, SeedResumablePaymentReturn, SetPaymentAccountBalanceParams,
    SetPaymentAccountBalancePayload, SetPaymentAccountBalanceReturn,
    SetPaymentSettlementTierParams, SetPaymentSettlementTierPayload,
    SetPaymentSettlementTierReturn, SharedPaymentPortContractDriver,
    SharedPaymentPortContractSubjectFactory, TransitionPaymentServiceStateParams,
    TransitionPaymentServiceStatePayload,
};
pub use self::mock::{
    AdvancePaymentClockParamsOverrides, AdvancePaymentClockPayloadOverrides,
    AdvancePortContractClockParamsOverrides, AdvancePortContractClockPayloadOverrides,
    ConfigurePortContractBalanceParamsOverrides, ConfigurePortContractBalancePayloadOverrides,
    InspectPaymentSubstituteParamsOverrides, InspectPaymentSubstitutePayloadOverrides,
    PaymentAccountAssetKeyOverrides, PaymentAccountBalanceUpdatedOverrides,
    PaymentClockAdvancedOverrides, PaymentPortContractReportOverrides,
    PaymentPortContractRunnerDepsOverrides, PaymentPortContractRunnerParamsOverrides,
    PaymentPortContractRunnerPayloadOverrides, PaymentPortSubstituteConstructorParamsOverrides,
    PaymentServiceStateTransitionedOverrides, PaymentSettlementTierUpdatedOverrides,
    PaymentSubstituteSnapshotOverrides, PaymentSubstituteSubjectFactoryConstructorParamsOverrides,
    PreparePaymentPortContractSubjectParamsOverrides,
    PreparePaymentPortContractSubjectPayloadOverrides, PreparedPaymentPortContractSubjectOverrides,
    QueryPortContractBalanceParamsOverrides, QueryPortContractBalancePayloadOverrides,
    ResumablePaymentSeededOverrides, SeedResumablePaymentParamsOverrides,
    SeedResumablePaymentPayloadOverrides, SetPaymentAccountBalanceParamsOverrides,
    SetPaymentAccountBalancePayloadOverrides, SetPaymentSettlementTierParamsOverrides,
    SetPaymentSettlementTierPayloadOverrides, TransitionPaymentServiceStateParamsOverrides,
    TransitionPaymentServiceStatePayloadOverrides, build_advance_payment_clock_params,
    build_advance_payment_clock_payload, build_advance_port_contract_clock_params,
    build_advance_port_contract_clock_payload, build_configure_port_contract_balance_params,
    build_configure_port_contract_balance_payload, build_inspect_payment_substitute_params,
    build_inspect_payment_substitute_payload, build_payment_account_asset_key,
    build_payment_account_balance_updated, build_payment_clock_advanced,
    build_payment_port_contract_report, build_payment_port_contract_runner_deps,
    build_payment_port_contract_runner_params, build_payment_port_contract_runner_payload,
    build_payment_port_substitute, build_payment_port_substitute_constructor_params,
    build_payment_service_state_transitioned, build_payment_settlement_tier_updated,
    build_payment_substitute_snapshot, build_payment_substitute_subject_factory,
    build_payment_substitute_subject_factory_constructor_params,
    build_prepare_payment_port_contract_subject_params,
    build_prepare_payment_port_contract_subject_payload,
    build_prepared_payment_port_contract_subject, build_query_port_contract_balance_params,
    build_query_port_contract_balance_payload, build_resumable_payment_seeded,
    build_seed_resumable_payment_params, build_seed_resumable_payment_payload,
    build_set_payment_account_balance_params, build_set_payment_account_balance_payload,
    build_set_payment_settlement_tier_params, build_set_payment_settlement_tier_payload,
    build_transition_payment_service_state_params, build_transition_payment_service_state_payload,
    mock_run_payment_port_contract,
};
