//! Dynamically dispatchable package-manager redirect port for idempotent configuration backup, registry redirect apply, compensating restore, and finalizer over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This folder sits directly above [`crate::declaration`] and [`crate::error`] with zero concrete, adapter, or OS process-boundary dependencies and owns the cohesive `dyn`-compatible `Send`-future `IRedirectPort` trait, invocation and lapsed-lease host-observation parameter and payload contracts, boxed reconciliation observation sums, pre-custody payload and receipt validators, typed identifier-admission and receipt-validation errors, and `#[cfg(any(test, feature = "test-support"))]` builders consumed across `call`, `reconcile`, `port_substitute`, `adapter-redirect-npm`, `install-stage-port`, `settings-catalogue`, and `plan-orchestrator`.
//! Host package-manager configuration files, registry tokens, and filesystem handles stay private behind implementing adapters while `IRedirectPort` exchanges secret-free `PrincipalId` control-principal products from [`protocol_products::deployment_identity`], `MerkleRootProduct` configuration and directory-root commitments from [`protocol_products::merkle_commitment`], lease-fenced `ExecutionStageIdempotencyKey`, `FencingToken`, `InputFingerprint`, and `ObservedServiceSettlement` primitives from [`boundary_wrappers::idempotency_primitives`], and move-only `SingleUseWrapper` presence-confirmation tokens from [`boundary_wrappers::single_use_wrapper`] whose diagnostic surfaces expose only `SingleUseFormDescriptor` and `SecretFormDescriptor` metadata from [`boundary_wrappers::secret_wrapper`].
//!
//! Requirements:
//! - `SI-07`
//! - `IC-06`
//!
//! Architectural surface and owned types:
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `u8` `tag` order (`1_u8..=N_u8`, reserving `0_u8` so zero-initialized bytes never alias a valid member), total canonical spelling `const fn name(self) -> &'static str`, boundary text admission `from_name(name: &str) -> <Identifier>Return` (`Result<<Identifier>, RedirectPortAdmissionError>`, delegated by `TryFrom<&str>`), `const fn tag(self) -> u8`, and boundary tag admission `from_tag(tag: u8) -> <Identifier>Return` (delegated by `TryFrom<u8>`):
//!   - `RedirectPortDomain` (`RedirectPortDomainReturn`; `Domain`, `ObservationKind`, spellings `"domain"`, `"observation_kind"`, tags `1_u8`, `2_u8`) typing unrecognized-name and out-of-range-tag admission refusals without holding closed-set domain names as raw strings.
//!   - `RedirectSettlementObservationKind` (`RedirectSettlementObservationKindReturn`; `UnappliedOnHost`, `CommittedOutput`, `ObservedServiceState`, spellings `"unapplied_on_host"`, `"committed_output"`, `"observed_service_state"`, tags `1_u8..=3_u8`) classifying host configuration reconciliation observations for instrumentation events and control-surface diagnostics without relying on `Debug` text.
//!   - Secret-free boundary identifier-admission error `RedirectPortAdmissionError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`) enumerating `UnrecognizedIdentifierName { domain: RedirectPortDomain, unrecognized_name: String }` and `OutOfRangeIdentifierTag { domain: RedirectPortDomain, tag: u8 }`, kept separate from runtime receipt validation so every `RedirectPortValidationError` variant maps totally to a `RedirectReceiptSlot` from [`crate::error`].
//! - Boxed host-settlement observation sums (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!   - `RedirectSettlementObservation` (`UnappliedOnHost`, `CommittedOutput(Box<RedirectOutput>)`, `ObservedServiceState(Box<ObservedServiceSettlement>)`) reporting whether a queried `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] has left zero recorded mutation on the target configuration scope (`UnappliedOnHost`), settled as a restorable `RedirectOutput` from [`crate::declaration`] (`CommittedOutput`), or yielded an objective non-output host fact (`ObservedServiceSettlement` from [`boundary_wrappers::idempotency_primitives`], such as `NoEffectObserved`, `CounterpartyStateOccupied` on external configuration drift under `FailClosedOnConfigDrift`, `DeadlineElapsedUnfulfilled`, or `RevertedOnServiceState`).
//!     `CommittedOutput` and `ObservedServiceState` box their composite payloads (`Box<RedirectOutput>` and `Box<ObservedServiceSettlement>`) against unit `UnappliedOnHost` so variant size skew stays bounded to one pointer width and `clippy::large_enum_variant` passes without suppression.
//!   - `RedirectValidatedObservationView` (`UnappliedOnHost`, `CommittedOutput(Box<RedirectValidatedOutputView>)`, `ObservedServiceState(Box<ObservedServiceSettlement>)`) carrying the conformance-checked view produced by `RedirectSettlementObservation::verify_receipt(&self, expected_forms: &RedirectOutputSlotForms) -> RedirectObservationReceiptReturn` (`Result<RedirectValidatedObservationView, RedirectPortValidationError>`), boxing `RedirectValidatedOutputView` from [`crate::declaration`] and `ObservedServiceSettlement` against unit `UnappliedOnHost` for the same pointer-width variant bound; both observation sums expose `const fn kind(&self) -> RedirectSettlementObservationKind`, `fn committed_output(&self) -> Option<...>`, and `fn observed_service_state(&self) -> Option<&ObservedServiceSettlement>`.
//! - Port invocation and reconciliation-observation parameter, payload, and validated-view structs:
//!   - `RedirectPortParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub plan_params: RedirectStagePlanParams` from [`crate::declaration`], `pub reclaimed_lease_token: Option<FencingToken>` from [`boundary_wrappers::idempotency_primitives`]) exposing non-consuming `validate_payload(&self, payload: &RedirectExecutionPayload) -> RedirectPortPayloadCheckReturn` (`Result<ExecutionIdempotencyScopeKind, RedirectPortValidationError>`).
//!     Carrying `reclaimed_lease_token: Option<FencingToken>` lets normal family-call invocations pass `None` (so the implementing adapter acquires its own in-flight lease) while lapsed-lease reconciliation passes `Some(FencingToken)` on `RedirectInvocationEnvelope::ResumeByKey` re-execution so the adapter executes under the caller's reclaimed lease without raising a self-conflicting `LiveLeaseConflict`.
//!   - `RedirectObserveParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub plan_params: RedirectStagePlanParams`, `pub expected_active_scope_form: RedirectScopeForm`, `pub reclaimed_lease_token: FencingToken`) and `RedirectObservePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub idempotency_key: ExecutionStageIdempotencyKey`, `pub recorded_input_fingerprint: InputFingerprint` computed via `KeyedDigest` and `KeyedDigestParams` from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::idempotency_primitives`], `pub authorizing_principal: PrincipalId` from [`protocol_products::deployment_identity`], `pub scoped_binding: RedirectScopedBinding` carrying committed `MerkleRootProduct` directory roots from [`protocol_products::merkle_commitment`], `pub prior_snapshot: Option<Box<RedirectBackupSnapshot>>` boxing `RedirectBackupSnapshot` from [`crate::declaration`]).
//!   - `RedirectValidatedObserveView` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub authorizing_principal: PrincipalIdView` from [`protocol_products::deployment_identity`], `pub directory_root: Option<MerkleRoot>` from [`protocol_products::merkle_commitment`], `pub prior_snapshot: Option<Box<RedirectBackupSnapshotReceiptView>>` boxing `RedirectBackupSnapshotReceiptView` from [`crate::declaration`], `pub expected_output_forms: RedirectOutputSlotForms` from [`crate::declaration`]), returned by `RedirectObserveParams::validate_payload(&self, payload: &RedirectObservePayload) -> RedirectObservePayloadCheckReturn` (`Result<RedirectValidatedObserveView, RedirectPortValidationError>`).
//! - Named future and return aliases plus cohesive `dyn`-compatible port trait `IRedirectPort`:
//!   - `RedirectPortCallReturn` (`Result<RedirectOutput, RedirectError>`), `RedirectPortCallFuture<'a>` (`Pin<Box<dyn Future<Output = RedirectPortCallReturn> + Send + 'a>>`), `RedirectPortObserveReturn` (`Result<RedirectSettlementObservation, RedirectError>`), and `RedirectPortObserveFuture<'a>` (`Pin<Box<dyn Future<Output = RedirectPortObserveReturn> + Send + 'a>>`), returning boundary objects or `RedirectError` from [`crate::error`] directly with zero per-function return wrapper.
//!   - `IRedirectPort: Send + Sync` declaring fixed 3-arity `fn invoke<'a>(&'a self, params: RedirectPortParams, payload: RedirectExecutionPayload) -> RedirectPortCallFuture<'a>` (covering `BackupAndApply`, `CompensateRestore`, and `FinalizeRedirect` across `Fresh` and `ResumeByKey` envelopes) and `fn observe_settlement<'a>(&'a self, params: RedirectObserveParams, payload: RedirectObservePayload) -> RedirectPortObserveFuture<'a>` (querying recorded host configuration settlement without mutating host files), with zero `Sized` bound, zero associated constants or types, zero generic methods, zero `async fn`, and zero `impl Trait` return types so `&dyn IRedirectPort` and `Box<dyn IRedirectPort>` dispatch dynamically across threads.
//!     Pairing `invoke` and `observe_settlement` on `IRedirectPort` keeps the irreversible `compensable` redirect capability cohesive because every redirect adapter and stateful substitute owns both forward/compensating/finalizing transitions and non-mutating lapsed-lease settlement inspection.
//! - Compact boxed receipt-validation error and pre-effect `RedirectError` conversion:
//!   - `RedirectPortValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero shared prefix or suffix across variants) enumerating `ReclaimedLeaseRequiresResumeByKey { fencing_token: FencingToken }`, `DisallowedObserveExecutionScope { operation: RedirectOperationKind, scope_kind: ExecutionIdempotencyScopeKind }`, `ScopeDisagreesWithPlan { plan_scope: RedirectScope, form_scope: RedirectScope }`, `BackupPolicyDisagreesWithPlan { plan_policy: RedirectBackupPolicy, form_policy: RedirectBackupPolicy }`, `UnexpectedPriorSnapshotForApply`, `MissingPriorSnapshotForTransition { operation: RedirectOperationKind }`, `InvalidPriorSnapshotLifecycle { operation: RedirectOperationKind, lifecycle_state: RedirectSnapshotLifecycleState }`, and `DeclarationReceipt { expected_slot: RedirectReceiptSlot, source: Box<RedirectDeclarationError> }`.
//!     Boxing `Box<RedirectDeclarationError>` inside `DeclarationReceipt` keeps `RedirectPortValidationError` pointer-sized (`<= 16` bytes) across every synchronous `Result<..., RedirectPortValidationError>` alias so both `clippy::large_enum_variant` and `clippy::result_large_err` pass without suppression.
//!   - Move-only `RedirectPortPreEffectErrorParams` (`pub disposition: RedirectPreEffectDisposition`, `pub unconsumed_single_use: Option<SingleUseWrapper>`, omitting `Clone` and `Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) consumed by `RedirectPortValidationError::into_redirect_error(self, params: RedirectPortPreEffectErrorParams) -> RedirectError` (returning `RedirectError` directly rather than in a synchronous `Err` arm) alongside `const fn receipt_slot(&self) -> RedirectReceiptSlot` and `fn declaration_error(&self) -> Option<&RedirectDeclarationError>`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: `<Type>Overrides` and `build_<type>` builders for `RedirectPortParams`, `RedirectObserveParams`, `RedirectObservePayload`, `RedirectValidatedObserveView`, and `RedirectPortPreEffectErrorParams` (with zero enum builders on closed sum types and zero stateless `IRedirectPort` stub, leaving the stateful in-memory `IRedirectPort` substitute and reusable port-contract runner to `port_substitute`).
//!
//! Branches (closed-set `Ord` and `ALL` ordering across unit identifiers and ordered parameter structs):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `RedirectPortDomain` and `RedirectSettlementObservationKind` and distinct values of `RedirectPortParams` and `RedirectObserveParams` are compared across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` orders unit variants in strictly ascending `ALL` and nonzero `u8` `tag` (`1_u8..=N_u8`) order and orders `RedirectPortParams` and `RedirectObserveParams` lexicographically by declared field order.
//!   Dependency: `Ord::cmp`, `RedirectPortDomain::tag`, and `RedirectSettlementObservationKind::tag`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending tags and deterministic parameter ordering.
//!
//! Branches (`<Identifier>::name`, `<Identifier>::tag`, `<Identifier>::from_name`, `TryFrom<&str>`, `<Identifier>::from_tag`, and `TryFrom<u8>` across `RedirectPortDomain` and `RedirectSettlementObservationKind`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-TAG`: Condition: `self` is any closed variant of `RedirectPortDomain` or `RedirectSettlementObservationKind`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling and distinct nonzero `u8` tag (`1_u8..=N_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling or nonzero `u8` tag.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches the `name()` spelling of a variant in the target identifier's `ALL` array.
//!   Decision: total spelling scan over `ALL` locates the unique owning variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no variant spelling in the target identifier's `ALL` array.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed under the target `RedirectPortDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(RedirectPortAdmissionError::UnrecognizedIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG`: Condition: boundary `tag` equals the declared nonzero `u8` `tag()` of a variant in the target identifier's `ALL` array.
//!   Decision: total tag scan over `ALL` locates the unique owning variant.
//!   Dependency: `<Identifier>::tag`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG`: Condition: boundary `tag` equals `0_u8` or exceeds the target identifier's declared `ALL` tag ceiling.
//!   Decision: tag scan exhausts `ALL` without match and fails closed under the target `RedirectPortDomain`.
//!   Dependency: `<Identifier>::tag`.
//!   Outcome: returns `Err(RedirectPortAdmissionError::OutOfRangeIdentifierTag { domain, tag })`.
//!
//! Branches (`RedirectPortParams::validate_payload`):
//! - `BRANCH-PORT-PARAMS-DISALLOWED-EXECUTION-SCOPE`: Condition: `payload.validate_scope_for_operation(self.plan_params.operation)` refuses `payload.idempotency_key.execution_scope_kind()` for `self.plan_params.operation` (`SagaCompensation` or `SagaFinalizer` on `BackupAndApply`; `SagaFinalizer` on `CompensateRestore`; `StageExecution` or `SagaCompensation` on `FinalizeRedirect`).
//!   Decision: borrows `payload` without consuming any `SingleUseWrapper` in `payload.envelope` and wraps the `RedirectDeclarationError` inside a boxed `DeclarationReceipt` error tagged with `RedirectReceiptSlot::ExecutionIdempotencyScope` from [`crate::error`].
//!   Dependency: `RedirectExecutionPayload::validate_scope_for_operation` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectPortValidationError::DeclarationReceipt { expected_slot: RedirectReceiptSlot::ExecutionIdempotencyScope, source: Box::new(declaration_error) })` while leaving `payload` unconsumed for single-use recovery.
//! - `BRANCH-PORT-PARAMS-RECLAIMED-LEASE-FRESH-REFUSED`: Condition: `payload.validate_scope_for_operation(self.plan_params.operation)` succeeds, `self.reclaimed_lease_token` is `Some(fencing_token)`, and `payload.envelope` is `RedirectInvocationEnvelope::Fresh(_)`.
//!   Decision: exhaustive `match` over `(self.reclaimed_lease_token, &payload.envelope)` refuses pairing a reclaimed lease `FencingToken` from [`boundary_wrappers::idempotency_primitives`] with a fresh input envelope ahead of host mutation, leaving `payload` unconsumed.
//!   Dependency: `RedirectExecutionPayload::validate_scope_for_operation`.
//!   Outcome: returns `Err(RedirectPortValidationError::ReclaimedLeaseRequiresResumeByKey { fencing_token })` without consuming `payload`.
//! - `BRANCH-PORT-PARAMS-VALID`: Condition: `payload.validate_scope_for_operation(self.plan_params.operation)` returns `Ok(scope_kind)` and `(self.reclaimed_lease_token, &payload.envelope)` is `(None, RedirectInvocationEnvelope::Fresh(_))`, `(None, RedirectInvocationEnvelope::ResumeByKey)`, or `(Some(_), RedirectInvocationEnvelope::ResumeByKey)`.
//!   Decision: exhaustive `match` admits the execution-key scope and invocation-envelope pairing without consuming `payload`.
//!   Dependency: `RedirectExecutionPayload::validate_scope_for_operation`.
//!   Outcome: returns `Ok(scope_kind)`.
//!
//! Branches (`RedirectObserveParams::validate_payload`):
//! - `BRANCH-OBSERVE-PARAMS-DISALLOWED-EXECUTION-SCOPE`: Condition: `!self.plan_params.operation.admits_execution_scope(payload.idempotency_key.execution_scope_kind())`.
//!   Decision: rejects reconciliation observation queries carrying an `ExecutionIdempotencyScopeKind` disallowed for `self.plan_params.operation` ahead of product decoding.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind` from [`boundary_wrappers::idempotency_primitives`] and `RedirectOperationKind::admits_execution_scope` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectPortValidationError::DisallowedObserveExecutionScope { operation: self.plan_params.operation, scope_kind: payload.idempotency_key.execution_scope_kind() })`.
//! - `BRANCH-OBSERVE-PARAMS-SCOPE-OR-POLICY-MISMATCH`: Condition: execution scope is admitted, and `self.expected_active_scope_form.scoped_binding.scope() != self.plan_params.scope` or `self.expected_active_scope_form.backup_policy != self.plan_params.backup_policy`.
//!   Decision: checks scope agreement via `RedirectScopedBindingForm::scope` ahead of backup-policy agreement and refuses disagrees-with-plan descriptors before product decoding.
//!   Dependency: `RedirectScopedBindingForm::scope` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectPortValidationError::ScopeDisagreesWithPlan { plan_scope: self.plan_params.scope, form_scope })` or `Err(RedirectPortValidationError::BackupPolicyDisagreesWithPlan { plan_policy: self.plan_params.backup_policy, form_policy })`.
//! - `BRANCH-OBSERVE-PARAMS-PRINCIPAL-OR-BINDING-RECEIPT-REFUSED`: Condition: execution scope, `RedirectScope`, and `RedirectBackupPolicy` match, and `payload.authorizing_principal.decode_receipt(PrincipalIdReceiptParams { accepted_form: self.expected_active_scope_form.principal_form })` fails or `payload.scoped_binding.verify_receipt(self.expected_active_scope_form.scoped_binding)` fails.
//!   Decision: validates `PrincipalId` via `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`] (wrapping `DeploymentIdentityError` into `RedirectDeclarationError::DeploymentIdentity`) and validates `RedirectScopedBinding` (including any directory-root `MerkleRootProduct` from [`protocol_products::merkle_commitment`]) via `RedirectScopedBinding::verify_receipt`, boxing any failure under `RedirectReceiptSlot::InputScopeTarget`.
//!   Dependency: `PrincipalId::decode_receipt` and `RedirectScopedBinding::verify_receipt`.
//!   Outcome: returns `Err(RedirectPortValidationError::DeclarationReceipt { expected_slot: RedirectReceiptSlot::InputScopeTarget, source: Box::new(declaration_error) })`.
//! - `BRANCH-OBSERVE-PARAMS-PRIOR-SNAPSHOT-PRESENCE-OR-LIFECYCLE-REFUSED`: Condition: execution scope, scope form, principal, and scoped binding pass, and `(self.plan_params.operation, payload.prior_snapshot.as_deref())` is `(BackupAndApply, Some(_))`, `(CompensateRestore | FinalizeRedirect, None)`, `(CompensateRestore, Some(snapshot))` with `snapshot.form().lifecycle_state == RedirectSnapshotLifecycleState::CompensatedRestored`, or `(FinalizeRedirect, Some(snapshot))` with `snapshot.form().lifecycle_state` equal to `CompensatedRestored` or `FinalizedActive`.
//!   Decision: exhaustive `match` over `RedirectOperationKind`, `Option<&RedirectBackupSnapshot>`, and `RedirectSnapshotLifecycleState` rejects unexpected, missing, or transition-incompatible prior snapshots ahead of snapshot product decoding.
//!   Dependency: `RedirectBackupSnapshot::form` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectPortValidationError::UnexpectedPriorSnapshotForApply)`, `Err(RedirectPortValidationError::MissingPriorSnapshotForTransition { operation })`, or `Err(RedirectPortValidationError::InvalidPriorSnapshotLifecycle { operation, lifecycle_state })`.
//! - `BRANCH-OBSERVE-PARAMS-PRIOR-SNAPSHOT-RECEIPT-REFUSED`: Condition: `(self.plan_params.operation, payload.prior_snapshot.as_deref())` carries an admitted prior snapshot lifecycle state (`ProvisionalApplied | FinalizedActive` on `CompensateRestore`; `ProvisionalApplied` on `FinalizeRedirect`), and `snapshot.verify_receipt(expected_prior_form)` fails against the `RedirectBackupSnapshotForm` projected from `self.expected_active_scope_form` and `snapshot.form().lifecycle_state`.
//!   Decision: delegates full snapshot form, principal, binding, prior-baseline, and applied-root conformance checking to `RedirectBackupSnapshot::verify_receipt` and boxes any `RedirectDeclarationError` under `RedirectReceiptSlot::InputPriorSnapshot`.
//!   Dependency: `RedirectBackupSnapshot::form` and `RedirectBackupSnapshot::verify_receipt` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectPortValidationError::DeclarationReceipt { expected_slot: RedirectReceiptSlot::InputPriorSnapshot, source: Box::new(declaration_error) })`.
//! - `BRANCH-OBSERVE-PARAMS-VALID`: Condition: execution scope, scope and backup-policy agreement, `PrincipalId` receipt, `RedirectScopedBinding` receipt, and `prior_snapshot` transition and receipt checks all succeed.
//!   Decision: computes `expected_output_forms` via `RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams { operation: self.plan_params.operation, scope_form: self.expected_active_scope_form })` and packages the decoded `PrincipalIdView`, `Option<MerkleRoot>`, boxed `Option<Box<RedirectBackupSnapshotReceiptView>>`, and `RedirectOutputSlotForms`.
//!   Dependency: `PrincipalId::decode_receipt`, `RedirectScopedBinding::verify_receipt`, `RedirectBackupSnapshot::verify_receipt`, and `RedirectOutputSlotForms::from_validated_slots`.
//!   Outcome: returns `Ok(RedirectValidatedObserveView)`.
//!
//! Branches (`RedirectSettlementObservation` and `RedirectValidatedObservationView` inspection and `RedirectSettlementObservation::verify_receipt`):
//! - `BRANCH-OBSERVATION-UNAPPLIED-INSPECT-AND-VERIFY`: Condition: `self` is `UnappliedOnHost` across `kind`, `committed_output`, `observed_service_state`, and `RedirectSettlementObservation::verify_receipt`.
//!   Decision: exhaustive `match` returns `RedirectSettlementObservationKind::UnappliedOnHost`, `None` for committed-output and service-state borrows, and `Ok(RedirectValidatedObservationView::UnappliedOnHost)` on `verify_receipt`.
//!   Dependency: none.
//!   Outcome: returns `RedirectSettlementObservationKind::UnappliedOnHost`, `None`, and `Ok(RedirectValidatedObservationView::UnappliedOnHost)`.
//! - `BRANCH-OBSERVATION-OBSERVED-SERVICE-STATE-INSPECT-AND-VERIFY`: Condition: `self` is `ObservedServiceState(settlement)` across `kind`, `committed_output`, `observed_service_state`, and `RedirectSettlementObservation::verify_receipt`.
//!   Decision: exhaustive `match` returns `RedirectSettlementObservationKind::ObservedServiceState`, `None` for `committed_output`, `Some(settlement.as_ref())` for `observed_service_state`, and clones the boxed validated `ObservedServiceSettlement` into `Ok(RedirectValidatedObservationView::ObservedServiceState(settlement.clone()))`.
//!   Dependency: `Clone::clone` on `Box<ObservedServiceSettlement>`.
//!   Outcome: returns `RedirectSettlementObservationKind::ObservedServiceState`, `None`, `Some(&ObservedServiceSettlement)`, and `Ok(RedirectValidatedObservationView::ObservedServiceState(...))`.
//! - `BRANCH-OBSERVATION-COMMITTED-OUTPUT-OPERATION-MISMATCH`: Condition: `self` is `RedirectSettlementObservation::CommittedOutput(output)` and `output.operation != expected_forms.operation`.
//!   Decision: classifies the failing output slot as `RedirectReceiptSlot::OutputOperation`, delegates conformance refusal construction to `output.verify_receipt(expected_forms)`, and boxes the resulting `RedirectDeclarationError`.
//!   Dependency: `RedirectOutput::verify_receipt` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectPortValidationError::DeclarationReceipt { expected_slot: RedirectReceiptSlot::OutputOperation, source: Box::new(declaration_error) })`.
//! - `BRANCH-OBSERVATION-COMMITTED-OUTPUT-ACTIVE-SCOPE-MISMATCH`: Condition: `self` is `RedirectSettlementObservation::CommittedOutput(output)`, `output.operation == expected_forms.operation`, and `output.active_scope_form != expected_forms.active_scope_form`.
//!   Decision: classifies the failing output slot as `RedirectReceiptSlot::OutputActiveScope`, delegates conformance refusal construction to `output.verify_receipt(expected_forms)`, and boxes the resulting `RedirectDeclarationError`.
//!   Dependency: `RedirectOutput::verify_receipt` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectPortValidationError::DeclarationReceipt { expected_slot: RedirectReceiptSlot::OutputActiveScope, source: Box::new(declaration_error) })`.
//! - `BRANCH-OBSERVATION-COMMITTED-OUTPUT-SNAPSHOT-RECEIPT-REFUSED`: Condition: `self` is `RedirectSettlementObservation::CommittedOutput(output)`, `output.operation == expected_forms.operation`, `output.active_scope_form == expected_forms.active_scope_form`, and `output.verify_receipt(expected_forms)` fails inside `output.backup_snapshot.verify_receipt(expected_forms.backup_snapshot_form)`.
//!   Decision: classifies the failing output slot as `RedirectReceiptSlot::OutputBackupSnapshot` without wildcard-matching `RedirectDeclarationError` and boxes the returned `RedirectDeclarationError`.
//!   Dependency: `RedirectOutput::verify_receipt` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectPortValidationError::DeclarationReceipt { expected_slot: RedirectReceiptSlot::OutputBackupSnapshot, source: Box::new(declaration_error) })`.
//! - `BRANCH-OBSERVATION-COMMITTED-OUTPUT-VALID`: Condition: `self` is `CommittedOutput(output)` across `kind`, `committed_output`, `observed_service_state`, and `RedirectSettlementObservation::verify_receipt(&self, expected_forms)` where `output.verify_receipt(expected_forms)` succeeds.
//!   Decision: `kind` returns `RedirectSettlementObservationKind::CommittedOutput`, `committed_output` borrows `Some(output.as_ref())`, `observed_service_state` returns `None`, and `verify_receipt` boxes the validated `RedirectValidatedOutputView` inside `RedirectValidatedObservationView::CommittedOutput(Box::new(validated_view))`.
//!   Dependency: `RedirectOutput::verify_receipt` from [`crate::declaration`].
//!   Outcome: returns `RedirectSettlementObservationKind::CommittedOutput`, `Some(...)` for `committed_output`, `None` for `observed_service_state`, and `Ok(RedirectValidatedObservationView::CommittedOutput(Box<RedirectValidatedOutputView>))`.
//!
//! Branches (`RedirectPortValidationError`, `RedirectPortAdmissionError`, and `RedirectPortPreEffectErrorParams` inspection, `RedirectError` conversion, diagnostics, and test equality):
//! - `BRANCH-VALIDATION-ERROR-SLOT-AND-DECLARATION-INSPECT`: Condition: `receipt_slot(&self)` or `declaration_error(&self)` is evaluated across every variant of `RedirectPortValidationError`.
//!   Decision: exhaustive `match` maps `ReclaimedLeaseRequiresResumeByKey` and `DisallowedObserveExecutionScope` to `RedirectReceiptSlot::ExecutionIdempotencyScope`, `ScopeDisagreesWithPlan` and `BackupPolicyDisagreesWithPlan` to `RedirectReceiptSlot::InputScopeTarget`, `UnexpectedPriorSnapshotForApply`, `MissingPriorSnapshotForTransition`, and `InvalidPriorSnapshotLifecycle` to `RedirectReceiptSlot::InputPriorSnapshot`, and `DeclarationReceipt { expected_slot, .. }` to `*expected_slot`, while `declaration_error` borrows `Some(source.as_ref())` on `DeclarationReceipt` and returns `None` on local port variants.
//!   Dependency: none.
//!   Outcome: returns the total `RedirectReceiptSlot` from [`crate::error`] and `Option<&RedirectDeclarationError>`.
//! - `BRANCH-VALIDATION-ERROR-INTO-REDIRECT-ERROR`: Condition: `RedirectPortValidationError::into_redirect_error(self, params)` consumes a `DeclarationReceipt { expected_slot, source }` variant or a local port-validation variant with `params: RedirectPortPreEffectErrorParams`.
//!   Decision: resolves `expected_slot = self.receipt_slot()`, unboxes `Some(*source)` on `DeclarationReceipt` or sets `declaration_error: None` on local port-validation variants, and delegates to `RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams { disposition: params.disposition, detail: RedirectLiveRefusalDetail::ReceiptFormRefusal { expected_slot, declaration_error }, unconsumed_single_use: params.unconsumed_single_use })` from [`crate::error`].
//!   Dependency: `RedirectPortValidationError::receipt_slot` and `RedirectError::from_pre_effect_refusal_detail`.
//!   Outcome: returns `RedirectError` carrying the widened pre-effect `RedirectDisposition`, `RedirectRefusalDetail::ReceiptFormRefusal`, any underlying `RedirectDeclarationError` source chain intact, and any unconsumed `SingleUseWrapper` moved intact for caller recovery.
//! - `BRANCH-PORT-ERRORS-DEBUG-DISPLAY-AND-SOURCE-CHAIN`: Condition: `RedirectPortAdmissionError`, `RedirectPortValidationError`, or `RedirectPortPreEffectErrorParams` is formatted via `std::fmt::Debug` or `std::fmt::Display`, or `std::error::Error::source` is inspected on `RedirectPortAdmissionError` or `RedirectPortValidationError`.
//!   Decision: formats canonical `<Identifier>::name()` spellings, non-secret `FencingToken` sequence metadata, underlying `RedirectDeclarationError` messages, and `SingleUseFormDescriptor` metadata alone via `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`] (exposing `SecretFormDescriptor` metadata alone from [`boundary_wrappers::secret_wrapper`] without reading payload bytes), and returns `Some(source.as_ref())` from `RedirectPortValidationError::source` on `DeclarationReceipt` and `None` on local port variants and on `RedirectPortAdmissionError::source`.
//!   Dependency: `<Identifier>::name`, `SingleUseWrapper::form_descriptor`, and `RedirectDeclarationError` `Display` and `Error` implementations.
//!   Outcome: writes secret-free diagnostic output and preserves typed `Error::source` chains unchanged.
//! - `BRANCH-TEST-PRE-EFFECT-ERROR-PARAMS-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `RedirectPortPreEffectErrorParams` values are compared via `PartialEq::eq`.
//!   Decision: compares `disposition` (`RedirectPreEffectDisposition`) and `Option<SingleUseWrapper>` delegating to constant-time `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Dependency: `RedirectPreEffectDisposition::eq` and `SingleUseWrapper::eq`.
//!   Outcome: returns `true` when `disposition` and any unconsumed `SingleUseWrapper` form descriptor and payload bytes match identically, and `false` on any mismatch.

mod error_fmt;
mod identifiers;
mod interface;
mod interface_port;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_errors_and_port;
#[cfg(test)]
mod test_observation;
#[cfg(test)]
mod test_observe_and_observation;
mod validation;

pub use self::interface::{
    RedirectObservationReceiptReturn, RedirectPortAdmissionError, RedirectPortDomain,
    RedirectPortDomainReturn, RedirectSettlementObservation, RedirectSettlementObservationKind,
    RedirectSettlementObservationKindReturn, RedirectValidatedObservationView,
};
pub use self::interface_port::{
    IRedirectPort, RedirectObserveParams, RedirectObservePayload,
    RedirectObservePayloadCheckReturn, RedirectPortCallFuture, RedirectPortCallReturn,
    RedirectPortObserveFuture, RedirectPortObserveReturn, RedirectPortParams,
    RedirectPortPayloadCheckReturn, RedirectPortPreEffectErrorParams, RedirectPortValidationError,
    RedirectValidatedObserveView,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    RedirectObserveParamsOverrides, RedirectObservePayloadOverrides, RedirectPortParamsOverrides,
    RedirectPortPreEffectErrorParamsOverrides, RedirectValidatedObserveViewOverrides,
    build_redirect_observe_params, build_redirect_observe_payload, build_redirect_port_params,
    build_redirect_port_pre_effect_error_params, build_redirect_validated_observe_view,
};
