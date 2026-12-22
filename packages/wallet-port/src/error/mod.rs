//! Concrete-independent failure dispositions, external wallet refusal details, and thread-safe wallet family error over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This folder owns the single family error surface consumed across `wallet-port/{port,call,port_substitute}`, `adapter-wallet-eip1193`, `adapter-wallet-walletconnect`, application stage concretes, `plan-orchestrator`, and diagnostic shells with zero concrete, adapter, or vendor RPC types leaked onto the port.
//! `WalletError` pairs a concrete-independent `WalletDisposition` with either a uniquely owned opaque member error (`Box<dyn std::error::Error + Send + Sync + 'static>`, zero `Arc`/`Rc`, recoverable by reference via `downcast_member_source`) or a closed `WalletRefusalDetail`, attributes every failure to a closed `WalletFailedCapability`, optional `WalletIdentifier`, and bypass-free `WalletRecoveryAction` (`XA-04`), and returns any unconsumed `SingleUseWrapper` presence-confirmation ticket by move on live `ValueRefusal` and `PreEffectFailure` outcomes while forbidding raw secrets and forbidding single-use wrapper retention on post-custody dispositions or `ReplayedFailure` (`IW-07`, `BS32`).
//!
//! Requirements:
//! - `IW-07@v2`
//! - `XA-04@v2`
//! - `BS32`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every enum's variants):
//! - Closed-set identifiers and disposition narrowings (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, WalletErrorValidationReason>`, delegated by `TryFrom<&str>`):
//!   - `WalletErrorDomain` (`WalletErrorDomainAdmissionReturn`; `Domain` `"domain"`, `Disposition` `"disposition"`, `RecoverableDisposition` `"recoverable_disposition"`, `PostCustodyDisposition` `"post_custody_disposition"`, `ReplayedDisposition` `"replayed_disposition"`, `FailedCapability` `"failed_capability"`, `RecoveryAction` `"recovery_action"`, `ALL: [Self; 7]`) typing unknown-spelling boundary refusals without holding closed-set names as text.
//!   - `WalletDisposition` (`WalletDispositionAdmissionReturn`; `ValueRefusal` with spelling `"value_refusal"`, `PreEffectFailure` with spelling `"pre_effect_failure"`, `SettledPostEffectFailure` with spelling `"settled_post_effect_failure"`, `AmbiguousInFlightFailure` with spelling `"ambiguous_in_flight_failure"`, `ALL: [Self; 4]`):
//!     Exposes `const fn permits_single_use_recovery(self) -> bool` (`true` for `ValueRefusal` and `PreEffectFailure`; `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`) and consuming narrowing `const fn into_narrowing(self) -> WalletDispositionNarrowing`.
//!   - Narrowed disposition subsets preventing illegal single-use wrapper retention at compile time across infallible constructors:
//!     - `RecoverableWalletDisposition` (`RecoverableWalletDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, spellings `"value_refusal"` and `"pre_effect_failure"`, `ALL: [Self; 2]`, `const fn into_disposition(self) -> WalletDisposition`).
//!     - `PostCustodyWalletDisposition` (`PostCustodyWalletDispositionAdmissionReturn`; `SettledPostEffect`, `AmbiguousInFlight`, spellings `"settled_post_effect_failure"` and `"ambiguous_in_flight_failure"`, `ALL: [Self; 2]`, `const fn into_disposition(self) -> WalletDisposition`).
//!     - `ReplayedWalletDisposition` (`ReplayedWalletDispositionAdmissionReturn`; `ValueRefusal`, `SettledPostEffect`, spellings `"value_refusal"` and `"settled_post_effect_failure"`, `ALL: [Self; 2]`, `const fn into_disposition(self) -> WalletDisposition`).
//!     - `WalletDispositionNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Recoverable(RecoverableWalletDisposition)`, `PostCustody(PostCustodyWalletDisposition)`, exposing `const fn into_disposition(self) -> WalletDisposition`).
//!   - `WalletFailedCapability` (`WalletFailedCapabilityAdmissionReturn`; `MemberDispatch` `"wallet_member_dispatch"`, `ReceiptAndIsolationGate` `"wallet_receipt_and_isolation_gate"`, `ActiveSessionInspection` `"wallet_active_session_inspection"`, `ExplicitNonceIntentSigning` `"wallet_explicit_nonce_intent_signing"`, `ALL: [Self; 4]`), exposing `const fn for_operation(operation: WalletOperationKind) -> Self` over `WalletOperationKind` from [`crate::declaration`] (`XA-04`).
//!   - `WalletRecoveryAction` (`WalletRecoveryActionAdmissionReturn`; `SelectConfiguredMember` `"select_configured_member"`, `SwitchChainOrAccount` `"switch_chain_or_account"`, `RetryPromptOrSelectLocalCustody` `"retry_prompt_or_select_local_custody"`, `CorrectRequestOrAccessScope` `"correct_request_or_access_scope"`, `InspectTransportOrReconcileKey` `"inspect_transport_or_reconcile_key"`, `ALL: [Self; 5]`), encoding actionable bypass-free recovery guidance (`XA-04`, `IW-07`).
//! - Concrete-independent external wallet refusal details (boxing multi-field `Caip2ChainId`, `Caip10AccountId`, `PrincipalId`, `WalletCallBounds`, `WalletDeclarationError`, and `ObservedSettlementOutcome` payloads under unique `Box` ownership with zero `Arc`/`Rc` so enum variant widths stay uniform and `Result<_, WalletError>` stays strictly below the stack error-size ceiling while `Caip10AccountId` carries pre-validated namespace narrowings):
//!   - `WalletRefusedSlot` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Operation { received: WalletOperationKind }`, `Input { slot: WalletInputSlot }`, `Output { slot: WalletOutputSlot }`) typing slot-acceptance refusals over closed slot identifiers from [`crate::declaration`] without holding slot names as text.
//!   - `WalletSecretIsolationRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ForbiddenSecretMaterial { material_kind: SecretMaterialKind, custody_class: SecretCustodyClass }`, `InvalidPresenceTicket { policy: WalletPresenceTicketPolicy, actual_form: Option<SingleUseFormDescriptor> }`, `UnexpectedTransportAuthToken { actual_form: SecretFormDescriptor }`) over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::single_use_wrapper`], recording `IW-07` signing-only secret-isolation and presence-ticket policy violations from closed policies and form descriptors alone with zero raw secret bytes.
//!   - `WalletAccessScopeRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Chain { chain_id: Box<Caip2ChainId> }`, `Account { account: Box<Caip10AccountId> }`, `TargetContract { target_contract: Box<PrincipalId>, expected_principal_form: PrincipalIdFormDescriptor }`, `Action { action_kind: IntentActionKind }`) over [`crate::declaration`], [`protocol_products::deployment_identity`], and [`protocol_products::intent_and_voucher_forms`].
//!   - `WalletCompositionContractRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) typing composition-contract refusals over [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`]:
//!     - Scope and call-bounds variants: `UnsupportedExecutionScope { actual_scope: IdempotencyScopeKind }` and `CallBoundsExceedMemberCeiling { plan_bounds: Box<WalletCallBounds>, member_bounds: Box<WalletCallBounds> }`.
//!     - Member-declaration omission variants: `MissingRequiredCrossSlotRelation { operation: WalletOperationKind, missing_relation: WalletCrossSlotRelation }` and `MissingOutputInheritanceRule { operation: WalletOperationKind, missing_rule: WalletOutputInheritanceRule }`.
//!     - Refusal-kind admission variants: `UnknownAcceptanceRefusalKindName { unrecognized_name: String }` and `UnknownAcceptanceRefusalKindWireCode { wire_code: u8 }`.
//!     - Rationale: no `WalletDeclarationError` variant carries these payloads, so they travel as `CompositionContract` rather than as `DeclarationValidation`.
//!   - `LiveWalletRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`), excluding `ReplayedFailure` so live pre-effect and non-irreversible refusals pair safely with `Option<SingleUseWrapper>` recovery while exposing infallible widening `fn into_refusal_detail(self) -> WalletRefusalDetail`:
//!     - Family dispatch, receipt-form, and idempotency variants: `ReceiptFormRefusal { refused_slot: WalletRefusedSlot }`, `UnselectedIdentifier { identifier: WalletIdentifier }`, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!     - Signing-only isolation, receipt/declaration validation, namespace, chain/account, and access-scope variants: `SecretIsolation { violation: WalletSecretIsolationRefusal }`, `DeclarationValidation { error: Box<WalletDeclarationError> }`, `NamespaceOrProtocol { wallet_identifier: WalletIdentifier, namespace: Caip2ChainNamespace, protocol: WalletSigningProtocol }`, `ChainOrAccountMismatch { expected_chain_id: Box<Caip2ChainId>, actual_chain_id: Box<Caip2ChainId>, expected_account: Box<Caip10AccountId>, actual_account: Box<Caip10AccountId> }`, and `AccessScope { violation: WalletAccessScopeRefusal }`.
//!     - Post-quantum/rotation signer-authority, user-prompt rejection, and emitted-intent variants: `SignerAuthority { action_kind: IntentActionKind, actual_scheme: SignatureSchemeId, pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>, signer_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor> }` (over [`protocol_products::key_commitment`]), `UserPromptRejected { operation: WalletOperationKind, target_chain_id: Box<Caip2ChainId>, signer_account: Box<Caip10AccountId>, intent_nonce: Option<IntentNonce> }`, and `EmittedSignedIntentForm { expected_form: SignedIntentFormDescriptor, actual_form: Option<SignedIntentFormDescriptor> }`.
//!     - Composition-contract variant: `CompositionContract { violation: WalletCompositionContractRefusal }`.
//!   - `WalletRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`), enumerating the `14` live variants above plus `ReplayedFailure { outcome: Box<ObservedSettlementOutcome> }` over data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`], and exposing consuming narrowing `fn into_narrowing(self) -> WalletRefusalDetailNarrowing` (`WalletRefusalDetailNarrowing { Live(LiveWalletRefusalDetail), Replayed(Box<ObservedSettlementOutcome>) }`).
//! - Uniquely owned secret-safe thread-safe family error `WalletError`, cause envelopes, and boundary validation types (`Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes):
//!   - Named signature aliases: `WalletOpaqueMemberError = Box<dyn std::error::Error + Send + Sync + 'static>`, `WalletMemberSourceRef<'a> = Option<&'a (dyn std::error::Error + Send + Sync + 'static)>`, `WalletStdErrorSource<'a> = Option<&'a (dyn std::error::Error + 'static)>`, and `WalletErrorTryNewReturn = Result<WalletError, WalletErrorInvariantError>`.
//!   - Closed family-level cause `WalletErrorCause` (`Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `RefusalDetail(WalletRefusalDetail)`, `MemberSource(WalletOpaqueMemberError)`) and compile-time validated cause sum `ValidatedWalletErrorCause` (`Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `RecoverableRefusal { disposition: RecoverableWalletDisposition, detail: LiveWalletRefusalDetail, unconsumed_presence_ticket: Option<SingleUseWrapper> }`, `PostCustodyRefusal { disposition: PostCustodyWalletDisposition, detail: LiveWalletRefusalDetail }`, `ReplayedFailure { disposition: ReplayedWalletDisposition, outcome: Box<ObservedSettlementOutcome> }`, `RecoverableMemberSource { disposition: RecoverableWalletDisposition, source: WalletOpaqueMemberError, unconsumed_presence_ticket: Option<SingleUseWrapper> }`, `PostCustodyMemberSource { disposition: PostCustodyWalletDisposition, source: WalletOpaqueMemberError }`).
//!   - Boundary validation reason `WalletErrorValidationReason` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `UnknownIdentifierName { domain: WalletErrorDomain, unrecognized_name: String }`, `SingleUseTicketForbiddenOnPostCustodyDisposition { disposition: PostCustodyWalletDisposition }`, `SingleUseTicketForbiddenOnReplayedFailure`, `InvalidDispositionForReplayedFailure { disposition: WalletDisposition }`) and move-preserving boundary refusal `WalletErrorInvariantError` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`):
//!     Holds private `reason: WalletErrorValidationReason` and `unconsumed_presence_ticket: Option<SingleUseWrapper>`, constructed infallibly via `WalletErrorInvariantError::new(params: WalletErrorInvariantErrorConstructorParams) -> Self` over `WalletErrorInvariantErrorConstructorParams` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub reason: WalletErrorValidationReason, pub unconsumed_presence_ticket: Option<SingleUseWrapper> }`), and exposes `const fn reason(&self) -> &WalletErrorValidationReason`, `const fn unconsumed_presence_ticket(&self) -> Option<&SingleUseWrapper>`, and `fn into_unconsumed_presence_ticket(self) -> Option<SingleUseWrapper>`.
//!   - `WalletError` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`), holding private `disposition: WalletDisposition`, `failed_capability: WalletFailedCapability`, `member_id: Option<WalletIdentifier>`, `recovery_action: WalletRecoveryAction`, `cause: WalletErrorCause`, and `unconsumed_presence_ticket: Option<SingleUseWrapper>`:
//!     - Boundary constructor: `WalletError::try_new(params: WalletErrorConstructorParams) -> WalletErrorTryNewReturn` over `WalletErrorConstructorParams` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub disposition: WalletDisposition, pub failed_capability: WalletFailedCapability, pub member_id: Option<WalletIdentifier>, pub recovery_action: WalletRecoveryAction, pub cause: WalletErrorCause, pub unconsumed_presence_ticket: Option<SingleUseWrapper> }`).
//!     - Infallible production constructors (exhaustive mappings with zero runtime checks, zero defaults, and zero `unwrap`/`expect`/`panic!`):
//!       - `WalletError::from_validated(params: ValidatedWalletErrorParams) -> Self` over `ValidatedWalletErrorParams` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub failed_capability: WalletFailedCapability, pub member_id: Option<WalletIdentifier>, pub recovery_action: WalletRecoveryAction, pub cause: ValidatedWalletErrorCause }`).
//!       - `WalletError::from_live_refusal(params: LiveWalletRefusalErrorParams) -> Self` over `LiveWalletRefusalErrorParams` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub disposition: RecoverableWalletDisposition, pub failed_capability: WalletFailedCapability, pub member_id: Option<WalletIdentifier>, pub recovery_action: WalletRecoveryAction, pub detail: LiveWalletRefusalDetail, pub unconsumed_presence_ticket: Option<SingleUseWrapper> }`).
//!       - `WalletError::from_replayed_failure(params: ReplayedWalletFailureErrorParams) -> Self` over `ReplayedWalletFailureErrorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub disposition: ReplayedWalletDisposition, pub failed_capability: WalletFailedCapability, pub member_id: Option<WalletIdentifier>, pub recovery_action: WalletRecoveryAction, pub outcome: Box<ObservedSettlementOutcome> }`).
//!       - `WalletError::from_recoverable_member_error<E: std::error::Error + Send + Sync + 'static>(params: RecoverableMemberWalletErrorParams<E>) -> Self` over `RecoverableMemberWalletErrorParams<E>` (`!Clone`, `!Copy`, `Debug`, `PartialEq` where `E: PartialEq`, `Eq` where `E: Eq`, `Send + Sync + 'static`; `{ pub disposition: RecoverableWalletDisposition, pub failed_capability: WalletFailedCapability, pub member_id: WalletIdentifier, pub recovery_action: WalletRecoveryAction, pub source: E, pub unconsumed_presence_ticket: Option<SingleUseWrapper> }`).
//!       - `WalletError::from_post_custody_member_error<E: std::error::Error + Send + Sync + 'static>(params: PostCustodyMemberWalletErrorParams<E>) -> Self` over `PostCustodyMemberWalletErrorParams<E>` (`Clone` where `E: Clone`, `Copy` where `E: Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub disposition: PostCustodyWalletDisposition, pub failed_capability: WalletFailedCapability, pub member_id: WalletIdentifier, pub recovery_action: WalletRecoveryAction, pub source: E }`).
//!     - Non-consuming inspection and opaque member-source downcasting: `const fn disposition(&self) -> WalletDisposition`, `const fn failed_capability(&self) -> WalletFailedCapability`, `const fn member_id(&self) -> Option<WalletIdentifier>`, `const fn recovery_action(&self) -> WalletRecoveryAction`, `const fn refusal_detail(&self) -> Option<&WalletRefusalDetail>`, `const fn has_member_source(&self) -> bool`, `fn member_source(&self) -> WalletMemberSourceRef<'_>`, `fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `const fn unconsumed_presence_ticket(&self) -> Option<&SingleUseWrapper>`, and `fn unconsumed_presence_ticket_form(&self) -> Option<SingleUseFormDescriptor>`.
//!     - Consuming single-use recovery and full decomposition: `fn into_unconsumed_presence_ticket(self) -> Option<SingleUseWrapper>` and `fn into_parts(self) -> WalletErrorParts` (`WalletErrorParts`: `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub disposition: WalletDisposition, pub failed_capability: WalletFailedCapability, pub member_id: Option<WalletIdentifier>, pub recovery_action: WalletRecoveryAction, pub cause: WalletErrorCause, pub unconsumed_presence_ticket: Option<SingleUseWrapper> }`).
//!     - Outer equality (`PartialEq`, `Eq` on `WalletError`, `WalletErrorInvariantError`, `WalletErrorCause`, `ValidatedWalletErrorCause`, and all ticket- or cause-bearing params and `WalletErrorParts` structs): compares all owned metadata fields and `WalletRefusalDetail` values, treats two `MemberSource` arms as equal at the opaque source boundary while distinguishing `MemberSource` from `RefusalDetail`, and compares `unconsumed_presence_ticket` via `SingleUseWrapper` constant-time equality under `#[cfg(any(test, feature = "test-support"))]` and via `SingleUseWrapper::form_descriptor` under `#[cfg(not(any(test, feature = "test-support")))]` so downstream member errors carrying `WalletError` derive `PartialEq` and `Eq` in production without exposing payload byte comparisons outside test configurations.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Synthetic member error `SampleWalletMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `pub member_id: WalletIdentifier`, `pub diagnostic_code: u16`) with `SampleWalletMemberErrorOverrides` and `build_sample_wallet_member_error` proving opaque member-source downcasting without concrete-package dependencies.
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct:
//!     - Error, validated-cause, and decomposition builders: `WalletErrorConstructorParamsOverrides`, `build_wallet_error_constructor_params`, `build_wallet_error` (calling `WalletError::try_new`), `ValidatedWalletErrorParamsOverrides`, `build_validated_wallet_error_params`, `LiveWalletRefusalErrorParamsOverrides`, `build_live_wallet_refusal_error_params`, `ReplayedWalletFailureErrorParamsOverrides`, `build_replayed_wallet_failure_error_params`, `WalletErrorPartsOverrides`, `build_wallet_error_parts`, `WalletErrorInvariantErrorConstructorParamsOverrides`, `build_wallet_error_invariant_error_constructor_params`, and `build_wallet_error_invariant_error` (calling `WalletErrorInvariantError::new`).
//!     - Generic member-error parameter builders: parameter-free `RecoverableMemberWalletErrorParamsOverrides` and `PostCustodyMemberWalletErrorParamsOverrides` paired with handed-source `build_recoverable_member_wallet_error_params` and `build_post_custody_member_wallet_error_params` (taking leading `source: E` ahead of non-generic overrides).
//!
//! Branches (canonical `Ord`, `ALL`, and `BTreeSet` ordering across closed identifiers, narrowed disposition subsets, and ordered refusal sums):
//! - `BRANCH-CLOSED-SET-ORDER@v2`:
//!   Condition: `ALL` on `WalletErrorDomain`, `WalletDisposition`, `RecoverableWalletDisposition`, `PostCustodyWalletDisposition`, `ReplayedWalletDisposition`, `WalletFailedCapability`, and `WalletRecoveryAction` is compared across adjacent pairs and `BTreeSet` insertion, and `WalletDispositionNarrowing`, `WalletRefusedSlot`, `WalletSecretIsolationRefusal`, `WalletAccessScopeRefusal`, and `WalletCompositionContractRefusal` are compared across distinct variants and single-field differences.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` order and orders parameterized sums deterministically by variant then declared fields.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending `Ord` order.
//!
//! Branches (`name` and `try_from_name` / `TryFrom<&str>` across all closed identifiers and narrowed disposition subsets):
//! - `BRANCH-IDENTIFIER-SPELLING`:
//!   Condition: any closed variant of `WalletErrorDomain`, `WalletDisposition`, `RecoverableWalletDisposition`, `PostCustodyWalletDisposition`, `ReplayedWalletDisposition`, `WalletFailedCapability`, or `WalletRecoveryAction` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct static lowercase snake-case `&'static str` spelling (with narrowed disposition subsets matching their widened `WalletDisposition` spelling).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one spelling in the target closed set's `ALL` slice on `try_from_name` or `TryFrom<&str>`.
//!   Decision: total spelling comparison across `ALL` locates the unique variant owning `name`.
//!   Dependency: `<ClosedSet>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target closed set's `ALL` slice (including empty text, uppercase characters, whitespace padding, or unrecognized names).
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `<ClosedSet>::name`.
//!   Outcome: returns `Err(WalletErrorValidationReason::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`WalletDisposition`, narrowed disposition conversions, `WalletFailedCapability::for_operation`, and `LiveWalletRefusalDetail` / `WalletRefusalDetail` conversions):
//! - `BRANCH-DISPOSITION-RECOVERY-AND-NARROWING`:
//!   Condition: `WalletDisposition` is evaluated via `permits_single_use_recovery(self)` or `into_narrowing(self)`, or `RecoverableWalletDisposition`, `PostCustodyWalletDisposition`, `ReplayedWalletDisposition`, or `WalletDispositionNarrowing` is widened via `into_disposition(self)`.
//!   Decision: exhaustive `match` classifies `ValueRefusal` and `PreEffectFailure` as `true` / `WalletDispositionNarrowing::Recoverable`, classifies `SettledPostEffectFailure` and `AmbiguousInFlightFailure` as `false` / `WalletDispositionNarrowing::PostCustody`, and widens each narrowed subset back to its exact `WalletDisposition` variant with zero runtime checks.
//!   Dependency: none.
//!   Outcome: returns the exact `bool`, `WalletDispositionNarrowing`, or widened `WalletDisposition`.
//! - `BRANCH-CAPABILITY-FOR-OPERATION`:
//!   Condition: `WalletFailedCapability::for_operation(operation)` is evaluated for `WalletOperationKind::InspectActiveSession` or `WalletOperationKind::SignExplicitNonceIntent`.
//!   Decision: exhaustive `match` maps `InspectActiveSession` to `WalletFailedCapability::ActiveSessionInspection` and `SignExplicitNonceIntent` to `WalletFailedCapability::ExplicitNonceIntentSigning` (`XA-04`).
//!   Dependency: `WalletOperationKind` from [`crate::declaration`].
//!   Outcome: returns the matching `WalletFailedCapability`.
//! - `BRANCH-REFUSAL-DETAIL-WIDEN-AND-NARROW@v2`:
//!   Condition: `LiveWalletRefusalDetail::into_refusal_detail(self)` widens any of its `14` live variants, or `WalletRefusalDetail::into_narrowing(self)` partitions a `WalletRefusalDetail` into `Live` vs `Replayed`.
//!   Decision: exhaustive consuming `match` maps each live refusal arm 1-to-1 without cloning and isolates `WalletRefusalDetail::ReplayedFailure { outcome }` into `WalletRefusalDetailNarrowing::Replayed(outcome)`.
//!   Dependency: `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns the widened `WalletRefusalDetail` or exact `WalletRefusalDetailNarrowing` (`Live(LiveWalletRefusalDetail)` or `Replayed(Box<ObservedSettlementOutcome>)`) arm.
//!
//! Branches (`WalletError::try_new` boundary admission and `WalletError` infallible constructors):
//! - `BRANCH-TRY-NEW-POST-CUSTODY-TICKET-REFUSED`:
//!   Condition: `WalletError::try_new(params)` receives `params.cause` other than `WalletRefusalDetail::ReplayedFailure { .. }`, `params.disposition.into_narrowing()` yields `WalletDispositionNarrowing::PostCustody(post_custody)`, and `params.unconsumed_presence_ticket` is `Some(ticket)`.
//!   Decision: refuses single-use wrapper recovery on `SettledPostEffectFailure` and `AmbiguousInFlightFailure` while preserving `Some(ticket)` by move inside `WalletErrorInvariantError`.
//!   Dependency: `WalletDisposition::into_narrowing` and `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(WalletErrorInvariantError)` carrying `WalletErrorValidationReason::SingleUseTicketForbiddenOnPostCustodyDisposition { disposition: post_custody }` and recoverable `Some(ticket)`.
//! - `BRANCH-TRY-NEW-REPLAYED-TICKET-OR-DISPOSITION-REFUSED`:
//!   Condition: `WalletError::try_new(params)` receives `WalletErrorCause::RefusalDetail(WalletRefusalDetail::ReplayedFailure { .. })` with `params.unconsumed_presence_ticket.is_some()`, or with `params.disposition` equal to `WalletDisposition::PreEffectFailure` or `WalletDisposition::AmbiguousInFlightFailure`.
//!   Decision: refuses unconsumed single-use wrappers and unsettled dispositions on a replayed `ObservedSettlementOutcome`, preserving any `params.unconsumed_presence_ticket` by move inside `WalletErrorInvariantError`.
//!   Dependency: `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] and `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(WalletErrorInvariantError)` carrying `WalletErrorValidationReason::SingleUseTicketForbiddenOnReplayedFailure` (with recoverable `Some(ticket)`) or `WalletErrorValidationReason::InvalidDispositionForReplayedFailure { disposition: params.disposition }` (with `None` ticket).
//! - `BRANCH-TRY-NEW-ADMITTED`:
//!   Condition: `WalletError::try_new(params)` receives `ValueRefusal | PreEffectFailure` with a live cause and `None | Some(ticket)`, `SettledPostEffectFailure | AmbiguousInFlightFailure` with a live cause and `None` ticket, or `ValueRefusal | SettledPostEffectFailure` with `ReplayedFailure` and `None` ticket.
//!   Decision: admits all owned fields and moves `params.cause` and `params.unconsumed_presence_ticket` directly into `WalletError` with unique ownership.
//!   Dependency: `WalletDisposition::into_narrowing`.
//!   Outcome: returns `Ok(WalletError)`.
//! - `BRANCH-FROM-VALIDATED-AND-TYPED-CONSTRUCTORS`:
//!   Condition: `WalletError` is constructed via `from_validated`, `from_live_refusal`, `from_replayed_failure`, `from_recoverable_member_error`, or `from_post_custody_member_error`, or `WalletErrorInvariantError` is constructed via `WalletErrorInvariantError::new`.
//!   Decision: exhaustive mapping over `ValidatedWalletErrorCause` (and boxing of `E: std::error::Error + Send + Sync + 'static` into `WalletOpaqueMemberError` with `Some(params.member_id)` on member-error constructors) builds `WalletError` or `WalletErrorInvariantError` with zero runtime checks, zero defaults or backfilling, and zero `unwrap`/`expect`/`panic!`.
//!   Dependency: `RecoverableWalletDisposition::into_disposition`, `PostCustodyWalletDisposition::into_disposition`, `ReplayedWalletDisposition::into_disposition`, and `LiveWalletRefusalDetail::into_refusal_detail`.
//!   Outcome: returns `WalletError` or `WalletErrorInvariantError` satisfying every disposition, opaque-source, and single-use recovery invariant by construction.
//!
//! Branches (`WalletError` and `WalletErrorInvariantError` inspection, opaque member-source downcasting, single-use recovery, equality, formatting, and `std::error::Error::source`):
//! - `BRANCH-OPAQUE-MEMBER-SOURCE-DOWNCAST`:
//!   Condition: `has_member_source(&self)`, `member_source(&self)`, or `downcast_member_source::<E>(&self)` is evaluated on `WalletError` holding `WalletErrorCause::MemberSource(source)` (for matching concrete error `E` vs non-matching `OtherE`) or `WalletErrorCause::RefusalDetail(_)`.
//!   Decision: borrows `source.as_ref()` exclusively on `MemberSource` and delegates typed reference recovery to `<(dyn std::error::Error + Send + Sync + 'static)>::downcast_ref::<E>` without altering or cloning the member error.
//!   Dependency: `<(dyn std::error::Error + Send + Sync + 'static)>::downcast_ref`.
//!   Outcome: returns `true`, `Some(source_ref)`, and `Some(&E)` when `E` matches the boxed member error; returns `None` on `downcast_member_source` when `OtherE` differs; and returns `false` and `None` on `RefusalDetail`.
//! - `BRANCH-REFUSAL-DETAIL-AND-METADATA-INSPECTION`:
//!   Condition: `WalletError` is queried via `disposition`, `failed_capability`, `member_id`, `recovery_action`, `refusal_detail`, `unconsumed_presence_ticket`, or `unconsumed_presence_ticket_form`, or `WalletErrorInvariantError` is queried via `reason` or `unconsumed_presence_ticket`.
//!   Decision: copies or borrows each private field without consuming `self` or reading private wrapper bytes (`unconsumed_presence_ticket_form` projecting via `SingleUseWrapper::form_descriptor`, and `refusal_detail` returning `Some(detail)` on `RefusalDetail` and `None` on `MemberSource`).
//!   Dependency: `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns the exact disposition, failed capability, optional `WalletIdentifier`, `WalletRecoveryAction`, `Option<&WalletRefusalDetail>`, `Option<&SingleUseWrapper>`, `Option<SingleUseFormDescriptor>`, or `&WalletErrorValidationReason`.
//! - `BRANCH-SINGLE-USE-PRESENCE-TICKET-RECOVERY`:
//!   Condition: `WalletError::into_unconsumed_presence_ticket(self)`, `WalletError::into_parts(self)`, or `WalletErrorInvariantError::into_unconsumed_presence_ticket(self)` consumes an error carrying `Some(ticket)` (on live `ValueRefusal` / `PreEffectFailure` or boundary invariant refusal) vs `None` (when absent, post-custody, or `ReplayedFailure`).
//!   Decision: moves `unconsumed_presence_ticket` out by value (or decomposes every owned field into `WalletErrorParts`) without copying or exposing private wrapper bytes.
//!   Dependency: `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Some(SingleUseWrapper)` by move when present and `None` otherwise (or the complete `WalletErrorParts`).
//! - `BRANCH-OUTER-EQUALITY-OPAQUE-BOUNDARY-AND-TICKET`:
//!   Condition: two `WalletError`, `WalletErrorInvariantError`, `WalletErrorCause`, `ValidatedWalletErrorCause`, or `WalletErrorParts` values are compared via `PartialEq::eq` across matching and differing metadata, `RefusalDetail` vs `MemberSource` causes, and matching vs differing `unconsumed_presence_ticket` wrappers.
//!   Decision: compares every owned metadata field and `WalletRefusalDetail` (or `WalletErrorValidationReason`), treats two `MemberSource` arms as equal at the opaque source boundary while distinguishing `MemberSource` from `RefusalDetail`, and compares `unconsumed_presence_ticket` via `SingleUseWrapper` constant-time equality over descriptor and payload bytes under `#[cfg(any(test, feature = "test-support"))]` and via `SingleUseWrapper::form_descriptor` under `#[cfg(not(any(test, feature = "test-support")))]` (so public doctests distinguishing ticket form descriptors pass identically with or without `test-support`, while in-folder unit tests also distinguish same-descriptor tickets differing in payload bytes).
//!   Dependency: `SingleUseWrapper::form_descriptor` (and `SingleUseWrapper` `PartialEq` under test configuration) from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `true` when all compared outer fields match and `false` on any metadata, cause-arm, refusal-detail, or presence-ticket mismatch.
//! - `BRANCH-SECRET-SAFE-DIAGNOSTIC-DISPLAY-AND-DEBUG@v2`:
//!   Condition: `WalletError`, `WalletErrorValidationReason`, or `WalletErrorInvariantError` (including an instance carrying an unconsumed `SingleUseWrapper`, `WalletSecretIsolationRefusal`, or `WalletCompositionContractRefusal`) is formatted via `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: renders `failed_capability.name()`, optional `WalletIdentifier::name`, `disposition.name()`, `recovery_action.name()`, the cause or validation reason, and form-descriptor-only `SingleUseWrapper` metadata without exposing raw secret bytes or suggesting insecure bypasses (`XA-04`, `IW-07`).
//!   A `WalletCompositionContractRefusal` renders from closed-set canonical spellings, numeric `WalletCallBounds` fields, the numeric wire code, and the `Debug`-quoted unrecognized refusal-kind name.
//!   Dependency: `<ClosedSet>::name`, `WalletIdentifier::name`, `WalletPresenceTicketPolicy::name`, `WalletDeclarationError::fmt`, `WalletOperationKind::name`, `WalletCrossSlotRelation::name`, `WalletOutputSlot::name`, `WalletInheritedProperty::name`, `WalletInputSlot::name`, and the `WalletCallBounds` getters from [`crate::declaration`], `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], `SecretMaterialKind::name` and `SecretCustodyClass::name` from [`boundary_wrappers::secret_wrapper`], and `SingleUseWrapper::fmt` and `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes secret-free, actionable diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-STD-ERROR-SOURCE-CHAIN`:
//!   Condition: `std::error::Error::source` is evaluated on `WalletError`, `WalletErrorValidationReason`, or `WalletErrorInvariantError`.
//!   Decision: exhaustive `match` returns `Some(source.as_ref())` on `WalletErrorCause::MemberSource(source)`, `Some(error.as_ref())` on `WalletErrorCause::RefusalDetail(WalletRefusalDetail::DeclarationValidation { error })`, `None` on all pure data `WalletRefusalDetail` variants and all `WalletErrorValidationReason` variants, and `Some(&self.reason)` on `WalletErrorInvariantError`.
//!   Dependency: `WalletDeclarationError` from [`crate::declaration`].
//!   Outcome: returns the exact `WalletStdErrorSource<'_>`.

mod display;
mod equality;
mod identifiers;
mod interface;
mod interface_error;
mod interface_identifiers;
mod interface_refusal;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_construction;
#[cfg(test)]
mod test_diagnostics;
#[cfg(test)]
mod test_identifiers;
#[cfg(test)]
mod test_inspection_and_recovery;
mod wallet_error;

pub use self::interface::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, PostCustodyMemberWalletErrorParams,
    PostCustodyWalletDisposition, PostCustodyWalletDispositionAdmissionReturn,
    RecoverableMemberWalletErrorParams, RecoverableWalletDisposition,
    RecoverableWalletDispositionAdmissionReturn, ReplayedWalletDisposition,
    ReplayedWalletDispositionAdmissionReturn, ReplayedWalletFailureErrorParams,
    ValidatedWalletErrorCause, ValidatedWalletErrorParams, WalletAccessScopeRefusal,
    WalletCompositionContractRefusal, WalletDisposition, WalletDispositionAdmissionReturn,
    WalletDispositionNarrowing, WalletError, WalletErrorCause, WalletErrorConstructorParams,
    WalletErrorDomain, WalletErrorDomainAdmissionReturn, WalletErrorInvariantError,
    WalletErrorInvariantErrorConstructorParams, WalletErrorParts, WalletErrorTryNewReturn,
    WalletErrorValidationReason, WalletFailedCapability, WalletFailedCapabilityAdmissionReturn,
    WalletMemberSourceRef, WalletOpaqueMemberError, WalletRecoveryAction,
    WalletRecoveryActionAdmissionReturn, WalletRefusalDetail, WalletRefusalDetailNarrowing,
    WalletRefusedSlot, WalletSecretIsolationRefusal, WalletStdErrorSource,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    LiveWalletRefusalErrorParamsOverrides, PostCustodyMemberWalletErrorParamsOverrides,
    RecoverableMemberWalletErrorParamsOverrides, ReplayedWalletFailureErrorParamsOverrides,
    SampleWalletMemberError, SampleWalletMemberErrorOverrides, ValidatedWalletErrorParamsOverrides,
    WalletErrorConstructorParamsOverrides, WalletErrorInvariantErrorConstructorParamsOverrides,
    WalletErrorPartsOverrides, build_live_wallet_refusal_error_params,
    build_post_custody_member_wallet_error_params, build_recoverable_member_wallet_error_params,
    build_replayed_wallet_failure_error_params, build_sample_wallet_member_error,
    build_validated_wallet_error_params, build_wallet_error, build_wallet_error_constructor_params,
    build_wallet_error_invariant_error, build_wallet_error_invariant_error_constructor_params,
    build_wallet_error_parts,
};
