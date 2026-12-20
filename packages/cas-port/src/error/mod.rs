//! Concrete-independent plaintext CAS failure dispositions (`CasDisposition`), safe recovery-action identifiers (`CasRecoveryAction`), verification, quota, pin, policy, symlink, and saga-custody refusal details (`CasRefusalDetail`), and thread-safe `CasError` carrying opaque member sources and single-use input recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This family-error folder sits immediately above [`crate::declaration`] with zero concrete, adapter, or OS process-boundary dependencies and owns the complete concrete-independent failure and pre-effect single-use recovery surface consumed across sibling `cas-port` folders (`port`, `call`, `reconcile`, and `port_substitute`), `adapter-cas-filesystem`, stage concretes, `plan-orchestrator`, and control-surface diagnostics.
//! Every `CasError` is uniquely owned (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`), identifies the failed CAS operation (`CasOperationKind`), optional or selected member (`CasIdentifier`), failure disposition (`CasDisposition`), and typed safe recovery-action identifier (`CasRecoveryAction`) without suggesting verification, symlink, ciphertext-eviction, or authorization bypasses (`XA-04`), keeps raw secret material out of diagnostics via form-descriptor-only rendering (`PR-04`, `XA-04`), and returns unconsumed `SingleUseWrapper` inputs by move on `ValueRefusal` and `PreEffectFailure` while forbidding residual single-use wrappers on settled replays and post-custody failures (`PR-04`, `PR-05`, `PR-06`, `XA-04`).
//!
//! Requirements:
//! - `PR-04`
//! - `PR-05`
//! - `PR-06`
//! - `XA-04`
//!
//! Architectural surface and owned types:
//! - Unit closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so cleared or zero-initialized framing bytes never alias a valid variant), boundary text admission `try_from_name(name: &str) -> <Type>AdmissionReturn` (`Result<<Type>, CasErrorAdmissionError>`, delegated by `TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Type>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `CasErrorDomain` (`CasErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `PreEffectDisposition`, `PostCustodyDisposition`, `RecoveryAction`; spellings `"domain"`, `"disposition"`, `"pre_effect_disposition"`, `"post_custody_disposition"`, `"recovery_action"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `CasDisposition` (`CasDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, wire codes `1_u8..=4_u8`), exposing `const fn admits_single_use_recovery(self) -> bool` (`true` on `ValueRefusal` and `PreEffectFailure`, `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`) and consuming narrowing `const fn into_narrowing(self) -> CasDispositionNarrowing`:
//!     - Narrowed pre-effect subset `CasPreEffectDisposition` (`CasPreEffectDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, wire codes `1_u8`, `2_u8`, plus total infallible widening `const fn into_disposition(self) -> CasDisposition`).
//!     - Narrowed post-custody subset `CasPostCustodyDisposition` (`CasPostCustodyDispositionAdmissionReturn`; `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, wire codes `1_u8`, `2_u8`, plus total infallible widening `const fn into_disposition(self) -> CasDisposition`).
//!     - Closed narrowing sum `CasDispositionNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PreEffect(CasPreEffectDisposition)` and `PostCustody(CasPostCustodyDisposition)`), partitioning pre-custody failures that may carry unconsumed `SingleUseWrapper` inputs from post-custody failures whose single-use inputs are already committed in durable store custody.
//!   - `CasRecoveryAction` (`CasRecoveryActionAdmissionReturn`; `VerifyPlanAndMemberWiring`, `DiscardStagedBytesAndRefetchVerifiedSource`, `AdvanceToNextResolutionSource`, `AdjustPlaintextQuotaOrUnpinInactiveProjects`, `AwaitActiveLeaseOrReconcileLapsedKey`, `IssueFreshIdempotencyKeyForDistinctPayload`, `InspectSettledOutcomeAndCompensateOrEscalate`, `InspectMemberAdapterDiagnosticsAndRetryPreEffect`; canonical snake-case spellings and wire codes `1_u8..=8_u8`), typing safe caller and operator recovery actions across control surfaces without parsing diagnostic strings or suggesting insecure bypasses (`XA-04`).
//! - Parameterized closed mutating-operation selector `CasIrreversibleOperationTarget` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Primary(CasPrimaryIrreversibleOperationKind)` over `CasPrimaryIrreversibleOperationKind` from [`crate::declaration`], `FinalizeCommit`, `CompensateCommit`, and `EnforceQuotaEviction`, `ALL: [Self; 6]` ordered `Primary(CommitArtifact)`, `Primary(PinProject)`, `Primary(UnpinProject)`, `FinalizeCommit`, `CompensateCommit`, `EnforceQuotaEviction`) with total infallible widening `const fn into_operation_kind(self) -> CasOperationKind`, restricting post-custody and saga-custody error constructors to the six mutating CAS operations while reusing [`crate::declaration`]'s operation subsets directly.
//! - Secret-free closed-set boundary admission error `CasErrorAdmissionError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`) enumerating `UnknownBoundarySpelling { domain: CasErrorDomain }` and `UnknownWireCode { domain: CasErrorDomain, wire_code: u8 }`.
//! - Concrete-independent family-level refusal details (holding zero concrete, vendor, or OS path types and zero closed-set names as text):
//!   - Narrowed ticket-eligible refusal subset `CasTicketEligibleRefusalDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, exposing total infallible widening `const fn into_refusal_detail(self) -> CasRefusalDetail`), covering the `15` refusal causes eligible to return an unconsumed `SingleUseWrapper` on `CasPreEffectDisposition` (and observable with `None` on `CasPostCustodyDisposition` during mutating-operation reconciliation):
//!     - Receipt, idempotency-scope, and key-payload refusals: `ReceiptFormRefusal { expected_slot: CasInputSlotName }` (`CasInputSlotName` from [`crate::declaration`]), `KeyPayloadMismatch`, and `InvalidIdempotencyScope { actual_scope: IdempotencyScopeKind }` (`IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`]).
//!     - `PR-04` verified `CT-MERKLE-512-4K-V1` content-addressing, atomic-commit, tarball-ceiling, zero-symlink, secret/ciphertext isolation, and deployment-provenance refusals:
//!       `MerkleRootMismatch { expected_root: CtMerkle512Root, computed_root: CtMerkle512Root }` and `NonPlaintextPublicRootRejected { actual_form: MerkleRootForm }` (from [`protocol_products::merkle_commitment`]), `IncompleteArtifactStream { declared_total_bytes: u64, received_bytes: u64 }`, `TarballByteLengthExceedsLimit { actual_bytes: u64, max_tarball_bytes: CasTarballByteLimit }` (from [`crate::declaration`]), `SymlinkEntryRejected`, `SecretMaterialForbiddenInPlaintextCas { secret_form: SecretFormDescriptor }` (from [`boundary_wrappers::secret_wrapper`]), and `DeploymentProvenanceRefusal { deployment_id_form: DeploymentIdFormDescriptor }` (from [`protocol_products::deployment_identity`]).
//!     - `PR-05` and `PR-06` quota, non-re-authorizable eviction, live-project pinning, policy-isolation, and local-hit miss refusals:
//!       `QuotaExceeded { quota_ceiling: CasQuotaBytes, pinned_bytes: u64, required_bytes: u64, available_evictable_bytes: u64 }`, `NonReauthorizableEvictionRefused { candidate_root: CtMerkle512Root, warning_kind: CasEvictionWarningKind }`, `LiveProjectPinConflict { target_root: CtMerkle512Root, project_pin_id: CasProjectPinId, pin_form: CasPinFormDescriptor }`, and `PolicyViolation { symlink_policy: CasSymlinkPolicyForm, ciphertext_isolation: CasCiphertextIsolationForm, hit_access_boundary: CasHitAccessBoundaryForm }` (over [`crate::declaration`] and [`protocol_products::merkle_commitment`]), plus `ArtifactNotFound { target_root: CtMerkle512Root }` (surfacing a local CAS miss without swarm, chain, entitlement, or decryption access, `PR-06`).
//!   - Narrowed ticketless mutating-custody refusal subset `CasTicketlessIrreversibleRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, exposing total infallible widening `fn into_refusal_detail(self) -> CasRefusalDetail`):
//!     `ReplayedFailure { outcome: ObservedSettlementOutcome }` (holding narrowed data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`] so committed output-product records cannot enter an error and replayed failures yield zero single-use wrappers), `AlreadyClaimedSingleUseOutput`, and `UnknownResumeKey { idempotency_key: ExecutionStageIdempotencyKey }` (from [`boundary_wrappers::idempotency_primitives`]).
//!   - Narrowed post-custody refusal selector `CasPostCustodyEligibleRefusalDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `TicketEligible(CasTicketEligibleRefusalDetail)` and `LiveLeaseConflict`, exposing `const fn into_refusal_detail(self) -> CasRefusalDetail`).
//!   - Closed family-level refusal detail `CasRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`), enumerating `UnselectedIdentifier { identifier: CasIdentifier }` (`CasIdentifier` from [`crate::declaration`]), `ResumeByKeyRefusedOnReadOnlyOperation`, `LiveLeaseConflict`, the `3` `CasTicketlessIrreversibleRefusalDetail` variants, and the `15` `CasTicketEligibleRefusalDetail` variants, exposing `recovery_action(&self) -> CasRecoveryAction` and consuming narrowing `into_narrowing(self) -> CasRefusalDetailNarrowing` (`UnselectedIdentifier { identifier: CasIdentifier }`, `ResumeByKeyRefusedOnReadOnlyOperation`, `LiveLeaseConflict`, `TicketEligible(CasTicketEligibleRefusalDetail)`, `TicketlessIrreversible(CasTicketlessIrreversibleRefusalDetail)`).
//! - Uniquely owned opaque member-source and family error surface (`!Clone`, `!Copy`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Opaque member error alias `CasMemberErrorSource` (`Box<dyn std::error::Error + Send + Sync + 'static>`), boundary cause input `CasErrorCauseInput` (`Member { identifier: CasIdentifier, source: CasMemberErrorSource }` and `Refusal { member: Option<CasIdentifier>, detail: CasRefusalDetail }`), and borrowed cause view `CasErrorCauseRef<'a>` (`Member { identifier: CasIdentifier, source: &'a (dyn std::error::Error + Send + Sync + 'static) }` and `Refusal { member: Option<CasIdentifier>, detail: &'a CasRefusalDetail }`).
//!   - Thread-safe family error `CasError` holding private `disposition: CasDisposition`, `operation: CasOperationKind`, private cause, and `unconsumed_single_use_ticket: Option<SingleUseWrapper>` (from [`boundary_wrappers::single_use_wrapper`]):
//!     - Infallible production constructors (`CasError::from_valid(params: CasValidErrorParams) -> Self` over closed eight-arm `CasValidErrorParams`, plus single-struct infallible constructors `from_pre_effect_member`, `from_post_custody_member`, `from_unselected_member`, `from_read_only_resume_refusal`, `from_pre_effect_refusal`, `from_live_lease_refusal`, `from_ticketless_irreversible_refusal`, and `from_post_custody_refusal`):
//!       - `PreEffectMember(CasPreEffectMemberErrorParams)` (`CasPreEffectMemberErrorParams { pub disposition: CasPreEffectDisposition, pub operation: CasOperationKind, pub member: CasIdentifier, pub source: CasMemberErrorSource, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }`) and `PostCustodyMember(CasPostCustodyMemberErrorParams)` (`CasPostCustodyMemberErrorParams { pub disposition: CasPostCustodyDisposition, pub operation: CasIrreversibleOperationTarget, pub member: CasIdentifier, pub source: CasMemberErrorSource }`).
//!       - `UnselectedMember(CasUnselectedMemberErrorParams)` (`CasUnselectedMemberErrorParams { pub disposition: CasPreEffectDisposition, pub operation: CasOperationKind, pub identifier: CasIdentifier, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }`) and `ReadOnlyResumeRefusal(CasReadOnlyResumeRefusalErrorParams)` (`CasReadOnlyResumeRefusalErrorParams { pub disposition: CasPreEffectDisposition, pub operation: CasReadOnlyOperationKind, pub member: Option<CasIdentifier> }` over `CasReadOnlyOperationKind` from [`crate::declaration`]).
//!       - `PreEffectRefusal(CasPreEffectRefusalErrorParams)` (`CasPreEffectRefusalErrorParams { pub disposition: CasPreEffectDisposition, pub operation: CasOperationKind, pub member: Option<CasIdentifier>, pub detail: CasTicketEligibleRefusalDetail, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }`) and `LiveLeaseRefusal(CasLiveLeaseRefusalErrorParams)` (`CasLiveLeaseRefusalErrorParams { pub disposition: CasPreEffectDisposition, pub operation: CasIrreversibleOperationTarget, pub member: Option<CasIdentifier>, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }`).
//!       - `TicketlessIrreversibleRefusal(CasTicketlessIrreversibleErrorParams)` (`CasTicketlessIrreversibleErrorParams { pub disposition: CasDisposition, pub operation: CasIrreversibleOperationTarget, pub member: Option<CasIdentifier>, pub detail: CasTicketlessIrreversibleRefusalDetail }`) and `PostCustodyRefusal(CasPostCustodyRefusalErrorParams)` (`CasPostCustodyRefusalErrorParams { pub disposition: CasPostCustodyDisposition, pub operation: CasIrreversibleOperationTarget, pub member: Option<CasIdentifier>, pub detail: CasPostCustodyEligibleRefusalDetail }`).
//!     - Fallible boundary constructor `CasError::try_new(params: CasErrorConstructorParams) -> CasErrorTryNewReturn` (`Result<CasError, CasErrorConstructorError>` over `CasErrorConstructorParams { pub disposition: CasDisposition, pub operation: CasOperationKind, pub cause: CasErrorCauseInput, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }`), enforcing the exact bijection with `CasValidErrorParams`:
//!       - Closed invariant-violation reason `CasErrorInvariantViolation` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`): `PostCustodyDispositionOnReadOnlyOperation { disposition: CasPostCustodyDisposition, operation: CasReadOnlyOperationKind }`, `PostCustodyDispositionCarriesSingleUseTicket { disposition: CasPostCustodyDisposition }`, `UnselectedIdentifierInvalidContext`, `IrreversibleRefusalOnReadOnlyOperation { operation: CasReadOnlyOperationKind }`, `ReadOnlyResumeRefusalOnIrreversibleOperation { operation: CasIrreversibleOperationTarget }`, and `TicketlessRefusalCarriesSingleUseTicket`.
//!       - Move-only boundary-refusal error `CasErrorConstructorError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, private `reason: CasErrorInvariantViolation` and `unconsumed_single_use_ticket: Option<SingleUseWrapper>`), exposing `const fn reason(&self) -> CasErrorInvariantViolation`, `unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper>`, consuming `into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper>`, form-descriptor-only `Debug` and `Display`, `std::error::Error::source` (`Some(&self.reason)`), and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` so rejected boundary construction never drops a supplied single-use ticket unrecoverably.
//!     - Non-consuming inspection and opaque member-source downcasting: `const fn disposition(&self) -> CasDisposition`, `const fn operation(&self) -> CasOperationKind`, `const fn member_identifier(&self) -> Option<CasIdentifier>`, `cause(&self) -> CasErrorCauseRef<'_>`, `refusal_detail(&self) -> Option<&CasRefusalDetail>`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `recovery_action(&self) -> CasRecoveryAction`, `unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper>`, and `unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor>`.
//!     - Consuming single-use recovery extractors: `into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper>` and `into_recovery_split(self) -> CasErrorRecoverySplit` (`CasErrorRecoverySplit { pub error: CasError, pub unconsumed_single_use_ticket: Option<SingleUseWrapper> }`, preserving `CasError`'s `disposition`, `operation`, and opaque `CasMemberErrorSource` intact with `None` ticket while transferring `Option<SingleUseWrapper>` by move to enclosing stage or orchestrator errors without `&mut self` mutation).
//!     - Diagnostics, `Error::source`, and test outer equality: form-descriptor-only `std::fmt::Debug` and `XA-04` `std::fmt::Display` (naming capability `"cas"`, `operation.name()`, optional `member.name()`, `disposition.name()`, refusal or opaque source message, optional `SingleUseFormDescriptor`, and `recovery_action().name()` with zero raw secret bytes and zero insecure bypasses), `std::error::Error::source` returning `Some(source.as_ref())` on `Member` and `None` on `Refusal`, and `#[cfg(any(test, feature = "test-support"))]` outer `PartialEq` and `Eq` comparing `disposition`, `operation`, `member_identifier`, `CasRefusalDetail` (ignoring opaque member source values on `Member`), and constant-time `Option<SingleUseWrapper>` equality.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Sample opaque member error `CasSampleMemberError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `{ pub code: u16 }`) with `CasSampleMemberErrorOverrides`, `build_cas_sample_member_error`, and `build_cas_member_error_source`.
//!   - `<Type>Overrides` and `build_<type>` builders for every owned struct and constructor-params struct (with zero builders on closed-set or sum enums): `CasErrorConstructorParams` + `build_cas_error`, `CasPreEffectMemberErrorParams`, `CasPostCustodyMemberErrorParams`, `CasUnselectedMemberErrorParams`, `CasReadOnlyResumeRefusalErrorParams`, `CasPreEffectRefusalErrorParams`, `CasLiveLeaseRefusalErrorParams`, `CasTicketlessIrreversibleErrorParams`, `CasPostCustodyRefusalErrorParams`, `CasErrorRecoverySplit`, and `CasErrorConstructorError` (`CasErrorConstructorErrorOverrides` + `build_cas_error_constructor_error`).
//!
//! Branches (closed-set canonical `Ord`, `ALL`, and `wire_code` ordering across unit and parameterized error closed sets):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every boundary-admitted unit closed-set identifier (`CasErrorDomain`, `CasDisposition`, `CasPreEffectDisposition`, `CasPostCustodyDisposition`, `CasRecoveryAction`) and `CasIrreversibleOperationTarget` is compared across adjacent pairs and `BTreeSet` insertion, and parameterized closed sets (`CasDispositionNarrowing`, `CasTicketEligibleRefusalDetail`, `CasPostCustodyEligibleRefusalDetail`) are compared across distinct variants and carried fields.
//!   Decision: derived `Ord` ranks every `ALL` slice in strictly ascending order (matching ascending `wire_code` `1_u8..=N_u8` on boundary-admitted unit closed sets) and orders parameterized variants deterministically by variant discriminant then carried fields.
//!   Dependency: `Ord::cmp` and each boundary-admitted unit closed set's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//!
//! Branches (unit closed-set `name`, `wire_code`, `try_from_name` / `TryFrom<&str>`, `try_from_wire_code` / `TryFrom<u8>`, and `CasIrreversibleOperationTarget::into_operation_kind`):
//! - `BRANCH-CLOSED-IDENTIFIER-SPELLING`: Condition: any variant of `CasErrorDomain`, `CasDisposition`, `CasPreEffectDisposition`, `CasPostCustodyDisposition`, or `CasRecoveryAction` is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling (including `"domain"` on `CasErrorDomain::Domain`, `"value_refusal"` on `CasDisposition::ValueRefusal`, and safe recovery-action spellings on `CasRecoveryAction`).
//! - `BRANCH-CLOSED-IDENTIFIER-WIRE-CODE`: Condition: any variant of `CasErrorDomain`, `CasDisposition`, `CasPreEffectDisposition`, `CasPostCustodyDisposition`, or `CasRecoveryAction` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct nonzero `u8` wire code in `1_u8..=N_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//! - `BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one variant's `name()` spelling in the target unit closed set's `ALL` slice.
//!   Decision: compares `name` against `<Type>::name` across `<Type>::ALL`.
//!   Dependency: `<Type>::name`.
//!   Outcome: returns `Ok(variant)` for the unique matched member.
//! - `BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target unit closed set's `ALL` slice.
//!   Decision: exhausts `<Type>::ALL` without a match and identifies the rejecting set via its typed `CasErrorDomain` variant without storing text.
//!   Dependency: `<Type>::name`.
//!   Outcome: returns `Err(CasErrorAdmissionError::UnknownBoundarySpelling { domain })`.
//! - `BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target unit closed set's `ALL` slice.
//!   Decision: compares `wire_code` against `<Type>::wire_code` across `<Type>::ALL`.
//!   Dependency: `<Type>::wire_code`.
//!   Outcome: returns `Ok(variant)` for the unique matched member.
//! - `BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or exceeds the target unit closed set's declared maximum wire code.
//!   Decision: exhausts `<Type>::ALL` without a match.
//!   Dependency: `<Type>::wire_code`.
//!   Outcome: returns `Err(CasErrorAdmissionError::UnknownWireCode { domain, wire_code })`.
//! - `BRANCH-IRREVERSIBLE-TARGET-WIDEN`: Condition: `self` is any closed `CasIrreversibleOperationTarget` variant (`Primary(CasPrimaryIrreversibleOperationKind)`, `FinalizeCommit`, `CompensateCommit`, or `EnforceQuotaEviction`).
//!   Decision: exhaustive `match` delegates `Primary(kind)` to `CasPrimaryIrreversibleOperationKind::into_operation_kind` from [`crate::declaration`] and maps `FinalizeCommit`, `CompensateCommit`, and `EnforceQuotaEviction` to their exact mutating `CasOperationKind` counterparts.
//!   Dependency: `CasPrimaryIrreversibleOperationKind::into_operation_kind` from [`crate::declaration`].
//!   Outcome: returns the matching mutating `CasOperationKind` variant.
//!
//! Branches (`CasDisposition::admits_single_use_recovery`, `CasDisposition::into_narrowing`, `CasPreEffectDisposition::into_disposition`, and `CasPostCustodyDisposition::into_disposition`):
//! - `BRANCH-DISPOSITION-ADMITS-SINGLE-USE-PRE-EFFECT`: Condition: `self` is `CasDisposition::ValueRefusal` or `CasDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` classifies pre-custody refusals and failures as eligible to return unconsumed `SingleUseWrapper` inputs by move (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-REFUSES-SINGLE-USE-POST-CUSTODY`: Condition: `self` is `CasDisposition::SettledPostEffectFailure` or `CasDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` classifies post-custody and in-flight failures as carrying zero unconsumed single-use inputs because custody transferred before the effect entered flight.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-DISPOSITION-NARROW-PRE-EFFECT`: Condition: `self` is `CasDisposition::ValueRefusal` or `CasDisposition::PreEffectFailure` passed to `into_narrowing(self)`.
//!   Decision: exhaustive consuming `match` maps `ValueRefusal` and `PreEffectFailure` onto `CasPreEffectDisposition` with zero runtime re-checking.
//!   Dependency: none.
//!   Outcome: returns `CasDispositionNarrowing::PreEffect(CasPreEffectDisposition)`.
//! - `BRANCH-DISPOSITION-NARROW-POST-CUSTODY`: Condition: `self` is `CasDisposition::SettledPostEffectFailure` or `CasDisposition::AmbiguousInFlightFailure` passed to `into_narrowing(self)`.
//!   Decision: exhaustive consuming `match` maps `SettledPostEffectFailure` and `AmbiguousInFlightFailure` onto `CasPostCustodyDisposition` with zero runtime re-checking.
//!   Dependency: none.
//!   Outcome: returns `CasDispositionNarrowing::PostCustody(CasPostCustodyDisposition)`.
//! - `BRANCH-NARROWED-DISPOSITION-WIDEN`: Condition: `CasPreEffectDisposition::into_disposition(self)` or `CasPostCustodyDisposition::into_disposition(self)` is called on any narrowed variant.
//!   Decision: exhaustive `match` widens the narrowed disposition back into its exact `CasDisposition` variant.
//!   Dependency: none.
//!   Outcome: returns the matching `CasDisposition` variant.
//!
//! Branches (`CasTicketEligibleRefusalDetail::into_refusal_detail`, `CasTicketlessIrreversibleRefusalDetail::into_refusal_detail`, `CasPostCustodyEligibleRefusalDetail::into_refusal_detail`, `CasRefusalDetail::into_narrowing`, and `CasRefusalDetail::recovery_action`):
//! - `BRANCH-REFUSAL-SUBSET-WIDEN`: Condition: any variant of `CasTicketEligibleRefusalDetail`, `CasTicketlessIrreversibleRefusalDetail`, or `CasPostCustodyEligibleRefusalDetail` is widened via `into_refusal_detail(self)`.
//!   Decision: exhaustive `match` maps each narrowed refusal variant into its identical `CasRefusalDetail` arm without checking any field again.
//!   Dependency: `CasTicketEligibleRefusalDetail::into_refusal_detail` on `CasPostCustodyEligibleRefusalDetail::TicketEligible`.
//!   Outcome: returns the exact widened `CasRefusalDetail` preserving all carried fields.
//! - `BRANCH-REFUSAL-NARROW-PARTITION`: Condition: any `CasRefusalDetail` variant is consumed via `into_narrowing(self)`.
//!   Decision: exhaustive `21`-arm consuming `match` partitions `UnselectedIdentifier`, `ResumeByKeyRefusedOnReadOnlyOperation`, `LiveLeaseConflict`, the `15` `CasTicketEligibleRefusalDetail` arms, and the `3` `CasTicketlessIrreversibleRefusalDetail` arms into `CasRefusalDetailNarrowing` without re-validating fields.
//!   Dependency: none.
//!   Outcome: returns the corresponding `CasRefusalDetailNarrowing` arm preserving `ObservedSettlementOutcome` and all typed fields intact.
//! - `BRANCH-REFUSAL-RECOVERY-WIRING-AND-POLICY`: Condition: `self` is `UnselectedIdentifier`, `ReceiptFormRefusal`, `InvalidIdempotencyScope`, `ResumeByKeyRefusedOnReadOnlyOperation`, `PolicyViolation`, `SecretMaterialForbiddenInPlaintextCas`, `NonPlaintextPublicRootRejected`, or `DeploymentProvenanceRefusal`.
//!   Decision: exhaustive `match` selects plan, declaration, and slot-form verification without suggesting policy, secret-isolation, or commitment-form bypasses (`PR-04`, `PR-05`, `PR-06`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `CasRecoveryAction::VerifyPlanAndMemberWiring`.
//! - `BRANCH-REFUSAL-RECOVERY-DISCARD-AND-REFETCH`: Condition: `self` is `MerkleRootMismatch`, `IncompleteArtifactStream`, `TarballByteLengthExceedsLimit`, or `SymlinkEntryRejected`.
//!   Decision: exhaustive `match` directs discarding unverified or policy-violating staged bytes and acquiring a verified symlink-free tarball within bounds from another source (`PR-04`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource`.
//! - `BRANCH-REFUSAL-RECOVERY-ADVANCE-SOURCE`: Condition: `self` is `ArtifactNotFound`.
//!   Decision: exhaustive `match` directs the caller's resolution workflow to advance to the next source without performing swarm, chain, entitlement, or decryption calls inside `cas-port` (`PR-06`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `CasRecoveryAction::AdvanceToNextResolutionSource`.
//! - `BRANCH-REFUSAL-RECOVERY-QUOTA-AND-PINNING`: Condition: `self` is `QuotaExceeded`, `NonReauthorizableEvictionRefused`, or `LiveProjectPinConflict`.
//!   Decision: exhaustive `match` directs adjusting plaintext CAS quota, unpinning inactive projects, or reviewing non-re-authorizable eviction posture without deleting obligated ciphertext (`PR-05`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `CasRecoveryAction::AdjustPlaintextQuotaOrUnpinInactiveProjects`.
//! - `BRANCH-REFUSAL-RECOVERY-LEASE-AND-RECONCILE`: Condition: `self` is `LiveLeaseConflict` or `UnknownResumeKey`.
//!   Decision: exhaustive `match` directs awaiting active lease completion or running lapsed-lease reconciliation (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns `CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey`.
//! - `BRANCH-REFUSAL-RECOVERY-FRESH-IDEMPOTENCY-KEY`: Condition: `self` is `KeyPayloadMismatch` or `AlreadyClaimedSingleUseOutput`.
//!   Decision: exhaustive `match` directs issuing a fresh `StageIdempotencyKey` for distinct work rather than mutating payload under an existing key or re-claiming a single-use output (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns `CasRecoveryAction::IssueFreshIdempotencyKeyForDistinctPayload`.
//! - `BRANCH-REFUSAL-RECOVERY-SETTLED-OUTCOME`: Condition: `self` is `ReplayedFailure`.
//!   Decision: exhaustive `match` directs inspecting the data-only `ObservedSettlementOutcome` and compensating or escalating the saga (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns `CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate`.
//!
//! Branches (`CasError::from_valid` and single-struct infallible constructors `from_pre_effect_member`, `from_post_custody_member`, `from_unselected_member`, `from_read_only_resume_refusal`, `from_pre_effect_refusal`, `from_live_lease_refusal`, `from_ticketless_irreversible_refusal`, and `from_post_custody_refusal`):
//! - `BRANCH-CAS-ERROR-FROM-VALID`: Condition: `params` is any closed `CasValidErrorParams` arm (or any of the eight single-struct infallible constructors delegating to `CasError::from_valid`).
//!   Decision: exhaustive eight-arm `match` maps the arm's narrowed disposition, operation selector, opaque `CasMemberErrorSource` or widened `CasRefusalDetail`, and `Option<SingleUseWrapper>` (fixing `None` on post-custody, read-only resume, and ticketless replay/claim arms) directly into `CasError` with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!   Dependency: `CasPreEffectDisposition::into_disposition`, `CasPostCustodyDisposition::into_disposition`, `CasIrreversibleOperationTarget::into_operation_kind`, `CasReadOnlyOperationKind::into_operation_kind` from [`crate::declaration`], `CasTicketEligibleRefusalDetail::into_refusal_detail`, `CasTicketlessIrreversibleRefusalDetail::into_refusal_detail`, and `CasPostCustodyEligibleRefusalDetail::into_refusal_detail`.
//!   Outcome: returns `CasError` preserving any opaque `CasMemberErrorSource` and unconsumed `SingleUseWrapper` by move.
//!
//! Branches (`CasError::try_new`):
//! - `BRANCH-CAS-ERROR-TRY-NEW-READ-ONLY-POST-CUSTODY`: Condition: `!params.operation.performs_irreversible_effect()` (`ServeHit` or `InspectCachePolicy`) and `params.disposition.into_narrowing()` is `CasDispositionNarrowing::PostCustody(post_custody)`.
//!   Decision: refuses post-custody disposition on a side-effect-free read-only CAS operation and moves `params.unconsumed_single_use_ticket` intact into `CasErrorConstructorError`.
//!   Dependency: `CasOperationKind::performs_irreversible_effect` from [`crate::declaration`] and `CasDisposition::into_narrowing`.
//!   Outcome: returns `Err(CasErrorConstructorError)` carrying `CasErrorInvariantViolation::PostCustodyDispositionOnReadOnlyOperation { disposition: post_custody, operation }` and preserved `Option<SingleUseWrapper>`.
//! - `BRANCH-CAS-ERROR-TRY-NEW-POST-CUSTODY-WITH-TICKET`: Condition: `params.operation.performs_irreversible_effect()` is `true`, `params.disposition.into_narrowing()` is `CasDispositionNarrowing::PostCustody(post_custody)`, and `params.unconsumed_single_use_ticket.is_some()`.
//!   Decision: refuses unconsumed single-use ticket on a post-custody disposition and moves `params.unconsumed_single_use_ticket` intact into `CasErrorConstructorError`.
//!   Dependency: `CasOperationKind::performs_irreversible_effect` from [`crate::declaration`] and `CasDisposition::into_narrowing`.
//!   Outcome: returns `Err(CasErrorConstructorError)` carrying `CasErrorInvariantViolation::PostCustodyDispositionCarriesSingleUseTicket { disposition: post_custody }` and preserved `Option<SingleUseWrapper>`.
//! - `BRANCH-CAS-ERROR-TRY-NEW-UNSELECTED-INVALID-CONTEXT`: Condition: `params.cause` is `CasErrorCauseInput::Refusal { member, detail: CasRefusalDetail::UnselectedIdentifier { .. } }` and either `member.is_some()` or `!params.disposition.admits_single_use_recovery()`.
//!   Decision: refuses contradictory selected-member attribution or post-custody disposition on an unselected member identifier and moves `params.unconsumed_single_use_ticket` intact into `CasErrorConstructorError`.
//!   Dependency: `CasDisposition::admits_single_use_recovery`.
//!   Outcome: returns `Err(CasErrorConstructorError)` carrying `CasErrorInvariantViolation::UnselectedIdentifierInvalidContext` and preserved `Option<SingleUseWrapper>`.
//! - `BRANCH-CAS-ERROR-TRY-NEW-OPERATION-REFUSAL-MISMATCH`: Condition: either `!params.operation.performs_irreversible_effect()` paired with `LiveLeaseConflict`, `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, or `UnknownResumeKey`, or `params.operation.performs_irreversible_effect()` paired with `ResumeByKeyRefusedOnReadOnlyOperation`.
//!   Decision: refuses mutating saga-custody refusal details on read-only operations and read-only resume refusals on mutating operations, moving `params.unconsumed_single_use_ticket` intact into `CasErrorConstructorError`.
//!   Dependency: `CasOperationKind::performs_irreversible_effect` from [`crate::declaration`] and `CasRefusalDetail::into_narrowing`.
//!   Outcome: returns `Err(CasErrorConstructorError)` carrying `IrreversibleRefusalOnReadOnlyOperation { operation }` or `ReadOnlyResumeRefusalOnIrreversibleOperation { operation }` and preserved `Option<SingleUseWrapper>`.
//! - `BRANCH-CAS-ERROR-TRY-NEW-TICKETLESS-REFUSAL-WITH-TICKET`: Condition: `params.cause` carries `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `UnknownResumeKey`, or `ResumeByKeyRefusedOnReadOnlyOperation` and `params.unconsumed_single_use_ticket.is_some()`.
//!   Decision: enforces that settled replays, duplicate single-use output claims, and `ResumeByKey` refusals yield zero single-use wrapper, moving `params.unconsumed_single_use_ticket` intact into `CasErrorConstructorError`.
//!   Dependency: `CasRefusalDetail::into_narrowing`.
//!   Outcome: returns `Err(CasErrorConstructorError)` carrying `CasErrorInvariantViolation::TicketlessRefusalCarriesSingleUseTicket` and preserved `Option<SingleUseWrapper>`.
//! - `BRANCH-CAS-ERROR-TRY-NEW-VALID`: Condition: `params` satisfies every operation, disposition, refusal-context, and single-use-recovery invariant.
//!   Decision: maps `params` into its unique matching `CasValidErrorParams` arm and constructs `CasError` through `CasError::from_valid`.
//!   Dependency: `CasDisposition::into_narrowing`, `CasRefusalDetail::into_narrowing`, and `CasError::from_valid`.
//!   Outcome: returns `Ok(CasError)` preserving any opaque `CasMemberErrorSource` and unconsumed `SingleUseWrapper` by move.
//!
//! Branches (`CasError` inspection, `recovery_action`, and opaque member-source downcasting):
//! - `BRANCH-CAS-ERROR-INSPECT-MEMBER-CAUSE`: Condition: `self` holds an opaque `Member { identifier, source }` cause and is queried via `disposition`, `operation`, `member_identifier`, `cause`, `refusal_detail`, `member_source`, `downcast_member_source::<E>()`, `recovery_action`, `unconsumed_single_use_ticket`, `unconsumed_single_use_ticket_form`, or `std::error::Error::source`.
//!   Decision: projects `self.disposition`, `self.operation`, `Some(identifier)` on `member_identifier`, `CasErrorCauseRef::Member { identifier, source: source.as_ref() }`, `None` on `refusal_detail`, `Some(source.as_ref())` on `member_source` and `std::error::Error::source`, `source.downcast_ref::<E>()` on `downcast_member_source::<E>()`, and exhaustive `CasDisposition` recovery mapping (`InspectMemberAdapterDiagnosticsAndRetryPreEffect` on `ValueRefusal` and `PreEffectFailure`, `InspectSettledOutcomeAndCompensateOrEscalate` on `SettledPostEffectFailure`, `AwaitActiveLeaseOrReconcileLapsedKey` on `AmbiguousInFlightFailure`).
//!   Dependency: `<(dyn std::error::Error + Send + Sync + 'static)>::downcast_ref` and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns the borrowed opaque member error reference (downcastable to `&E` exclusively when `E` matches the concrete member error type), `Some(identifier)`, deterministic `CasRecoveryAction`, and borrowed `Option<&SingleUseWrapper>` / `Option<SingleUseFormDescriptor>` without consuming `self`.
//! - `BRANCH-CAS-ERROR-INSPECT-REFUSAL-CAUSE`: Condition: `self` holds a family-level `Refusal { member, detail }` cause and is queried via `disposition`, `operation`, `member_identifier`, `cause`, `refusal_detail`, `member_source`, `downcast_member_source::<E>()`, `recovery_action`, `unconsumed_single_use_ticket`, `unconsumed_single_use_ticket_form`, or `std::error::Error::source`.
//!   Decision: projects `self.disposition`, `self.operation`, `member` on `member_identifier`, `CasErrorCauseRef::Refusal { member, detail }`, `Some(detail)` on `refusal_detail`, `None` on `member_source`, `downcast_member_source::<E>()`, and `std::error::Error::source`, and delegates `recovery_action` to `CasRefusalDetail::recovery_action`.
//!   Dependency: `CasRefusalDetail::recovery_action` and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Some(&CasRefusalDetail)`, `None` for opaque member sources, deterministic `CasRecoveryAction`, and borrowed `Option<&SingleUseWrapper>` / `Option<SingleUseFormDescriptor>` without consuming `self`.
//!
//! Branches (`CasError::into_unconsumed_single_use_ticket`, `CasError::into_recovery_split`, and `CasErrorConstructorError` accessors and extractor):
//! - `BRANCH-CAS-ERROR-EXTRACT-SINGLE-USE-DIRECT`: Condition: caller consumes `CasError` via `into_unconsumed_single_use_ticket(self)`.
//!   Decision: moves `self.unconsumed_single_use_ticket` out by value while dropping the remaining error fields cleanly.
//!   Dependency: none.
//!   Outcome: returns `Option<SingleUseWrapper>` by move without cloning or exposing wrapped payload bytes.
//! - `BRANCH-CAS-ERROR-EXTRACT-RECOVERY-SPLIT`: Condition: caller consumes `CasError` via `into_recovery_split(self)`.
//!   Decision: moves `self.unconsumed_single_use_ticket` into `CasErrorRecoverySplit.unconsumed_single_use_ticket` and reconstructs `CasErrorRecoverySplit.error` with `unconsumed_single_use_ticket: None` while keeping `disposition`, `operation`, and opaque `CasMemberErrorSource` or `CasRefusalDetail` intact.
//!   Dependency: none.
//!   Outcome: returns `CasErrorRecoverySplit` preserving both moved `Option<SingleUseWrapper>` recovery and opaque member-source downcasting on `split.error`.
//! - `BRANCH-CONSTRUCTOR-ERROR-INSPECT-AND-EXTRACT`: Condition: caller inspects `CasErrorConstructorError` via `reason(&self)`, `unconsumed_single_use_ticket(&self)`, or `std::error::Error::source(&self)`, or consumes it via `into_unconsumed_single_use_ticket(self)`.
//!   Decision: `reason` returns `self.reason`, `unconsumed_single_use_ticket` borrows `self.unconsumed_single_use_ticket.as_ref()`, `source` returns `Some(&self.reason)`, and `into_unconsumed_single_use_ticket` moves `self.unconsumed_single_use_ticket` out by value.
//!   Dependency: none.
//!   Outcome: returns `CasErrorInvariantViolation`, borrowed `Option<&SingleUseWrapper>`, `Some(&self.reason)`, or moved `Option<SingleUseWrapper>`.
//!
//! Branches (secret-free `std::fmt::Debug` and `std::fmt::Display` across `CasErrorAdmissionError`, `CasErrorInvariantViolation`, `CasErrorConstructorError`, `CasRefusalDetail`, and `CasError`, and leaf `std::error::Error::source`):
//! - `BRANCH-ERROR-DIAGNOSTICS-SECRET-FREE`: Condition: `CasErrorAdmissionError`, `CasErrorInvariantViolation`, `CasErrorConstructorError`, `CasRefusalDetail`, or `CasError` is formatted via `std::fmt::Debug` or `std::fmt::Display`, or `CasErrorAdmissionError` / `CasErrorInvariantViolation` is queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms formats capability `"cas"`, `CasOperationKind::name`, optional `CasIdentifier::name`, `CasDisposition::name`, typed numeric bounds, form descriptors, and canonical closed-set `.name()` spellings (never using `Debug` text as a closed-set name), or the opaque member error's `Display`, renders any `SingleUseWrapper` solely via `SingleUseFormDescriptor`, appends `CasRecoveryAction::name` on `CasError` with zero raw secret bytes and zero insecure bypasses (`XA-04`), and returns `None` from `Error::source` on leaf `CasErrorAdmissionError` and `CasErrorInvariantViolation`.
//!   Dependency: `CasErrorDomain::name`, `CasDisposition::name`, `CasRecoveryAction::name`, closed-set `.name()` methods from [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`], `SecretFormDescriptor::fmt` from [`boundary_wrappers::secret_wrapper`], and `SingleUseWrapper::fmt` / `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes a secret-free, actionable diagnostic string and returns `std::fmt::Result`, or returns `None` from `Error::source`.
//!
//! Branches (`CasError::eq` and `CasErrorConstructorError::eq`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-OUTER-ERROR-EQ-MATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `CasError` values carry equal `(disposition, operation)`, either matching `Member { identifier, .. }` identifiers (regardless of opaque `CasMemberErrorSource` payload) or equal `Refusal { member, detail }` pairs, and constant-time-equal `unconsumed_single_use_ticket` values (or two `CasErrorConstructorError` values carry equal `reason` and constant-time-equal `unconsumed_single_use_ticket` values).
//!   Decision: compares all owned outer fields and delegates `Option<SingleUseWrapper>` comparison to constant-time `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`], stopping equality at the opaque member-source boundary.
//!   Dependency: `CasRefusalDetail::eq` and `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `true`.
//! - `BRANCH-TEST-OUTER-ERROR-EQ-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `CasError` values differ in `disposition`, `operation`, cause variant (`Member` vs `Refusal`), `member_identifier`, `CasRefusalDetail`, or `unconsumed_single_use_ticket` descriptor or payload bytes (or two `CasErrorConstructorError` values differ in `reason` or `unconsumed_single_use_ticket`).
//!   Decision: evaluates outer-field equality and constant-time `Option<SingleUseWrapper>` equality without reading opaque member sources.
//!   Dependency: `CasRefusalDetail::eq` and `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `false`.

mod cas_error;
mod cas_error_diagnostics;
mod identifiers;
mod interface;
mod interface_error;
mod interface_refusal;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_construction;
#[cfg(test)]
mod test_diagnostics_and_equality;
#[cfg(test)]
mod test_inspection_and_recovery;
#[cfg(test)]
mod test_refusal;
#[cfg(test)]
mod test_try_new_refusals;

pub use self::interface::{
    CasDisposition, CasDispositionAdmissionReturn, CasDispositionNarrowing, CasError,
    CasErrorAdmissionError, CasErrorCauseInput, CasErrorCauseRef, CasErrorConstructorError,
    CasErrorConstructorParams, CasErrorDomain, CasErrorDomainAdmissionReturn,
    CasErrorInvariantViolation, CasErrorRecoverySplit, CasErrorTryNewReturn,
    CasIrreversibleOperationTarget, CasLiveLeaseRefusalErrorParams, CasMemberErrorSource,
    CasPostCustodyDisposition, CasPostCustodyDispositionAdmissionReturn,
    CasPostCustodyEligibleRefusalDetail, CasPostCustodyMemberErrorParams,
    CasPostCustodyRefusalErrorParams, CasPreEffectDisposition,
    CasPreEffectDispositionAdmissionReturn, CasPreEffectMemberErrorParams,
    CasPreEffectRefusalErrorParams, CasReadOnlyResumeRefusalErrorParams, CasRecoveryAction,
    CasRecoveryActionAdmissionReturn, CasRefusalDetail, CasRefusalDetailNarrowing,
    CasTicketEligibleRefusalDetail, CasTicketlessIrreversibleErrorParams,
    CasTicketlessIrreversibleRefusalDetail, CasUnselectedMemberErrorParams, CasValidErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CasErrorConstructorErrorOverrides, CasErrorConstructorParamsOverrides,
    CasErrorRecoverySplitOverrides, CasLiveLeaseRefusalErrorParamsOverrides,
    CasPostCustodyMemberErrorParamsOverrides, CasPostCustodyRefusalErrorParamsOverrides,
    CasPreEffectMemberErrorParamsOverrides, CasPreEffectRefusalErrorParamsOverrides,
    CasReadOnlyResumeRefusalErrorParamsOverrides, CasSampleMemberError,
    CasSampleMemberErrorOverrides, CasTicketlessIrreversibleErrorParamsOverrides,
    CasUnselectedMemberErrorParamsOverrides, build_cas_error, build_cas_error_constructor_error,
    build_cas_error_constructor_params, build_cas_error_recovery_split,
    build_cas_live_lease_refusal_error_params, build_cas_member_error_source,
    build_cas_post_custody_member_error_params, build_cas_post_custody_refusal_error_params,
    build_cas_pre_effect_member_error_params, build_cas_pre_effect_refusal_error_params,
    build_cas_read_only_resume_refusal_error_params, build_cas_sample_member_error,
    build_cas_ticketless_irreversible_error_params, build_cas_unselected_member_error_params,
};
