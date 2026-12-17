//! Concrete-independent failure dispositions, custody-challenge and lease refusal details, and thread-safe seed-host family error with single-use input recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This family-port error folder sits directly above [`crate::declaration`] inside `seed-host-port` with zero concrete, adapter, or process-boundary dependencies. It owns the single concrete-independent `seed-host-port` failure disposition enum, closed boundary-slot, custody-challenge, and holding-conflict refusal identifiers, upstream boundary-validation wrapper, validated custody-challenge and holding-state refusal detail records, closed family-level refusal detail enum, opaque uniquely owned thread-safe member-error cause (`Box<dyn std::error::Error + Send + Sync + 'static>`), and move-only `SeedHostError` with pre-effect single-use stage-ticket recovery and outer equality consumed across sibling `seed-host-port` folders (`port`, `call`, `reconcile`, `port_substitute`), `adapter-seed-host-owned`, `adapter-seed-host-rqbit`, `plan-orchestrator`, and composition roots.
//!
//! Requirements:
//! - `SW-03`
//! - `SW-04`
//!
//! Architectural surface and owned types:
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL`, total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved outside `ALL` so zero-initialized or cleared bytes fail closed), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias (`Result<<Identifier>, SeedHostValidationError>`):
//!   - `SeedHostErrorDomain` (`SeedHostErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `SlotDirection`, `ChallengeFailureKind`, `HoldingConflictKind`, `CauseKind`, spellings `"domain"`, `"disposition"`, `"slot_direction"`, `"challenge_failure_kind"`, `"holding_conflict_kind"`, `"cause_kind"`, wire codes `1_u8..=6_u8`, typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text).
//!   - `SeedHostDisposition` (`SeedHostDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, wire codes `1_u8..=4_u8`), exposing `const fn admits_single_use_recovery(self) -> bool` returning `true` on `ValueRefusal` and `PreEffectFailure` and `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure` (because once an irreversible seed-host custody mutation settles or enters ambiguous unsettled lease custody, any single-use stage ticket has already been committed or remains held by the durable idempotency store), and `const fn requires_reconciliation(self) -> bool` returning `true` solely on `AmbiguousInFlightFailure` (`SW-03`).
//!   - `SeedHostSlotDirection` (`SeedHostSlotDirectionAdmissionReturn`; `Input`, `Output`, spellings `"input"`, `"output"`, wire codes `1_u8`, `2_u8`, distinguishing pre-invocation input-receipt refusals from post-invocation output-receipt refusals).
//!   - `SeedHostCustodyChallengeFailureKind` (`SeedHostCustodyChallengeFailureKindAdmissionReturn`; `FalsePossessionMissingObject`, `ExternalLocatorUnmapped`, `ChallengeResponseRelationMismatch`, `MerkleAuthenticationInvalid`, `UnverifiedCustodyState`, spellings `"false_possession_missing_object"`, `"external_locator_unmapped"`, `"challenge_response_relation_mismatch"`, `"merkle_authentication_invalid"`, `"unverified_custody_state"`, wire codes `1_u8..=5_u8`, classifying random verified-streaming Merkle custody-challenge refusals without trusting delegated possession reports; `SW-04`).
//!   - `SeedHostHoldingConflictKind` (`SeedHostHoldingConflictKindAdmissionReturn`; `HoldingNotFound`, `ObligatedHoldingNonEvictable`, `ObligatedHoldingDowngradeForbidden`, `InvalidCustodyStateTransition`, `ImmutableMetadataMismatch`, spellings `"holding_not_found"`, `"obligated_holding_non_evictable"`, `"obligated_holding_downgrade_forbidden"`, `"invalid_custody_state_transition"`, `"immutable_metadata_mismatch"`, wire codes `1_u8..=5_u8`, classifying `bytes64`-root custody lifecycle and obligated-retention conflicts; `SW-03`).
//!   - `SeedHostErrorCauseKind` (`SeedHostErrorCauseKindAdmissionReturn`; `MemberSource`, `RefusalDetail`, spellings `"member_source"`, `"refusal_detail"`, wire codes `1_u8`, `2_u8`).
//! - Typed slot-boundary, upstream boundary-error, validated custody-challenge and holding-conflict records, and closed family-level refusal detail:
//!   - `SeedHostSlotBoundary` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) wrapping `Input(SeedHostInputSlot)` or `Output(SeedHostOutputSlot)` from [`crate::declaration`] so receipt-form and boundary-validation refusals carry typed slot identifiers rather than raw strings, exposing `const fn direction(self) -> SeedHostSlotDirection`, `const fn input_slot(self) -> Option<SeedHostInputSlot>`, `const fn output_slot(self) -> Option<SeedHostOutputSlot>`, and `const fn slot_name(self) -> &'static str`.
//!   - `SeedHostBoundaryError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero shared variant prefix or suffix) carrying upstream declaration, wrapper, and product validation or receipt-decode refusals unchanged via `std::error::Error::source` and `From` conversions:
//!     `Declaration(SeedHostDeclarationError)` from [`crate::declaration`], `SecretWrapper(SecretWrapperError)` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper(SingleUseWrapperError)` from [`boundary_wrappers::single_use_wrapper`], `IdempotencyPrimitive(IdempotencyPrimitiveError)` from [`boundary_wrappers::idempotency_primitives`], `DeploymentIdentity(DeploymentIdentityError)` from [`protocol_products::deployment_identity`], `PieceGeometry(PieceGeometryError)` from [`protocol_products::piece_geometry`], `MerkleCommitment(MerkleCommitmentError)` from [`protocol_products::merkle_commitment`], and `SwarmLocators(SwarmLocatorsError)` from [`protocol_products::swarm_locators`].
//!   - `SeedHostCustodyChallengeFailureDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`) constructed infallibly from typed state via `SeedHostCustodyChallengeFailureDetail::new(params: SeedHostCustodyChallengeFailureDetailParams) -> SeedHostCustodyChallengeFailureDetail` (over `SeedHostChallengePacketShape`, narrowed `SeedHostUnverifiedCustodyState`, and closed sum `SeedHostCustodyChallengeFailureState` inheriting `target_root.scheme_id()` and excluding archive-visible states on `UnverifiedCustodyState` by construction) and at unvalidated boundaries via `SeedHostCustodyChallengeFailureDetail::try_new(params: SeedHostCustodyChallengeFailureDetailConstructorParams) -> SeedHostCustodyChallengeFailureDetailTryNewReturn` (`Result<SeedHostCustodyChallengeFailureDetail, SeedHostValidationError>`):
//!     Binds `object_role: SeedHostObjectRole`, `target_root: MerkleRoot`, `challenge_form: Option<MerkleCustodyChallengeForm>`, `challenged_leaf_index: Option<u64>`, `observed_custody_state: Option<SeedHostCustodyState>`, and `failure_kind: SeedHostCustodyChallengeFailureKind` (`SW-04`), refusing `challenge_form` descriptors whose `scheme_id()` disagrees with `target_root.scheme_id()` and refusing archive-visible verified `observed_custody_state` values (`VerifiedSeeding`, `VerifiedPaused`) when `failure_kind` is `UnverifiedCustodyState`.
//!     Exposes `object_role(&self) -> SeedHostObjectRole`, `target_root(&self) -> &MerkleRoot`, `scheme_id(&self) -> CommitmentSchemeId`, `challenge_form(&self) -> Option<MerkleCustodyChallengeForm>`, `challenged_leaf_index(&self) -> Option<u64>`, `observed_custody_state(&self) -> Option<SeedHostCustodyState>`, and `failure_kind(&self) -> SeedHostCustodyChallengeFailureKind`.
//!   - `SeedHostHoldingConflictDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`) constructed infallibly from typed state via `SeedHostHoldingConflictDetail::new(params: SeedHostHoldingConflictDetailParams) -> SeedHostHoldingConflictDetail` (over closed sums `SeedHostHoldingRoleMetadata`, `SeedHostExpectedLocatorShape`, and `SeedHostHoldingConflictState` inheriting `target_root.scheme_id()` and enforcing absent-holding, obligated-retention, and role-metadata exclusivity by construction) and at unvalidated boundaries via `SeedHostHoldingConflictDetail::try_new(params: SeedHostHoldingConflictDetailConstructorParams) -> SeedHostHoldingConflictDetailTryNewReturn` (`Result<SeedHostHoldingConflictDetail, SeedHostValidationError>`):
//!     Binds `object_role: SeedHostObjectRole`, `target_root: MerkleRoot`, `deployment_id: Option<DeploymentId>`, `parameter_set_digest: Option<ParameterSetDigest>`, `expected_geometry_form: Option<PieceGeometryForm>`, `expected_locator_form: Option<SwarmLocatorForm>`, `current_holding_kind: Option<SeedHostHoldingKind>`, `current_custody_state: Option<SeedHostCustodyState>`, and `conflict_kind: SeedHostHoldingConflictKind` (`SW-03`), refusing present holding or custody state on `HoldingNotFound`, non-`Obligated` `current_holding_kind` on `ObligatedHoldingNonEvictable` or `ObligatedHoldingDowngradeForbidden`, role-incompatible metadata (`parameter_set_digest` on `Ciphertext` or `expected_geometry_form` on `Sidecar`), and `expected_locator_form` scheme mismatches against `target_root.scheme_id()`.
//!     Exposes `object_role(&self) -> SeedHostObjectRole`, `target_root(&self) -> &MerkleRoot`, `scheme_id(&self) -> CommitmentSchemeId`, `deployment_id(&self) -> Option<&DeploymentId>`, `parameter_set_digest(&self) -> Option<&ParameterSetDigest>`, `expected_geometry_form(&self) -> Option<PieceGeometryForm>`, `expected_locator_form(&self) -> Option<SwarmLocatorForm>`, `current_holding_kind(&self) -> Option<SeedHostHoldingKind>`, `current_custody_state(&self) -> Option<SeedHostCustodyState>`, and `conflict_kind(&self) -> SeedHostHoldingConflictKind`.
//!   - `SeedHostRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, zero shared variant prefix or suffix) enumerating closed family-level refusal details where no live adapter member error exists:
//!     - Form, boundary, scope, and member-selection refusals: `ReceiptFormRefusal { slot: SeedHostSlotBoundary }`, `BoundaryValidation { slot: Option<SeedHostSlotBoundary>, source: SeedHostBoundaryError }`, `AuthorityScopeDenied { operation: SeedHostOperationKind, object_role: Option<SeedHostObjectRole>, holding_kind: Option<SeedHostHoldingKind>, scheme_id: CommitmentSchemeId }`, and `UnselectedIdentifier { identifier: SeedHostIdentifier }`.
//!     - Lease, idempotency, replay, and single-use custody refusals (`SW-03`): `ReplayedFailure { stage_key: StageIdempotencyKey, outcome: SettlementOutcomeEnvelope }` (carrying the additive-versioned data-only outcome record from [`boundary_wrappers::idempotency_primitives`] with zero stored error objects or error codes), `LiveLeaseConflict { stage_key: StageIdempotencyKey, active_fencing_token: FencingToken }`, `SupersededLeaseToken { stage_key: StageIdempotencyKey, presented_token: FencingToken, current_grant: FencingToken }`, `ResumeCustodyNotFound { stage_key: StageIdempotencyKey }`, `KeyPayloadMismatch { stage_key: StageIdempotencyKey, recorded_fingerprint: InputFingerprint, presented_fingerprint: InputFingerprint }`, and `AlreadyClaimedSingleUseOutput { stage_key: StageIdempotencyKey, ticket_form: SingleUseFormDescriptor }`.
//!     - Quota, holding-lifecycle, and delegated/local custody-challenge refusals (`SW-03`, `SW-04`): `CapacityQuotaExceeded { quota: SeedHostCapacityQuota, obligated_bytes: u64, voluntary_bytes: u64, requested_additional_bytes: u64 }`, `HoldingStateConflict(SeedHostHoldingConflictDetail)`, and `CustodyChallengeFailed(SeedHostCustodyChallengeFailureDetail)`.
//!     - Exposes `admits_disposition(&self, disposition: SeedHostDisposition) -> bool`, `admits_single_use_recovery(&self) -> bool` (returning `false` on `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` and `true` on all remaining variants), and `boundary_error(&self) -> Option<&SeedHostBoundaryError>`.
//! - Opaque member-source cause, move-only `SeedHostError` with single-use input recovery, validation and construction-recovery errors, and test-support builders:
//!   - `SeedHostErrorCause` (`Debug`, `Display`, `Send + Sync + 'static`, zero `Arc`/`Rc`) pairing `MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>)` (carrying an adapter's own member error unchanged without coupling `seed-host-port` to `adapter-seed-host-owned` or `adapter-seed-host-rqbit`) with `RefusalDetail(Box<SeedHostRefusalDetail>)`:
//!     Exposes `SeedHostErrorCause::from_member_source<E: std::error::Error + Send + Sync + 'static>(member_error: E) -> SeedHostErrorCause`, `SeedHostErrorCause::from_refusal_detail(detail: SeedHostRefusalDetail) -> SeedHostErrorCause` (and `From<SeedHostRefusalDetail> for SeedHostErrorCause`), `kind(&self) -> SeedHostErrorCauseKind`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `refusal_detail(&self) -> Option<&SeedHostRefusalDetail>`, and `admits_disposition(&self, disposition: SeedHostDisposition) -> bool`.
//!   - `SeedHostError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, secret-free `Debug` and `Display`, `PartialEq`, `Eq`, `std::error::Error`):
//!     - Constructed infallibly in production from typed state via `SeedHostError::new(params: SeedHostErrorParams) -> SeedHostError` (over `SeedHostErrorParams { pub operation: Option<SeedHostOperationKind>, pub cause: SeedHostInfallibleCause }` and narrowed disposition/custody sums `SeedHostPreEffectDisposition`, `SeedHostPostOrInFlightDisposition`, `SeedHostDispositionPhase`, `SeedHostReplayDisposition`, `SeedHostReplayDispositionNarrowing`, `SeedHostDispositionCustody`, `SeedHostLeaseTokenFailurePhase`, `SeedHostKeyPayloadMismatch`, `SeedHostRecoverableValueRefusal`, `SeedHostPreEffectRefusal`, and `SeedHostAnyDispositionRefusal`, reaching every valid family error state with zero runtime checks) and `SeedHostError::from_move_recovery(params: SeedHostMoveRecoveryParams) -> SeedHostError` (and `From<SeedHostMoveRecoveryError> for SeedHostError`).
//!     - Admits unvalidated caller combinations via `SeedHostError::try_new(params: SeedHostErrorConstructorParams) -> SeedHostErrorTryNewReturn` (`Result<SeedHostError, SeedHostErrorConstructionError>` over `SeedHostErrorConstructorParams { pub disposition: SeedHostDisposition, pub member_id: Option<SeedHostIdentifier>, pub operation: Option<SeedHostOperationKind>, pub cause: SeedHostErrorCause, pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket> }`, implementing outer `PartialEq` and `Eq`).
//!       Also exposes `SeedHostErrorConstructorParams::from_move_recovery(params: SeedHostMoveRecoveryParams) -> SeedHostErrorConstructorParams` (and `From<SeedHostMoveRecoveryError> for SeedHostErrorConstructorParams`) over `SeedHostMoveRecoveryParams { pub member_id: Option<SeedHostIdentifier>, pub operation: Option<SeedHostOperationKind>, pub slot: Option<SeedHostSlotBoundary>, pub error: SeedHostMoveRecoveryError }` (`Debug`, and `PartialEq`, `Eq` under `#[cfg(any(test, feature = "test-support"))]`) from [`crate::declaration`].
//!     - Enforces that `MemberSource` carries `member_id: Some(SeedHostIdentifier)`, `UnselectedIdentifier { identifier }` never carries a conflicting `Some(attributed_member_id)`, `cause.admits_disposition(disposition)` holds, and `unconsumed_single_use_ticket` is `None` whenever `!disposition.admits_single_use_recovery()` (`SettledPostEffectFailure`, `AmbiguousInFlightFailure`) or `cause` is `ReplayedFailure` or `AlreadyClaimedSingleUseOutput` (returning any rejected `SeedHostSingleUseTicket` intact inside `SeedHostErrorConstructionError`).
//!     - Exposes non-consuming `disposition(&self) -> SeedHostDisposition`, `member_id(&self) -> Option<SeedHostIdentifier>`, `operation(&self) -> Option<SeedHostOperationKind>`, `cause(&self) -> &SeedHostErrorCause`, `cause_kind(&self) -> SeedHostErrorCauseKind`, `refusal_detail(&self) -> Option<&SeedHostRefusalDetail>`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `has_unconsumed_single_use_ticket(&self) -> bool`, and `unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor>`, plus consuming by-value extractors `into_unconsumed_single_use_ticket(self) -> Option<SeedHostSingleUseTicket>` and `into_parts(self) -> SeedHostErrorParts`.
//!       `SeedHostErrorParts { pub disposition: SeedHostDisposition, pub member_id: Option<SeedHostIdentifier>, pub operation: Option<SeedHostOperationKind>, pub cause: SeedHostErrorCause, pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket> }` implements secret-free `Debug` and `Display` plus outer `PartialEq` and `Eq`, matching `PartialEq` and `Eq` on `SeedHostErrorConstructorParams`.
//!     - Implements outer `PartialEq` and `Eq` across `(disposition, member_id, operation)`, outer cause arm (`MemberSource` arm equivalence ignoring opaque member error internals, or `RefusalDetail` structural equality), and `unconsumed_single_use_ticket` — comparing full ticket equality via `SeedHostSingleUseTicket`'s constant-time `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and comparing `unconsumed_single_use_ticket_form()` parity outside test configuration so downstream stage member errors holding `SeedHostError` derive `PartialEq` and `Eq` across all build targets without enabling production payload-byte equality on single-use wrappers.
//!   - `SeedHostValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero shared variant prefix or suffix):
//!     - Identifier, custody-challenge detail, and holding-conflict detail variants: `UnknownIdentifierName { domain: SeedHostErrorDomain, unrecognized_name: String }`, `UnknownWireCode { domain: SeedHostErrorDomain, wire_code: u8 }`, `ChallengeDetailSchemeMismatch { root_scheme_id: CommitmentSchemeId, challenge_form_scheme_id: CommitmentSchemeId }`, `UnverifiedChallengeCarriesVerifiedCustodyState { custody_state: SeedHostCustodyState }`, `AbsentHoldingCarriesCurrentState`, `ObligatedConflictRequiresObligatedHoldingKind { actual_holding_kind: Option<SeedHostHoldingKind> }`, `ConflictMetadataIncompatibleWithObjectRole { object_role: SeedHostObjectRole }`, and `ConflictLocatorSchemeMismatch { root_scheme_id: CommitmentSchemeId, locator_scheme_id: CommitmentSchemeId }`.
//!     - Single-use recovery, member-attribution, and disposition-compatibility variants: `SingleUseRecoveryForbiddenForDisposition { disposition: SeedHostDisposition }`, `ReplayedFailureCarriesSingleUseTicket`, `AlreadyClaimedOutputCarriesSingleUseTicket`, `MissingMemberIdForMemberSource`, `ContradictoryUnselectedMemberId { attributed_member_id: SeedHostIdentifier, unselected_identifier: SeedHostIdentifier }`, and `DispositionIncompatibleWithRefusalDetail { disposition: SeedHostDisposition }`.
//!   - `SeedHostErrorConstructionError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `std::error::Error` delegating `source` to `Some(&self.reason)`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) pairing `reason: SeedHostValidationError` with `unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>` (`reason(&self) -> &SeedHostValidationError`, `unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor>`, `into_unconsumed_single_use_ticket(self) -> Option<SeedHostSingleUseTicket>`, `into_parts(self) -> SeedHostErrorConstructionErrorParts`).
//!     `SeedHostErrorConstructionErrorParts { pub reason: SeedHostValidationError, pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket> }` implements form-descriptor-only `Debug` and `Display`, and `PartialEq`, `Eq` under `#[cfg(any(test, feature = "test-support"))]`.
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: `SampleSeedHostMemberError { pub member_id: SeedHostIdentifier, pub operation: SeedHostOperationKind, pub detail: String }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `SampleSeedHostMemberErrorOverrides`, `build_sample_seed_host_member_error`) for deterministic opaque-source downcasting verification without polluting production `SeedHostIdentifier`.
//!     Exposes `<Type>Overrides` and `build_<type>` builders for `SeedHostCustodyChallengeFailureDetailConstructorParams`, `SeedHostCustodyChallengeFailureDetailParams`, `SeedHostCustodyChallengeFailureDetail`, `SeedHostExpectedLocatorShape`, `SeedHostHoldingConflictDetailConstructorParams`, `SeedHostHoldingConflictDetailParams`, `SeedHostHoldingConflictDetail`, `SeedHostKeyPayloadMismatch`, `SeedHostMoveRecoveryParams`, `SeedHostErrorConstructorParams`, `SeedHostErrorParams`, `SeedHostError`, `SeedHostErrorParts`, `SeedHostErrorConstructionError`, and `SeedHostErrorConstructionErrorParts` (each taking `overrides: <Type>Overrides` alone).
//!
//! Branches (`name` and `std::fmt::Display` on `SeedHostErrorDomain`, `SeedHostDisposition`, `SeedHostSlotDirection`, `SeedHostCustodyChallengeFailureKind`, `SeedHostHoldingConflictKind`, and `SeedHostErrorCauseKind`):
//! - `BRANCH-IDENTIFIER-CANONICAL-NAME`: Condition: any closed variant of an owned identifier enum is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, and `"ambiguous_in_flight_failure"` on `SeedHostDisposition`, and each declared spelling across all remaining closed sets), and `Display::fmt` writes `self.name()` for diagnostic rendering alone.
//!   Dependency: `std::fmt::Formatter::write_str` (on `Display`).
//!   Outcome: returns the variant's distinct `&'static str` spelling from `name`, or `std::fmt::Result` from `Display::fmt`.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` on `SeedHostErrorDomain`, `SeedHostDisposition`, `SeedHostSlotDirection`, `SeedHostCustodyChallengeFailureKind`, `SeedHostHoldingConflictKind`, and `SeedHostErrorCauseKind`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one of the canonical spellings in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` selects the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no canonical spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed under the target identifier's `SeedHostErrorDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(SeedHostValidationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` on `SeedHostErrorDomain`, `SeedHostDisposition`, `SeedHostSlotDirection`, `SeedHostCustodyChallengeFailureKind`, `SeedHostHoldingConflictKind`, and `SeedHostErrorCauseKind`):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned identifier enum is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL` so zero-initialized bytes never alias a valid closed variant).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code comparison across `ALL` selects the owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary wire-code guard fails closed under the target identifier's `SeedHostErrorDomain`.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(SeedHostValidationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`SeedHostDisposition::admits_single_use_recovery`, `requires_reconciliation`, `classify_phase`, `narrow_for_replay`, and narrowed closed-set projections):
//! - `BRANCH-DISPOSITION-RECOVERY-AND-RECONCILIATION`: Condition: `SeedHostDisposition` is evaluated via `admits_single_use_recovery(self)` or `requires_reconciliation(self)`.
//!   Decision: exhaustive matches classify `ValueRefusal` and `PreEffectFailure` as `true` for pre-effect single-use ticket recovery while classifying `SettledPostEffectFailure` and `AmbiguousInFlightFailure` as `false`, and classify `AmbiguousInFlightFailure` alone as `true` for crash/lease reconciliation (`SW-03`).
//!   Dependency: none.
//!   Outcome: returns `bool`.
//! - `BRANCH-NARROWED-CLOSED-SET-PROJECTIONS-AND-NARROWING`: Condition: `SeedHostDisposition` is narrowed via `classify_phase(self)` or `narrow_for_replay(self)`, or `SeedHostUnverifiedCustodyState`, `SeedHostChallengePacketShape`, `SeedHostCustodyChallengeFailureState`, `SeedHostExpectedLocatorShape`, `SeedHostHoldingConflictState`, `SeedHostPreEffectDisposition`, `SeedHostPostOrInFlightDisposition`, or `SeedHostReplayDisposition` is projected into its wider domain value.
//!   Decision: exhaustive consuming matches partition `SeedHostDisposition` into `SeedHostDispositionPhase` or `SeedHostReplayDispositionNarrowing` without runtime checks and map each narrowed closed-set variant or shape onto its valid wider [`crate::declaration`], [`protocol_products::merkle_commitment`], or [`protocol_products::swarm_locators`] value.
//!   Dependency: none.
//!   Outcome: returns the narrowed closed sum or wider domain value.
//!
//! Branches (`SeedHostSlotBoundary::direction`, `input_slot`, `output_slot`, `slot_name`, and `std::fmt::Display`):
//! - `BRANCH-SLOT-BOUNDARY-PROJECTIONS-AND-DISPLAY`: Condition: `SeedHostSlotBoundary::Input(slot)` or `SeedHostSlotBoundary::Output(slot)` is inspected or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` projects `Input(slot)` onto `SeedHostSlotDirection::Input`, `Some(slot)` for `input_slot`, `None` for `output_slot`, and `slot.name()`, projects `Output(slot)` onto `SeedHostSlotDirection::Output`, `None` for `input_slot`, `Some(slot)` for `output_slot`, and `slot.name()`, and formats `<direction>:<slot_name>` in `Display::fmt`.
//!   Dependency: `SeedHostInputSlot::name`, `SeedHostOutputSlot::name` from [`crate::declaration`], `SeedHostSlotDirection::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `SeedHostSlotDirection`, `Option<SeedHostInputSlot>`, `Option<SeedHostOutputSlot>`, `&'static str`, or `std::fmt::Result`.
//!
//! Branches (`SeedHostBoundaryError` `From` conversions, `std::fmt::Display`, and `std::error::Error::source`):
//! - `BRANCH-BOUNDARY-ERROR-CONVERSION-DISPLAY-AND-SOURCE`: Condition: an upstream `SeedHostDeclarationError`, `SecretWrapperError`, `SingleUseWrapperError`, `IdempotencyPrimitiveError`, `DeploymentIdentityError`, `PieceGeometryError`, `MerkleCommitmentError`, or `SwarmLocatorsError` is wrapped via `From` into `SeedHostBoundaryError`, formatted via `std::fmt::Display`, or queried via `std::error::Error::source`.
//!   Decision: wraps the upstream error unchanged without stringification or code loss, delegates `Display::fmt` to the inner error's secret-free `Display`, and returns `Some(inner)` from `std::error::Error::source` across all variants.
//!   Dependency: upstream `std::fmt::Display` and `std::error::Error` implementations from [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!   Outcome: returns `SeedHostBoundaryError`, `std::fmt::Result`, or `Some(&(dyn std::error::Error + 'static))`.
//!
//! Branches (`SeedHostCustodyChallengeFailureDetail::new`, `try_new`, and accessors):
//! - `BRANCH-CHALLENGE-FAILURE-DETAIL-NEW-INFALLIBLE`: Condition: `SeedHostCustodyChallengeFailureDetail::new(params)` is invoked over typed `SeedHostCustodyChallengeFailureDetailParams`.
//!   Decision: derives any `MerkleCustodyChallengeForm` from `params.challenge_shape` and `params.target_root.scheme_id()` and maps `params.failure_state` exhaustively onto `(failure_kind, observed_custody_state)` with zero runtime checks (`SW-04`).
//!   Dependency: `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`], `SeedHostChallengePacketShape::into_challenge_form`, `SeedHostCustodyChallengeFailureState::failure_kind`, and `SeedHostCustodyChallengeFailureState::observed_custody_state`.
//!   Outcome: returns `SeedHostCustodyChallengeFailureDetail`.
//! - `BRANCH-CHALLENGE-FAILURE-DETAIL-SCHEME-MISMATCH-REFUSED`: Condition: `params.challenge_form` is `Some(form)` and `form.scheme_id() != params.target_root.scheme_id()`.
//!   Decision: refuses contradictory `CommitmentSchemeId` metadata between the challenged `MerkleRoot` and `MerkleCustodyChallengeForm` (`SW-04`).
//!   Dependency: `MerkleRoot::scheme_id` and `MerkleCustodyChallengeForm::scheme_id` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(SeedHostValidationError::ChallengeDetailSchemeMismatch { root_scheme_id: params.target_root.scheme_id(), challenge_form_scheme_id: form.scheme_id() })`.
//! - `BRANCH-CHALLENGE-FAILURE-DETAIL-VERIFIED-STATE-REFUSED`: Condition: scheme parity holds, `params.failure_kind == SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState`, and `params.observed_custody_state` is `Some(custody_state)` with `custody_state.is_visible_in_archive()`.
//!   Decision: refuses attributing an `UnverifiedCustodyState` challenge failure to an archive-visible verified holding state (`VerifiedSeeding` or `VerifiedPaused`).
//!   Dependency: `SeedHostCustodyState::is_visible_in_archive` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostValidationError::UnverifiedChallengeCarriesVerifiedCustodyState { custody_state })`.
//! - `BRANCH-CHALLENGE-FAILURE-DETAIL-TRY-NEW-VALID`: Condition: any `challenge_form` matches `params.target_root.scheme_id()` and `UnverifiedCustodyState` carries no archive-visible `observed_custody_state`.
//!   Decision: constructs `SeedHostCustodyChallengeFailureDetail` into private fields and exposes borrow/copy getters including `scheme_id(&self)` delegating to `self.target_root.scheme_id()`.
//!   Dependency: `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`] and `SeedHostCustodyState::is_visible_in_archive` from [`crate::declaration`].
//!   Outcome: returns `Ok(SeedHostCustodyChallengeFailureDetail)`.
//!
//! Branches (`SeedHostHoldingConflictDetail::new`, `try_new`, and accessors):
//! - `BRANCH-HOLDING-CONFLICT-DETAIL-NEW-INFALLIBLE`: Condition: `SeedHostHoldingConflictDetail::new(params)` is invoked over typed `SeedHostHoldingConflictDetailParams`.
//!   Decision: maps `params.role_metadata` exhaustively onto `(object_role, parameter_set_digest, expected_geometry_form)`, derives any `SwarmLocatorForm` from `params.expected_locator_shape` and `params.target_root.scheme_id()`, and maps `params.conflict_state` exhaustively onto `(conflict_kind, current_holding_kind, current_custody_state)` with zero runtime checks (`SW-03`).
//!   Dependency: `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`], `SeedHostExpectedLocatorShape::into_locator_form`, `SeedHostHoldingConflictState::conflict_kind`, `SeedHostHoldingConflictState::current_holding_kind`, and `SeedHostHoldingConflictState::current_custody_state`.
//!   Outcome: returns `SeedHostHoldingConflictDetail`.
//! - `BRANCH-HOLDING-CONFLICT-DETAIL-STATE-OR-OBLIGATED-REFUSED`: Condition: `params.conflict_kind == SeedHostHoldingConflictKind::HoldingNotFound` with `params.current_holding_kind.is_some()` or `params.current_custody_state.is_some()`, or `params.conflict_kind` is `ObligatedHoldingNonEvictable` or `ObligatedHoldingDowngradeForbidden` with `params.current_holding_kind != Some(SeedHostHoldingKind::Obligated)`.
//!   Decision: refuses current holding state on absent holdings and requires `Some(SeedHostHoldingKind::Obligated)` on obligated non-eviction or downgrade conflicts (`SW-03`).
//!   Dependency: none.
//!   Outcome: returns `Err(AbsentHoldingCarriesCurrentState)` or `Err(ObligatedConflictRequiresObligatedHoldingKind { actual_holding_kind: params.current_holding_kind })`.
//! - `BRANCH-HOLDING-CONFLICT-DETAIL-ROLE-OR-SCHEME-REFUSED`: Condition: holding-presence and obligated-retention checks pass, and `params.object_role == SeedHostObjectRole::Ciphertext` with `params.parameter_set_digest.is_some()`, `params.object_role == SeedHostObjectRole::Sidecar` with `params.expected_geometry_form.is_some()`, or `params.expected_locator_form` is `Some(locator_form)` with `locator_form.scheme_id() != params.target_root.scheme_id()`.
//!   Decision: enforces ciphertext-versus-sidecar metadata exclusivity and locator `CommitmentSchemeId` alignment against `params.target_root`.
//!   Dependency: `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`] and `SwarmLocatorForm::scheme_id` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(ConflictMetadataIncompatibleWithObjectRole { object_role: params.object_role })` or `Err(ConflictLocatorSchemeMismatch { root_scheme_id: params.target_root.scheme_id(), locator_scheme_id: locator_form.scheme_id() })`.
//! - `BRANCH-HOLDING-CONFLICT-DETAIL-TRY-NEW-VALID`: Condition: all absent-holding, obligated-retention, object-role metadata, and locator-scheme checks hold.
//!   Decision: stores private holding-conflict detail fields and exposes borrow/copy getters.
//!   Dependency: `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Ok(SeedHostHoldingConflictDetail)`.
//!
//! Branches (`SeedHostRefusalDetail::admits_disposition`, `admits_single_use_recovery`, `boundary_error`, and `std::fmt::Display`):
//! - `BRANCH-REFUSAL-DETAIL-DISPOSITION-AND-RECOVERY-CLASSIFICATION`: Condition: any closed `SeedHostRefusalDetail` variant is evaluated via `admits_disposition(&self, disposition)`, `admits_single_use_recovery(&self)`, `boundary_error(&self)`, or `std::fmt::Display`.
//!   Decision: exhaustive matches admit `ValueRefusal` alone on `ReceiptFormRefusal { slot: Input(_) }`, `AuthorityScopeDenied`, `UnselectedIdentifier`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, and `CapacityQuotaExceeded`, admit `ValueRefusal` and `PreEffectFailure` on `LiveLeaseConflict` and `ResumeCustodyNotFound`, admit `ValueRefusal` and `SettledPostEffectFailure` on `ReplayedFailure`, admit `PreEffectFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` on `SupersededLeaseToken`, and admit all `SeedHostDisposition` variants on `ReceiptFormRefusal { slot: Output(_) }`, `BoundaryValidation`, `HoldingStateConflict`, and `CustodyChallengeFailed`, while returning `false` from `admits_single_use_recovery` solely on `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`, `Some(source)` from `boundary_error` solely on `BoundaryValidation`, and secret-free canonical diagnostics from `Display::fmt`.
//!   Dependency: `<Identifier>::name` across [`crate::declaration`], [`protocol_products::merkle_commitment`], and `SeedHostErrorDomain` siblings, plus `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `bool`, `Option<&SeedHostBoundaryError>`, or `std::fmt::Result`.
//!
//! Branches (`SeedHostErrorCause::from_member_source`, `from_refusal_detail`, `From<SeedHostRefusalDetail>`, `kind`, `member_source`, `downcast_member_source`, `refusal_detail`, `admits_disposition`, and `std::fmt::Display`):
//! - `BRANCH-CAUSE-OPAQUE-MEMBER-SOURCE-AND-DOWNCAST`: Condition: a member error `E: std::error::Error + Send + Sync + 'static` is boxed via `SeedHostErrorCause::from_member_source`, or `SeedHostErrorCause::MemberSource(source)` is inspected via `kind`, `member_source`, `downcast_member_source::<E>()`, `refusal_detail`, `admits_disposition`, or `std::fmt::Display`.
//!   Decision: stores `Box::new(member_error)` under unique thread-safe ownership without `Arc` or `Rc`, projects `SeedHostErrorCauseKind::MemberSource`, `Some(&**source)`, `source.downcast_ref::<E>()` (`Some(&E)` on matching `E` and `None` on distinct error types), `None` for `refusal_detail`, and `true` for `admits_disposition` across every `SeedHostDisposition`, and delegates `Display::fmt` to `source`.
//!   Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref` and `std::fmt::Display::fmt`.
//!   Outcome: returns `SeedHostErrorCause`, `SeedHostErrorCauseKind::MemberSource`, `Some(&(dyn std::error::Error + Send + Sync + 'static))`, `Option<&E>`, `None`, `true`, or `std::fmt::Result`.
//! - `BRANCH-CAUSE-REFUSAL-DETAIL-PROJECTION`: Condition: a `SeedHostRefusalDetail` is boxed via `SeedHostErrorCause::from_refusal_detail` or `From<SeedHostRefusalDetail>`, or `SeedHostErrorCause::RefusalDetail(detail)` is inspected via `kind`, `member_source`, `downcast_member_source::<E>()`, `refusal_detail`, `admits_disposition`, or `std::fmt::Display`.
//!   Decision: projects `SeedHostErrorCauseKind::RefusalDetail`, `None` for `member_source` and `downcast_member_source::<E>()`, and `Some(&**detail)` for `refusal_detail`, delegating `admits_disposition` and `Display::fmt` to `SeedHostRefusalDetail`.
//!   Dependency: `SeedHostRefusalDetail::admits_disposition` and `SeedHostRefusalDetail::fmt`.
//!   Outcome: returns `SeedHostErrorCauseKind::RefusalDetail`, `None`, `Some(&SeedHostRefusalDetail)`, `bool`, or `std::fmt::Result`.
//!
//! Branches (`SeedHostError::new`, `SeedHostError::from_move_recovery`, `From<SeedHostMoveRecoveryError> for SeedHostError`, `SeedHostErrorConstructorParams::from_move_recovery`, and `From<SeedHostMoveRecoveryError> for SeedHostErrorConstructorParams`):
//! - `BRANCH-ERROR-NEW-INFALLIBLE`: Condition: `SeedHostError::new(params)` is invoked over typed `SeedHostErrorParams` (including `MemberSource` constructed via `SeedHostInfallibleCause::from_member_source`).
//!   Decision: exhaustively maps `params.cause` across all closed-sum arms onto uniquely owned `(disposition, member_id, params.operation, cause, unconsumed_single_use_ticket)` fields with zero runtime checks (`SW-03`, `SW-04`).
//!   Dependency: `SeedHostPreEffectDisposition::into_disposition`, `SeedHostPostOrInFlightDisposition::into_disposition`, `SeedHostReplayDisposition::into_disposition`, `SeedHostErrorCause::from_refusal_detail`.
//!   Outcome: returns `SeedHostError`.
//! - `BRANCH-ERROR-FROM-MOVE-RECOVERY-INFALLIBLE`: Condition: pre-effect `SeedHostMoveRecoveryError` from [`crate::declaration`] is converted via `SeedHostError::from_move_recovery(params)` or `From<SeedHostMoveRecoveryError> for SeedHostError`.
//!   Decision: decomposes `error.into_parts()` and delegates directly to `SeedHostError::new` under `ValueRefusal` `BoundaryValidation(Declaration(reason))` while preserving any unconsumed `SeedHostSingleUseTicket` by move with zero runtime checks (`SW-03`).
//!   Dependency: `SeedHostMoveRecoveryError::into_parts` from [`crate::declaration`] and `SeedHostError::new`.
//!   Outcome: returns `SeedHostError`.
//! - `BRANCH-CONSTRUCTOR-PARAMS-FROM-MOVE-RECOVERY`: Condition: pre-effect `SeedHostMoveRecoveryError` from [`crate::declaration`] is converted via `SeedHostErrorConstructorParams::from_move_recovery(params)` or `From<SeedHostMoveRecoveryError> for SeedHostErrorConstructorParams`.
//!   Decision: decomposes `error.into_parts()` into `reason` and `unconsumed_ticket`, pairing `SeedHostDisposition::ValueRefusal`, optional `member_id` and `operation`, `SeedHostErrorCause::from_refusal_detail(SeedHostRefusalDetail::BoundaryValidation { slot, source: SeedHostBoundaryError::Declaration(reason) })`, and `unconsumed_single_use_ticket: unconsumed_ticket`.
//!   Dependency: `SeedHostMoveRecoveryError::into_parts` from [`crate::declaration`].
//!   Outcome: returns `SeedHostErrorConstructorParams` preserving any unconsumed `SeedHostSingleUseTicket` by move.
//!
//! Branches (`SeedHostError::try_new`):
//! - `BRANCH-ERROR-TRY-NEW-SINGLE-USE-RECOVERY-FORBIDDEN-FOR-DISPOSITION`: Condition: `params.unconsumed_single_use_ticket.is_some()` and `!params.disposition.admits_single_use_recovery()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: refuses attaching an unconsumed single-use stage ticket to a settled or ambiguous in-flight failure disposition while moving `params.unconsumed_single_use_ticket` intact into `SeedHostErrorConstructionError`.
//!   Dependency: `SeedHostDisposition::admits_single_use_recovery`.
//!   Outcome: returns `Err(SeedHostErrorConstructionError)` carrying `SeedHostValidationError::SingleUseRecoveryForbiddenForDisposition { disposition: params.disposition }` and the unconsumed `Option<SeedHostSingleUseTicket>`.
//! - `BRANCH-ERROR-TRY-NEW-REPLAY-OR-CLAIMED-OUTPUT-CARRIES-TICKET`: Condition: disposition recovery gating passes, `params.unconsumed_single_use_ticket.is_some()`, and `params.cause` is `RefusalDetail(ReplayedFailure { .. })` or `RefusalDetail(AlreadyClaimedSingleUseOutput { .. })`.
//!   Decision: refuses single-use ticket attachment on replayed settled failures and duplicate output-claim refusals while preserving `params.unconsumed_single_use_ticket` inside `SeedHostErrorConstructionError`.
//!   Dependency: `SeedHostRefusalDetail::admits_single_use_recovery`.
//!   Outcome: returns `Err(SeedHostErrorConstructionError)` carrying `ReplayedFailureCarriesSingleUseTicket` or `AlreadyClaimedOutputCarriesSingleUseTicket` and the unconsumed `Option<SeedHostSingleUseTicket>`.
//! - `BRANCH-ERROR-TRY-NEW-MEMBER-ATTRIBUTION-OR-DISPOSITION-REFUSED`: Condition: single-use ticket recovery checks pass, and `params.cause` is `MemberSource(_)` with `params.member_id.is_none()`, `params.cause` is `RefusalDetail(UnselectedIdentifier { identifier })` with `params.member_id == Some(attributed_member_id)` where `attributed_member_id != identifier`, or `!params.cause.admits_disposition(params.disposition)`.
//!   Decision: enforces explicit member attribution on opaque member errors, rejects contradictory unselected-member attribution, and enforces disposition compatibility against `SeedHostRefusalDetail`, moving any `params.unconsumed_single_use_ticket` intact into `SeedHostErrorConstructionError`.
//!   Dependency: `SeedHostErrorCause::admits_disposition`.
//!   Outcome: returns `Err(SeedHostErrorConstructionError)` carrying `MissingMemberIdForMemberSource`, `ContradictoryUnselectedMemberId { .. }`, or `DispositionIncompatibleWithRefusalDetail { disposition: params.disposition }` and any unconsumed `Option<SeedHostSingleUseTicket>`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: single-use ticket recovery, member attribution, and cause-disposition compatibility checks all hold.
//!   Decision: moves `disposition`, `member_id`, `operation`, `cause`, and `unconsumed_single_use_ticket` into private uniquely owned thread-safe fields (`Send + Sync + 'static`, zero `Arc`/`Rc`).
//!   Dependency: `SeedHostDisposition::admits_single_use_recovery`, `SeedHostErrorCause::admits_disposition`.
//!   Outcome: returns `Ok(SeedHostError)`.
//!
//! Branches (`SeedHostError` inspection, opaque member-source downcasting, and consuming single-use ticket recovery):
//! - `BRANCH-ERROR-INSPECTION-AND-OPAQUE-SOURCE-DOWNCAST`: Condition: `SeedHostError` is borrowed via `disposition`, `member_id`, `operation`, `cause`, `cause_kind`, `refusal_detail`, `member_source`, `downcast_member_source::<E>()`, `has_unconsumed_single_use_ticket`, or `unconsumed_single_use_ticket_form`.
//!   Decision: reads disposition and context fields without cloning or consuming `self`, delegates `member_source` and `downcast_member_source::<E>()` to `SeedHostErrorCause` so callers naming a member error type `E` recover `&E` by reference while callers naming any other type receive `None`, and projects `SingleUseFormDescriptor` metadata from any held `SeedHostSingleUseTicket` without exposing payload bytes.
//!   Dependency: `SeedHostErrorCause::member_source`, `SeedHostErrorCause::downcast_member_source`, `SeedHostSingleUseTicket::single_use_form_descriptor` from [`crate::declaration`].
//!   Outcome: returns the borrowed or copied field, `Option<&E>`, `bool`, or `Option<SingleUseFormDescriptor>`.
//! - `BRANCH-ERROR-CONSUMING-SINGLE-USE-RECOVERY`: Condition: `SeedHostError` is consumed by value via `into_unconsumed_single_use_ticket(self)` or `into_parts(self)`.
//!   Decision: moves `unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>` out of `self` by value (`Some(ticket)` when carried on `ValueRefusal` or `PreEffectFailure`, `None` otherwise) without copying or dropping ticket custody.
//!   Dependency: none.
//!   Outcome: returns `Option<SeedHostSingleUseTicket>` from `into_unconsumed_single_use_ticket`, or `SeedHostErrorParts` from `into_parts`.
//!
//! Branches (`SeedHostError` outer `PartialEq::eq`, secret-free `Debug`/`Display`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `SeedHostError` values are compared via `PartialEq::eq`.
//!   Decision: compares `(disposition, member_id, operation)`, evaluates outer cause equality (`true` when both arms are `MemberSource(_)` regardless of opaque inner member error values, `lhs == rhs` when both arms are `RefusalDetail`, and `false` across distinct arms), and compares `unconsumed_single_use_ticket` via `SeedHostSingleUseTicket`'s constant-time `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and via `unconsumed_single_use_ticket_form()` parity outside test configuration.
//!   Dependency: `SeedHostRefusalDetail::eq`, `SeedHostSingleUseTicket::single_use_form_descriptor` from [`crate::declaration`], and under `#[cfg(any(test, feature = "test-support"))]` `SeedHostSingleUseTicket::eq`.
//!   Outcome: returns `bool`.
//! - `BRANCH-ERROR-SECRET-FREE-FORMATTING-AND-SOURCE`: Condition: `SeedHostError` or `SeedHostErrorParts` is formatted via `std::fmt::Debug` or `std::fmt::Display`, or `SeedHostError` is queried via `std::error::Error::source`.
//!   Decision: renders canonical `name()` spellings, refusal details, and `SingleUseFormDescriptor` metadata alone without raw payload or secret bytes, and returns `Some(&**source)` on `SeedHostErrorCause::MemberSource(source)`, `Some(boundary_error)` on `SeedHostErrorCause::RefusalDetail` carrying `SeedHostRefusalDetail::BoundaryValidation { source: boundary_error, .. }`, and `None` on all remaining family-level refusal details.
//!   Dependency: `SeedHostDisposition::name`, `SeedHostIdentifier::name`, `SeedHostOperationKind::name` from [`crate::declaration`], `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], and `SeedHostBoundaryError` `std::error::Error`.
//!   Outcome: returns `std::fmt::Result` or `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (`SeedHostValidationError` and `SeedHostErrorConstructionError` formatting, `std::error::Error::source`, test-configuration equality, and move recovery):
//! - `BRANCH-VALIDATION-AND-CONSTRUCTION-ERROR-RECOVERY`: Condition: `SeedHostValidationError` or `SeedHostErrorConstructionError` is formatted via `Debug`/`Display`, queried via `reason`, `unconsumed_single_use_ticket_form`, or `std::error::Error::source`, compared under `#[cfg(any(test, feature = "test-support"))]`, or consumed via `into_unconsumed_single_use_ticket` or `into_parts`.
//!   Decision: formats secret-free diagnostics using canonical identifier `name()` spellings and `SingleUseFormDescriptor` metadata alone, returns `None` from `SeedHostValidationError::source` and `Some(&self.reason)` from `SeedHostErrorConstructionError::source`, compares `(reason, unconsumed_single_use_ticket)` under `#[cfg(any(test, feature = "test-support"))]`, and moves any unconsumed `SeedHostSingleUseTicket` out by value on `into_unconsumed_single_use_ticket` and `into_parts`.
//!   Dependency: `SeedHostSingleUseTicket::single_use_form_descriptor` from [`crate::declaration`] and `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `&SeedHostValidationError`, `Option<SingleUseFormDescriptor>`, `std::fmt::Result`, `Option<&(dyn std::error::Error + 'static)>`, `bool`, `Option<SeedHostSingleUseTicket>`, or `SeedHostErrorConstructionErrorParts`.

mod details_and_causes;
mod family_error;
mod identifiers;
mod infallible_error;
mod interface;
mod interface_identifiers;
mod interface_infallible;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_errors;
mod narrowed_sets;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_details_and_causes;
#[cfg(test)]
mod test_error_construction;
#[cfg(test)]
mod test_error_recovery_and_equality;
#[cfg(test)]
mod test_infallible_construction;
#[cfg(test)]
mod test_narrowed_sets;
#[cfg(test)]
mod test_refusal_and_causes;
mod validation_error;

pub use interface::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostChallengePacketShape,
    SeedHostCustodyChallengeFailureDetail, SeedHostCustodyChallengeFailureDetailConstructorParams,
    SeedHostCustodyChallengeFailureDetailParams, SeedHostCustodyChallengeFailureDetailTryNewReturn,
    SeedHostCustodyChallengeFailureKind, SeedHostCustodyChallengeFailureKindAdmissionReturn,
    SeedHostCustodyChallengeFailureState, SeedHostDisposition, SeedHostDispositionAdmissionReturn,
    SeedHostDispositionCustody, SeedHostDispositionPhase, SeedHostError, SeedHostErrorCause,
    SeedHostErrorCauseKind, SeedHostErrorCauseKindAdmissionReturn, SeedHostErrorConstructionError,
    SeedHostErrorConstructionErrorParts, SeedHostErrorConstructorParams, SeedHostErrorDomain,
    SeedHostErrorDomainAdmissionReturn, SeedHostErrorParams, SeedHostErrorParts,
    SeedHostErrorTryNewReturn, SeedHostExpectedLocatorShape, SeedHostHoldingConflictDetail,
    SeedHostHoldingConflictDetailConstructorParams, SeedHostHoldingConflictDetailParams,
    SeedHostHoldingConflictDetailTryNewReturn, SeedHostHoldingConflictKind,
    SeedHostHoldingConflictKindAdmissionReturn, SeedHostHoldingConflictState,
    SeedHostHoldingRoleMetadata, SeedHostInfallibleCause, SeedHostKeyPayloadMismatch,
    SeedHostLeaseTokenFailurePhase, SeedHostMoveRecoveryParams, SeedHostPostOrInFlightDisposition,
    SeedHostPreEffectDisposition, SeedHostPreEffectRefusal, SeedHostRecoverableValueRefusal,
    SeedHostRefusalDetail, SeedHostReplayDisposition, SeedHostReplayDispositionNarrowing,
    SeedHostSlotBoundary, SeedHostSlotDirection, SeedHostSlotDirectionAdmissionReturn,
    SeedHostUnverifiedCustodyState, SeedHostValidationError,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    SampleSeedHostMemberError, SampleSeedHostMemberErrorOverrides,
    SeedHostCustodyChallengeFailureDetailConstructorParamsOverrides,
    SeedHostCustodyChallengeFailureDetailOverrides,
    SeedHostCustodyChallengeFailureDetailParamsOverrides, SeedHostErrorConstructionErrorOverrides,
    SeedHostErrorConstructionErrorPartsOverrides, SeedHostErrorConstructorParamsOverrides,
    SeedHostErrorOverrides, SeedHostErrorParamsOverrides, SeedHostErrorPartsOverrides,
    SeedHostExpectedLocatorShapeOverrides, SeedHostHoldingConflictDetailConstructorParamsOverrides,
    SeedHostHoldingConflictDetailOverrides, SeedHostHoldingConflictDetailParamsOverrides,
    SeedHostKeyPayloadMismatchOverrides, SeedHostMoveRecoveryParamsOverrides,
    build_sample_seed_host_member_error, build_seed_host_custody_challenge_failure_detail,
    build_seed_host_custody_challenge_failure_detail_constructor_params,
    build_seed_host_custody_challenge_failure_detail_params, build_seed_host_error,
    build_seed_host_error_construction_error, build_seed_host_error_construction_error_parts,
    build_seed_host_error_constructor_params, build_seed_host_error_params,
    build_seed_host_error_parts, build_seed_host_expected_locator_shape,
    build_seed_host_holding_conflict_detail,
    build_seed_host_holding_conflict_detail_constructor_params,
    build_seed_host_holding_conflict_detail_params, build_seed_host_key_payload_mismatch,
    build_seed_host_move_recovery_params,
};
