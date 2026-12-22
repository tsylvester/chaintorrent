//! Concrete-independent `FirstFinderStageDisposition`, `FirstFinderStageRefusalDetail`, and thread-safe `FirstFinderStageError` carrying opaque member sources and returning unconsumed single-use issuance, key, witness, wrap-coin, deployment-allocation, IV, and signed-intent inputs by move on pre-effect refusal (`FF-01` to `FF-09`, `CR-05`, `XA-04`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-error folder owns the sole concrete-independent error surface of `first-finder-stage-port` (with zero concrete, adapter, or vendor dependencies and zero `port_substitute`), consumed by `port`, `call`, `reconcile`, `concrete-first-finder-stage`, and `plan-orchestrator`.
//! Every error value is uniquely owned (zero `Arc` or `Rc`), crosses thread boundaries (`Send + Sync + 'static`), pairs a concrete-independent `FirstFinderStageDisposition` with either a uniquely owned opaque member source (`Box<dyn std::error::Error + Send + Sync + 'static>`, recoverable by reference solely by code naming that member error) or a closed `FirstFinderStageRefusalDetail`, identifies the failed capability and safe secret-free recovery action with zero insecure bypasses (`XA-04`), returns all unconsumed move-only single-use inputs by move on `ValueRefusal` and `PreEffectFailure` except on `ReplayedFailure` or `AlreadyClaimedSingleUseOutput`, renders form descriptors alone in `Debug` and `Display` without raw secret bytes, and carries zero production `Default` implementations.
//!
//! Requirements:
//! - `FF-01`
//! - `FF-02`
//! - `FF-03`
//! - `FF-04`
//! - `FF-05`
//! - `FF-06`
//! - `FF-07`
//! - `FF-08`
//! - `FF-09`
//! - `CR-05`
//! - `XA-04`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Bounded pre-effect single-use recovery constants:
//!   - `MAX_RECOVERED_PIECE_GROUP_KEYS` (`1_024_usize`, accommodating `MAX_FIRST_FINDER_TARBALL_BYTES` (`1 GiB`) from [`crate::declaration`] partitioned at `PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES` (`4 MiB`, `256` groups) from [`protocol_products::piece_geometry`] with fourfold headroom for smaller piece-group geometries while capping per-error heap allocation).
//!   - `MAX_RECOVERED_ENCAPSULATED_KEYS` (`1_024_usize`, matching `MAX_RECOVERED_PIECE_GROUP_KEYS` one-to-one per piece group while capping per-error heap allocation).
//!   - `MAX_RECOVERED_SIGNED_INTENTS` (`16_usize`, accommodating the seven First Finder escrow `IntentActionKind` submissions `RegisterAsset`, `RegisterParameterSet`, `RegisterDeployment`, `RegisterEscrow`, `AddSidecar`, `Mint`, and `Grant` from [`protocol_products::intent_and_voucher_forms`] plus multi-sidecar headroom while capping per-error heap allocation).
//!   - `MAX_RECOVERED_TOTAL_SINGLE_USE_INPUTS` (`2_069_usize`, exact checked sum of the five optional single-use slots plus `MAX_RECOVERED_PIECE_GROUP_KEYS`, `MAX_RECOVERED_ENCAPSULATED_KEYS`, and `MAX_RECOVERED_SIGNED_INTENTS`, bounding total recovered wrappers in one error value).
//! - Closed error-domain, disposition, cause-kind, refusal-detail-kind, failed-capability, and recovery-action identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zero-initialized or scrubbed memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias (`Result<Self, FirstFinderStageErrorValidationError>`):
//!   - `FirstFinderStageErrorDomain` (`FirstFinderStageErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `CauseKind`, `RefusalDetailKind`, `FailedCapability`, `RecoveryAction`, spellings `"domain"`, `"disposition"`, `"cause_kind"`, `"refusal_detail_kind"`, `"failed_capability"`, `"recovery_action"`, wire codes `1_u8..=6_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `FirstFinderStageDisposition` (`FirstFinderStageDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, wire codes `1_u8..=4_u8`):
//!     - Exposes `const fn permits_unconsumed_input_recovery(self) -> bool` (`true` for `ValueRefusal` and `PreEffectFailure`, `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`), `const fn indicates_effect_in_flight_or_settled(self) -> bool` (`true` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`, `false` otherwise), and consuming narrowing `const fn into_narrowing(self) -> FirstFinderStageDispositionNarrowing` returning closed sum `FirstFinderStageDispositionNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PreEffectRecoverable(FirstFinderPreEffectDisposition)`, `InFlightOrSettled(FirstFinderPostEffectDisposition)`).
//!   - Narrowed disposition subsets (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, and total infallible widening `const fn into_disposition(self) -> FirstFinderStageDisposition` so production callers construct valid family errors without fallible boundary checks:
//!     - `FirstFinderPreEffectDisposition` (`ValueRefusal`, `PreEffectFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`) admitting pre-effect single-use input recovery.
//!     - `FirstFinderPostEffectDisposition` (`SettledPostEffect`, `AmbiguousInFlight`, spellings `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`) forbidding single-use input recovery.
//!     - `FirstFinderSettledRefusalDisposition` (`ValueRefusal`, `SettledPostEffectFailure`, spellings `"value_refusal"`, `"settled_post_effect_failure"`) admitting settled `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` refusals without single-use input recovery.
//!   - `FirstFinderStageCauseKind` (`FirstFinderStageCauseKindAdmissionReturn`; `MemberSource`, `RefusalDetail`, spellings `"member_source"`, `"refusal_detail"`, wire codes `1_u8`, `2_u8`) classifying whether an error carries an opaque member source or a closed family-level refusal detail without exposing concrete types.
//!   - `FirstFinderRefusalDetailKind` (`FirstFinderRefusalDetailKindAdmissionReturn`; `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, spellings `"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`, wire codes `1_u8..=6_u8`) typing refusal-detail validation errors without holding closed-set names as text.
//!   - `FirstFinderFailedCapability` (`FirstFinderFailedCapabilityAdmissionReturn`; `StageAdmission`, `UpstreamIngest`, `ForegroundCasCommit`, `DurableJobCustody`, `EntropyAndKeyGeneration`, `PayloadEncryptionAndSidecar`, `EscrowRaceRegistration`, `EscrowKeyCustody`, `SeedingAndSelfGrant`, `DependencyClosureBootstrap`, spellings matching snake-case variant names, wire codes `1_u8..=10_u8`) identifying the exact failed First Finder capability for `XA-04` diagnostics across `FF-01` through `FF-09` and `CR-05`.
//!   - `FirstFinderRecoveryAction` (`FirstFinderRecoveryActionAdmissionReturn`; `RetryWithFreshInputs`, `ReconcileUnderExistingKey`, `WaitForActiveLeaseOrInspectStore`, `InspectSettledOutcomeRecord`, `ZeroizeLoserAndResolveCanonicalWinner`, `RestoreCustodyOrVerifyAuthorizedGrant`, `VerifyUpstreamAndRetryIngest`, `CorrectPlanOrFormDeclaration`, `DoNotReclaimConsumedOutput`, spellings matching snake-case variant names, wire codes `1_u8..=9_u8`):
//!     - Exposes `const fn guidance_message(self) -> &'static str` mapping each variant via exhaustive `match` to a non-empty, secret-free safe recovery instruction naming zero insecure bypasses (`XA-04`).
//! - Closed slot-form sum `FirstFinderStageSlotForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Input(FirstFinderStageInputForm)`, `Output(FirstFinderStageOutputForm)` over [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`]):
//!   - Exposes `const fn slot_kind(self) -> FirstFinderDeclaredSlotKind` mapping each input arm (`ForegroundIngest`, `DeploymentBootstrap`, `EscrowKemAndDelivery`, `RegistrationAndSeeding`) to its matching `FirstFinderDeclaredSlotKind` and `Output(_)` to `FirstFinderDeclaredSlotKind::EmittedOutput`, plus receipt comparison `fn compare_receipt_form(self, actual_form: FirstFinderStageSlotForm) -> FirstFinderSlotFormComparison` returning closed sum `FirstFinderSlotFormComparison` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Matched(FirstFinderStageSlotForm)`, `Mismatched(FirstFinderReceiptFormMismatch)`).
//! - Validated mismatch value objects making vacuous or misaligned refusal states unrepresentable by construction:
//!   - `FirstFinderReceiptFormMismatch` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private validated `expected_form: FirstFinderStageSlotForm` and `actual_form: FirstFinderStageSlotForm` with `expected_form != actual_form`, `FirstFinderReceiptFormMismatchConstructorParams`, `FirstFinderReceiptFormMismatchReturn = Result<FirstFinderReceiptFormMismatch, FirstFinderStageErrorValidationError>`):
//!     constructed via boundary `FirstFinderReceiptFormMismatch::try_new` or infallibly via `FirstFinderStageSlotForm::compare_receipt_form`, exposing `const fn slot_kind(self) -> FirstFinderDeclaredSlotKind` (delegating to `self.expected_form.slot_kind()` so declaration-metadata slots and misaligned slot kinds are unrepresentable), `const fn expected_form(self) -> FirstFinderStageSlotForm`, and `const fn actual_form(self) -> FirstFinderStageSlotForm`.
//!   - `FirstFinderKeyPayloadMismatch` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private validated `idempotency_key: ExecutionStageIdempotencyKey`, `expected_fingerprint: InputFingerprint`, `actual_fingerprint: InputFingerprint` with `expected_fingerprint != actual_fingerprint`, `FirstFinderKeyPayloadMismatchConstructorParams`, `FirstFinderKeyPayloadMismatchReturn = Result<FirstFinderKeyPayloadMismatch, FirstFinderStageErrorValidationError>`):
//!     constructed via boundary `FirstFinderKeyPayloadMismatch::try_new` or infallibly via `FirstFinderKeyPayloadMismatch::compare_fingerprints(params: FirstFinderKeyPayloadComparisonParams) -> FirstFinderKeyPayloadComparison` returning closed sum `FirstFinderKeyPayloadComparison` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Matched { idempotency_key: ExecutionStageIdempotencyKey, fingerprint: InputFingerprint }`, `Mismatched(FirstFinderKeyPayloadMismatch)`), exposing `const fn idempotency_key(&self) -> &ExecutionStageIdempotencyKey`, `const fn expected_fingerprint(&self) -> &InputFingerprint`, and `const fn actual_fingerprint(&self) -> &InputFingerprint`.
//! - Closed family-level refusal detail `FirstFinderStageRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, holding zero concrete variants, zero stored error objects, zero error codes, and zero raw secret bytes; boxing multi-field mismatch structs via uniquely owned `Box` with zero `Arc`/`Rc` so variants stay below `clippy::large_enum_variant` stack inflation) over [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`]:
//!   - `ReceiptFormRefusal(Box<FirstFinderReceiptFormMismatch>)` — pre-decode receipt form mismatch naming the validated expected vs actual closed form descriptors and derived declared slot kind.
//!   - `UnselectedIdentifier { identifier: FirstFinderStageIdentifier }` — invocation targeting a member identifier absent from the admitted `BTreeMap` call dependencies.
//!   - `ReplayedFailure { outcome: ObservedSettlementOutcome }` — retry of an already-settled failure carrying the lease-fenced data-only settlement observation from [`boundary_wrappers::idempotency_primitives`] without reconstructing any member error.
//!   - `LiveLeaseConflict { idempotency_key: ExecutionStageIdempotencyKey, active_fencing_token: FencingToken }` — pre-effect store conflict against a live fencing-token lease held by an active execution (`FF-03`, `FF-07`).
//!   - `KeyPayloadMismatch(Box<FirstFinderKeyPayloadMismatch>)` — reuse of an idempotency key with a differing secret-safe `KMAC256` input fingerprint (`FF-03`, `FF-07`).
//!   - `AlreadyClaimedSingleUseOutput { idempotency_key: ExecutionStageIdempotencyKey, output_slot_index: u16 }` — duplicate claim against a settled single-use output slot already delivered by move once (`FF-03`, `FF-07`).
//!   - Exposes `const fn kind(&self) -> FirstFinderRefusalDetailKind`, `const fn admits_disposition(&self, disposition: FirstFinderStageDisposition) -> bool` (`ValueRefusal` solely for `ReceiptFormRefusal`, `UnselectedIdentifier`, and `KeyPayloadMismatch`; `PreEffectFailure` solely for `LiveLeaseConflict`; `ValueRefusal` or `SettledPostEffectFailure` for `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`), and `const fn forbids_unconsumed_inputs(&self) -> bool` (`true` for `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`, `false` otherwise).
//!   - Narrowed refusal-detail subsets (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`), each exposing total infallible widening `fn into_refusal_detail(self) -> FirstFinderStageRefusalDetail`:
//!     - `FirstFinderValueRefusalDetail` (`ReceiptFormRefusal(Box<FirstFinderReceiptFormMismatch>)`, `UnselectedIdentifier { identifier: FirstFinderStageIdentifier }`, `KeyPayloadMismatch(Box<FirstFinderKeyPayloadMismatch>)`) for `ValueRefusal` details permitting pre-effect single-use input recovery.
//!     - `FirstFinderSettledRefusalDetail` (`ReplayedFailure { outcome: ObservedSettlementOutcome }`, `AlreadyClaimedSingleUseOutput { idempotency_key: ExecutionStageIdempotencyKey, output_slot_index: u16 }`) for settled refusals forbidding single-use input recovery.
//! - Uniquely owned opaque member source alias `FirstFinderStageMemberSource = Box<dyn std::error::Error + Send + Sync + 'static>` (never reference-shared via `Arc` or `Rc`) and closed family-level cause `FirstFinderStageErrorCause` (`Send + Sync + 'static`, omitting `Clone` and `Copy`, implementing `Debug`, `PartialEq`, and `Eq` where `RefusalDetail` arms compare by value equality and `MemberSource` arms compare by arm presence alone so opaque source recovery stays strictly behind typed downcasting):
//!   - `MemberSource(FirstFinderStageMemberSource)` — concrete or adapter member error carried unchanged for reference downcasting exclusively by code naming that member error.
//!   - `RefusalDetail(FirstFinderStageRefusalDetail)` — family-level refusal detail where no live member error exists.
//! - Move-only bounded and non-empty recovered single-use collection wrappers (`Send + Sync + 'static`, omitting `Clone` and `Copy`, never reference-shared via `Arc` or `Rc`, private validated `Vec<T>` preserving caller submission order where repeated form descriptors may appear across distinct piece groups or sequential escrow actions, form-descriptor-only `std::fmt::Debug` and `Display` rendering zero raw secret bytes, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`; all `BoundedRecovered*ConstructorParams`, `NonEmptyRecovered*ConstructorParams`, `SingleRecovered*Params`, and `BoundedRecovered*Narrowing` types likewise implement secret-free form-descriptor-only `std::fmt::Debug` so test assertions and diagnostics never expose raw secret bytes):
//!   - `BoundedRecoveredPieceGroupKeys` (`0..=MAX_RECOVERED_PIECE_GROUP_KEYS` over `SingleUsePieceGroupKeyProduct` from [`protocol_products::capsule_and_key_forms`], `BoundedRecoveredPieceGroupKeysConstructorParams { pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct> }`, `BoundedRecoveredPieceGroupKeysReturn = Result<BoundedRecoveredPieceGroupKeys, FirstFinderStageErrorValidationError>`):
//!     exposes boundary `try_new`, infallible `empty() -> Self`, consuming narrowing `into_non_empty(self) -> BoundedRecoveredPieceGroupKeysNarrowing` (`Vacant`, `Populated(NonEmptyRecoveredPieceGroupKeys)`), `len(&self) -> usize`, `is_empty(&self) -> bool`, `as_slice(&self) -> &[SingleUsePieceGroupKeyProduct]`, and `into_vec(self) -> Vec<SingleUsePieceGroupKeyProduct>`.
//!   - `NonEmptyRecoveredPieceGroupKeys` (`1..=MAX_RECOVERED_PIECE_GROUP_KEYS`, `NonEmptyRecoveredPieceGroupKeysConstructorParams { pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct> }`, `NonEmptyRecoveredPieceGroupKeysReturn = Result<NonEmptyRecoveredPieceGroupKeys, FirstFinderStageErrorValidationError>`, `SingleRecoveredPieceGroupKeyParams { pub piece_group_key: SingleUsePieceGroupKeyProduct }`):
//!     exposes boundary `try_new`, infallible `from_single(params: SingleRecoveredPieceGroupKeyParams) -> Self`, total infallible widening `into_bounded(self) -> BoundedRecoveredPieceGroupKeys`, `len(&self) -> usize`, `const fn is_empty(&self) -> bool` (always `false`, satisfying `clippy::len_without_is_empty` without lint suppression), `as_slice(&self) -> &[SingleUsePieceGroupKeyProduct]`, and `into_vec(self) -> Vec<SingleUsePieceGroupKeyProduct>`.
//!   - `BoundedRecoveredEncapsulatedKeys` (`0..=MAX_RECOVERED_ENCAPSULATED_KEYS` over `SingleUseEncapsulatedKeyProduct` from [`protocol_products::capsule_and_key_forms`], `BoundedRecoveredEncapsulatedKeysConstructorParams { pub encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct> }`, `BoundedRecoveredEncapsulatedKeysReturn = Result<BoundedRecoveredEncapsulatedKeys, FirstFinderStageErrorValidationError>`) and `NonEmptyRecoveredEncapsulatedKeys` (`1..=MAX_RECOVERED_ENCAPSULATED_KEYS`, `NonEmptyRecoveredEncapsulatedKeysConstructorParams { pub encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct> }`, `NonEmptyRecoveredEncapsulatedKeysReturn = Result<NonEmptyRecoveredEncapsulatedKeys, FirstFinderStageErrorValidationError>`, `SingleRecoveredEncapsulatedKeyParams { pub encapsulated_key: SingleUseEncapsulatedKeyProduct }`):
//!     expose the same `BoundedRecovered*` and `NonEmptyRecovered*` producers, consuming narrowing `BoundedRecoveredEncapsulatedKeysNarrowing` (`Vacant`, `Populated(NonEmptyRecoveredEncapsulatedKeys)`), widening `into_bounded`, and accessors (including `const fn is_empty(&self) -> bool` returning `false` on `NonEmptyRecoveredEncapsulatedKeys` alongside `len(&self) -> usize`, satisfying `clippy::len_without_is_empty` without lint suppression).
//!   - `BoundedRecoveredSignedIntents` (`0..=MAX_RECOVERED_SIGNED_INTENTS` over `SignedIntentProduct` from [`protocol_products::intent_and_voucher_forms`], `BoundedRecoveredSignedIntentsConstructorParams { pub signed_intents: Vec<SignedIntentProduct> }`, `BoundedRecoveredSignedIntentsReturn = Result<BoundedRecoveredSignedIntents, FirstFinderStageErrorValidationError>`) and `NonEmptyRecoveredSignedIntents` (`1..=MAX_RECOVERED_SIGNED_INTENTS`, `NonEmptyRecoveredSignedIntentsConstructorParams { pub signed_intents: Vec<SignedIntentProduct> }`, `NonEmptyRecoveredSignedIntentsReturn = Result<NonEmptyRecoveredSignedIntents, FirstFinderStageErrorValidationError>`, `SingleRecoveredSignedIntentParams { pub signed_intent: SignedIntentProduct }`):
//!     expose the same `BoundedRecovered*` and `NonEmptyRecovered*` producers, consuming narrowing `BoundedRecoveredSignedIntentsNarrowing` (`Vacant`, `Populated(NonEmptyRecoveredSignedIntents)`), widening `into_bounded`, and accessors (including `const fn is_empty(&self) -> bool` returning `false` on `NonEmptyRecoveredSignedIntents` alongside `len(&self) -> usize`, satisfying `clippy::len_without_is_empty` without lint suppression).
//! - Move-only pre-effect single-use recovery bundle `FirstFinderStageUnconsumedInputs` (`Send + Sync + 'static`, omitting `Clone` and `Copy`, never reference-shared via `Arc` or `Rc`, private validated inner state held behind a uniquely owned `Box` so `Option<FirstFinderStageUnconsumedInputs>` stays pointer-sized, `FirstFinderStageUnconsumedInputsConstructorParams`, `FirstFinderStageUnconsumedInputsReturn = Result<FirstFinderStageUnconsumedInputs, FirstFinderStageErrorValidationError>`, destructured via `into_parts(self) -> FirstFinderStageUnconsumedInputsParts` rather than a tuple) over [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`]:
//!   - Carries at least one unconsumed move-only single-use input unchanged by move across the eight First Finder single-use slots — preserving even inputs whose form or scope triggered `ReceiptFormRefusal` so pre-effect move recovery never drops caller-owned single-use wrappers:
//!     - `deployment_id_allocation: Option<SingleUseDeploymentId>` (narrowest single-use deployment-ID product from [`protocol_products::deployment_identity`], `FF-04`) and `payload_cipher_iv: Option<SingleUseWrapper>` (from [`boundary_wrappers::single_use_wrapper`], `FF-04`, `CR-05`).
//!     - `issuance_secret: Option<IssuanceSecretProduct>` (`FF-04`, `FF-06`, `CR-05`), `mint_reissue_witness: Option<ReissueWitnessProduct>` (`FF-07`), and `self_grant_wrap_coins: Option<WrapCoinsProduct>` (`FF-07`, `CR-05`).
//!     - `piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>` (bounded to `0..=MAX_RECOVERED_PIECE_GROUP_KEYS`, preserving caller piece-group submission order; repeated form descriptors may appear across distinct piece groups, `FF-04`, `CR-05`), `encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>` (bounded to `0..=MAX_RECOVERED_ENCAPSULATED_KEYS`, preserving caller submission order; repeated form descriptors may appear across distinct piece groups, `FF-04`, `CR-05`), and `signed_intents: Vec<SignedIntentProduct>` (bounded to `0..=MAX_RECOVERED_SIGNED_INTENTS`, preserving caller intent submission order; repeated form descriptors may appear across sequential escrow actions, `FF-05`, `FF-07`).
//!   - Producers: boundary `FirstFinderStageUnconsumedInputs::try_new(params: FirstFinderStageUnconsumedInputsConstructorParams) -> FirstFinderStageUnconsumedInputsReturn` (validating non-emptiness and collection ceilings and delegating to `from_validated`), and infallible `FirstFinderStageUnconsumedInputs::from_validated(params: FirstFinderValidatedUnconsumedInputsParams) -> FirstFinderStageUnconsumedInputs`.
//!     Closed sum `FirstFinderValidatedUnconsumedInputsParams` (implementing secret-free form-descriptor-only `std::fmt::Debug` alongside `FirstFinderStageUnconsumedInputsConstructorParams` and `FirstFinderStageUnconsumedInputsParts` so test assertions and diagnostics never expose raw secret bytes) fixes the first present slot in canonical slot order so empty and oversized bundles are unrepresentable, boxing the five leading single-use arms via uniquely owned `Box` (zero `Arc`/`Rc`) to prevent `clippy::large_enum_variant` stack inflation:
//!     - Boxed single-use arms: `DeploymentIdAllocation(Box<DeploymentIdAllocationUnconsumedInputs>)`, `PayloadCipherIv(Box<PayloadCipherIvUnconsumedInputs>)`, `IssuanceSecret(Box<IssuanceSecretUnconsumedInputs>)`, `MintReissueWitness(Box<MintReissueWitnessUnconsumedInputs>)`, and `SelfGrantWrapCoins(Box<SelfGrantWrapCoinsUnconsumedInputs>)` (each move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq`/`Eq` struct holding its required leading single-use product plus only subsequent `Option` and `BoundedRecovered*` slots).
//!     - Collection arms: `PieceGroupKeys { piece_group_keys: NonEmptyRecoveredPieceGroupKeys, encapsulated_keys: BoundedRecoveredEncapsulatedKeys, signed_intents: BoundedRecoveredSignedIntents }`, `EncapsulatedKeys { encapsulated_keys: NonEmptyRecoveredEncapsulatedKeys, signed_intents: BoundedRecoveredSignedIntents }`, and `SignedIntents { signed_intents: NonEmptyRecoveredSignedIntents }`.
//!   - Inspection and extraction: non-consuming secret-free `summary(&self) -> FirstFinderStageUnconsumedInputsSummary` (`Clone`, `Debug`, `PartialEq`, `Eq`, carrying `Option<DeploymentIdFormDescriptor>`, `Option<SingleUseFormDescriptor>`, `Option<IssuanceSecretFormDescriptor>`, `Option<ReissueWitnessFormDescriptor>`, `Option<WrapCoinsFormDescriptor>`, and caller-ordered `Vec<*FormDescriptor>` metadata of every held input plus `total_count(&self) -> usize` computed via `usize::saturating_add`), `total_count(&self) -> usize` (computed via `usize::saturating_add`, exact across `1..=MAX_RECOVERED_TOTAL_SINGLE_USE_INPUTS`), and consuming move-out `into_parts(self) -> FirstFinderStageUnconsumedInputsParts`.
//!   - Formatting and test equality: secret-free form-descriptor-only `std::fmt::Debug` and `Display` on `FirstFinderStageUnconsumedInputs` (plus secret-free form-descriptor-only `std::fmt::Debug` on `FirstFinderStageUnconsumedInputsParts`, `FirstFinderStageUnconsumedInputsConstructorParams`, and `FirstFinderValidatedUnconsumedInputsParams`) rendering zero raw secret bytes so test assertions and diagnostics never expose raw secret bytes, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` over all moved single-use wrappers via test-only constant-time equality.
//! - Uniquely owned thread-safe family error `FirstFinderStageError` (`Send + Sync + 'static`, omitting `Clone` and `Copy`, never reference-shared via `Arc` or `Rc`, private validated inner state held behind a uniquely owned `Box` keeping `Result<_, FirstFinderStageError>` pointer-sized without `clippy::result_large_err`, `FirstFinderStageErrorConstructorParams { pub disposition: FirstFinderStageDisposition, pub phase: FirstFinderBootstrapPhase, pub failed_capability: FirstFinderFailedCapability, pub recovery_action: FirstFinderRecoveryAction, pub cause: FirstFinderStageErrorCause, pub unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs> }`, `FirstFinderStageErrorReturn = Result<FirstFinderStageError, FirstFinderStageErrorValidationError>`):
//!   - Infallible production constructor: `FirstFinderStageError::from_validated(params: FirstFinderValidatedErrorParams) -> FirstFinderStageError` over `FirstFinderValidatedErrorParams { pub phase: FirstFinderBootstrapPhase, pub failed_capability: FirstFinderFailedCapability, pub recovery_action: FirstFinderRecoveryAction, pub payload: FirstFinderValidatedErrorPayload }`, executing an exhaustive mapping with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!     Closed sum `FirstFinderValidatedErrorPayload` enumerates `PreEffectMemberSource { disposition: FirstFinderPreEffectDisposition, source: FirstFinderStageMemberSource, unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs> }`, `PostEffectMemberSource { disposition: FirstFinderPostEffectDisposition, source: FirstFinderStageMemberSource }`, `ValueRefusalDetail { detail: FirstFinderValueRefusalDetail, unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs> }`, `LiveLeaseConflict { idempotency_key: ExecutionStageIdempotencyKey, active_fencing_token: FencingToken, unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs> }`, and `SettledRefusalDetail { disposition: FirstFinderSettledRefusalDisposition, detail: FirstFinderSettledRefusalDetail }`.
//!   - Boundary constructor: `FirstFinderStageError::try_new(params: FirstFinderStageErrorConstructorParams) -> FirstFinderStageErrorReturn`, validating raw disposition, cause, and recovery combinations and delegating to `from_validated`.
//!     `FirstFinderValidatedErrorPayload`, `FirstFinderValidatedErrorParams`, and `FirstFinderStageErrorConstructorParams` each implement secret-free form-descriptor-only `std::fmt::Debug` (rendering `unconsumed_inputs_summary` and member-source display without raw secret bytes) so test assertions and diagnostics never expose raw secret bytes.
//!   - Exposes `fn disposition(&self) -> FirstFinderStageDisposition`, `fn phase(&self) -> FirstFinderBootstrapPhase`, `fn failed_capability(&self) -> FirstFinderFailedCapability`, `fn recovery_action(&self) -> FirstFinderRecoveryAction`, `fn cause_kind(&self) -> FirstFinderStageCauseKind`, `fn refusal_detail(&self) -> Option<&FirstFinderStageRefusalDetail>`, `fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `fn downcast_member_source_ref<E: std::error::Error + Send + Sync + 'static>(&self) -> Option<&E>`, `fn has_unconsumed_inputs(&self) -> bool`, `fn unconsumed_inputs_summary(&self) -> Option<FirstFinderStageUnconsumedInputsSummary>`, and consuming by-value move extractor `fn into_unconsumed_inputs(self) -> Option<FirstFinderStageUnconsumedInputs>`.
//!   - Implements `PartialEq` and `Eq` over `disposition`, `phase`, `failed_capability`, `recovery_action`, `cause` (`RefusalDetail` exact equality, `MemberSource` arm-presence equality excluding opaque internals), and `unconsumed_inputs_summary` (form-descriptor equality without reading secret bytes); `std::error::Error::source` returning `Some(member_source.as_ref())` on `MemberSource` and `None` on `RefusalDetail`; and secret-free `Debug` and `Display` naming disposition, bootstrap phase, failed capability, safe recovery action and guidance (`XA-04`), refusal detail or member source display, and form-descriptor-only unconsumed-input metadata with zero raw secret bytes and zero insecure bypasses.
//! - Uniquely owned secret-free thread-safe constructor validation error `FirstFinderStageErrorValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, with zero shared variant prefix or suffix):
//!   - Identifier admission variants: `UnknownIdentifierName { domain: FirstFinderStageErrorDomain, unrecognized_name: String }` and `UnknownWireCode { domain: FirstFinderStageErrorDomain, wire_code: u8 }`.
//!   - Unconsumed-inputs and bounded-collection validation variants: `EmptyUnconsumedInputsBundle`, `EmptyRecoveredPieceGroupKeys`, `EmptyRecoveredEncapsulatedKeys`, `EmptyRecoveredSignedIntents`, `RecoveredPieceGroupKeyCountExceedsMaximum { actual_count: usize, max_count: usize }`, `RecoveredEncapsulatedKeyCountExceedsMaximum { actual_count: usize, max_count: usize }`, and `RecoveredSignedIntentCountExceedsMaximum { actual_count: usize, max_count: usize }`.
//!   - Refusal-mismatch and family-error construction variants (boxing large slot-form and key payloads via uniquely owned `Box` so `Result<_, FirstFinderStageErrorValidationError>` stays well below `clippy::result_large_err`): `IncompatibleRefusalDetailDisposition { disposition: FirstFinderStageDisposition, detail_kind: FirstFinderRefusalDetailKind }`, `IdenticalReceiptFormExpectedAndActual { slot_kind: FirstFinderDeclaredSlotKind, form: Box<FirstFinderStageSlotForm> }`, `IdenticalKeyPayloadMismatchFingerprints { idempotency_key: Box<ExecutionStageIdempotencyKey> }`, `UnconsumedInputsDisallowedForDisposition { disposition: FirstFinderStageDisposition }`, and `UnconsumedInputsDisallowedForRefusalDetail { detail_kind: FirstFinderRefusalDetailKind }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders:
//!     - Mismatch and recovered-collection builders: `FirstFinderReceiptFormMismatchConstructorParams`, `FirstFinderReceiptFormMismatch`, `FirstFinderKeyPayloadComparisonParams`, `FirstFinderKeyPayloadMismatchConstructorParams`, `FirstFinderKeyPayloadMismatch`, `BoundedRecoveredPieceGroupKeysConstructorParams`, `NonEmptyRecoveredPieceGroupKeysConstructorParams`, `SingleRecoveredPieceGroupKeyParams`, `BoundedRecoveredPieceGroupKeys`, `NonEmptyRecoveredPieceGroupKeys`, `BoundedRecoveredEncapsulatedKeysConstructorParams`, `NonEmptyRecoveredEncapsulatedKeysConstructorParams`, `SingleRecoveredEncapsulatedKeyParams`, `BoundedRecoveredEncapsulatedKeys`, `NonEmptyRecoveredEncapsulatedKeys`, `BoundedRecoveredSignedIntentsConstructorParams`, `NonEmptyRecoveredSignedIntentsConstructorParams`, `SingleRecoveredSignedIntentParams`, `BoundedRecoveredSignedIntents`, and `NonEmptyRecoveredSignedIntents`.
//!     - Recovery-bundle and family-error builders: `DeploymentIdAllocationUnconsumedInputs`, `PayloadCipherIvUnconsumedInputs`, `IssuanceSecretUnconsumedInputs`, `MintReissueWitnessUnconsumedInputs`, `SelfGrantWrapCoinsUnconsumedInputs`, `FirstFinderStageUnconsumedInputsConstructorParams`, `FirstFinderStageUnconsumedInputs`, `FirstFinderStageUnconsumedInputsParts`, `FirstFinderStageUnconsumedInputsSummary`, `FirstFinderValidatedErrorParams`, `FirstFinderStageErrorConstructorParams`, and `FirstFinderStageError` (defaulting to a valid `FirstFinderStageRefusalDetail` with overridable `cause` so callers can supply any concrete `FirstFinderStageErrorCause::MemberSource`).
//!   - Zero enum builders on closed sums (`FirstFinderStageSlotForm`, `FirstFinderStageDispositionNarrowing`, `FirstFinderSlotFormComparison`, `FirstFinderKeyPayloadComparison`, `FirstFinderStageRefusalDetail`, `FirstFinderValueRefusalDetail`, `FirstFinderSettledRefusalDetail`, `FirstFinderStageErrorCause`, `FirstFinderValidatedErrorPayload`, `BoundedRecoveredPieceGroupKeysNarrowing`, `BoundedRecoveredEncapsulatedKeysNarrowing`, `BoundedRecoveredSignedIntentsNarrowing`, `FirstFinderValidatedUnconsumedInputsParams`) and zero `port_substitute`.
//!
//! Branches (canonical `Ord` and `ALL` ordering across owned closed-set identifiers, narrowed disposition subsets, and slot-form/mismatch sums):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across `FirstFinderStageErrorDomain`, `FirstFinderStageDisposition`, `FirstFinderPreEffectDisposition`, `FirstFinderPostEffectDisposition`, `FirstFinderSettledRefusalDisposition`, `FirstFinderStageCauseKind`, `FirstFinderRefusalDetailKind`, `FirstFinderFailedCapability`, and `FirstFinderRecoveryAction`, plus `FirstFinderStageDispositionNarrowing`, `FirstFinderStageSlotForm`, `FirstFinderSlotFormComparison`, `FirstFinderReceiptFormMismatch`, `FirstFinderKeyPayloadComparison`, and `FirstFinderKeyPayloadMismatch`, are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` order (matching ascending `wire_code` `1_u8..=N_u8` on wire-coded identifiers and widened `FirstFinderStageDisposition` order on narrowed disposition subsets) and orders parameterized sums and mismatch structs by variant then fields in declared order.
//!   Dependency: `Ord::cmp`, each wire-coded identifier's `wire_code`, and each narrowed disposition subset's `into_disposition`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending wire codes and deterministic sum/mismatch ordering.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` across owned closed identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned identifier enum is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique identifier variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(FirstFinderStageErrorValidationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` across owned closed identifiers):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned identifier enum is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved against zero-initialized memory).
//!   Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary wire-code check fails closed on unrecognized `u8` code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(FirstFinderStageErrorValidationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`FirstFinderStageDisposition::permits_unconsumed_input_recovery`, `indicates_effect_in_flight_or_settled`, `into_narrowing`, and disposition-subset `into_disposition` / `name`):
//! - `BRANCH-DISPOSITION-PRE-EFFECT-RECOVERABLE`: Condition: `self` equals `FirstFinderStageDisposition::ValueRefusal` or `FirstFinderStageDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` classifies refusals and failures occurring prior to durable in-flight store custody as permitting move recovery of unconsumed single-use inputs, carrying zero in-flight or settled side effect, and narrowing into `FirstFinderStageDispositionNarrowing::PreEffectRecoverable`.
//!   Dependency: none.
//!   Outcome: returns `permits_unconsumed_input_recovery() == true`, `indicates_effect_in_flight_or_settled() == false`, and `PreEffectRecoverable(narrowed)` whose `into_disposition()` reproduces `self`.
//! - `BRANCH-DISPOSITION-POST-EFFECT-OR-IN-FLIGHT`: Condition: `self` equals `FirstFinderStageDisposition::SettledPostEffectFailure` or `FirstFinderStageDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` classifies settled post-effect and ambiguous in-flight failures as forbidding unconsumed single-use input recovery, marking effect custody in flight or settled, and narrowing into `FirstFinderStageDispositionNarrowing::InFlightOrSettled`.
//!   Dependency: none.
//!   Outcome: returns `permits_unconsumed_input_recovery() == false`, `indicates_effect_in_flight_or_settled() == true`, and `InFlightOrSettled(narrowed)` whose `into_disposition()` reproduces `self`.
//! - `BRANCH-DISPOSITION-SUBSET-WIDENING-AND-SPELLING`: Condition: any closed variant of `FirstFinderPreEffectDisposition`, `FirstFinderPostEffectDisposition`, or `FirstFinderSettledRefusalDisposition` is queried via `name(self)` or widened via `into_disposition(self)`.
//!   Decision: exhaustive `match` maps each narrowed variant infallibly onto its canonical `FirstFinderStageDisposition` variant and matching static snake-case spelling.
//!   Dependency: `FirstFinderStageDisposition::name`.
//!   Outcome: returns the exact widened `FirstFinderStageDisposition` and matching canonical `&'static str` spelling.
//!
//! Branches (`FirstFinderRecoveryAction::guidance_message`):
//! - `BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE`: Condition: any closed `FirstFinderRecoveryAction` variant is queried via `guidance_message(self)`.
//!   Decision: exhaustive `match` returns the variant's deterministic non-empty, secret-free safe recovery instruction naming zero insecure bypasses (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns the variant's static safe recovery guidance `&'static str`.
//!
//! Branches (`FirstFinderStageSlotForm::slot_kind` and `compare_receipt_form`, `FirstFinderReceiptFormMismatch::try_new`, and `FirstFinderKeyPayloadMismatch::try_new` / `compare_fingerprints`):
//! - `BRANCH-SLOT-FORM-INPUT-KIND`: Condition: `self` is `FirstFinderStageSlotForm::Input(input_form)`.
//!   Decision: exhaustive `match` over `FirstFinderStageInputForm` from [`crate::declaration`] maps `ForegroundIngest`, `DeploymentBootstrap`, `EscrowKemAndDelivery`, and `RegistrationAndSeeding` to their matching `FirstFinderDeclaredSlotKind` variants.
//!   Dependency: none.
//!   Outcome: returns the matching input `FirstFinderDeclaredSlotKind`.
//! - `BRANCH-SLOT-FORM-OUTPUT-KIND`: Condition: `self` is `FirstFinderStageSlotForm::Output(_)`.
//!   Decision: exhaustive `match` maps every emitted output form descriptor to `FirstFinderDeclaredSlotKind::EmittedOutput`.
//!   Dependency: none.
//!   Outcome: returns `FirstFinderDeclaredSlotKind::EmittedOutput`.
//! - `BRANCH-RECEIPT-FORM-COMPARE-OR-TRY-NEW-IDENTICAL`: Condition: `expected_form == actual_form` in `FirstFinderStageSlotForm::compare_receipt_form` or `FirstFinderReceiptFormMismatch::try_new`.
//!   Decision: `compare_receipt_form` narrows equal forms to `FirstFinderSlotFormComparison::Matched(expected_form)` and boundary `try_new` refuses vacuous mismatches.
//!   Dependency: `FirstFinderStageSlotForm::eq` and `FirstFinderStageSlotForm::slot_kind`.
//!   Outcome: `compare_receipt_form` returns `FirstFinderSlotFormComparison::Matched(expected_form)` and `try_new` returns `Err(FirstFinderStageErrorValidationError::IdenticalReceiptFormExpectedAndActual { slot_kind: expected_form.slot_kind(), form: Box::new(expected_form) })`.
//! - `BRANCH-RECEIPT-FORM-COMPARE-OR-TRY-NEW-MISMATCHED`: Condition: `expected_form != actual_form` in `FirstFinderStageSlotForm::compare_receipt_form` or `FirstFinderReceiptFormMismatch::try_new`.
//!   Decision: constructs validated `FirstFinderReceiptFormMismatch` whose `slot_kind()` derives strictly from `expected_form.slot_kind()`.
//!   Dependency: `FirstFinderStageSlotForm::eq` and `FirstFinderStageSlotForm::slot_kind`.
//!   Outcome: `compare_receipt_form` returns `FirstFinderSlotFormComparison::Mismatched(mismatch)` and `try_new` returns `Ok(mismatch)`.
//! - `BRANCH-KEY-PAYLOAD-COMPARE-OR-TRY-NEW-IDENTICAL`: Condition: `expected_fingerprint == actual_fingerprint` in `FirstFinderKeyPayloadMismatch::compare_fingerprints` or `FirstFinderKeyPayloadMismatch::try_new`.
//!   Decision: `compare_fingerprints` narrows equal `KMAC256` fingerprints to `FirstFinderKeyPayloadComparison::Matched` and boundary `try_new` refuses vacuous mismatches.
//!   Dependency: `InputFingerprint::eq` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: `compare_fingerprints` returns `FirstFinderKeyPayloadComparison::Matched { idempotency_key, fingerprint: expected_fingerprint }` and `try_new` returns `Err(FirstFinderStageErrorValidationError::IdenticalKeyPayloadMismatchFingerprints { idempotency_key: Box::new(idempotency_key) })`.
//! - `BRANCH-KEY-PAYLOAD-COMPARE-OR-TRY-NEW-MISMATCHED`: Condition: `expected_fingerprint != actual_fingerprint` in `FirstFinderKeyPayloadMismatch::compare_fingerprints` or `FirstFinderKeyPayloadMismatch::try_new`.
//!   Decision: constructs validated `FirstFinderKeyPayloadMismatch` pairing the narrowed `ExecutionStageIdempotencyKey` with the distinct expected and actual `InputFingerprint` values.
//!   Dependency: `InputFingerprint::eq` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: `compare_fingerprints` returns `FirstFinderKeyPayloadComparison::Mismatched(mismatch)` and `try_new` returns `Ok(mismatch)`.
//!
//! Branches (`FirstFinderStageRefusalDetail::kind`, `admits_disposition`, `forbids_unconsumed_inputs`, and narrowed subset `into_refusal_detail`):
//! - `BRANCH-REFUSAL-DETAIL-PRE-EFFECT-VALUE-REFUSAL`: Condition: `self` is `ReceiptFormRefusal(_)`, `UnselectedIdentifier { .. }`, or `KeyPayloadMismatch(_)`.
//!   Decision: exhaustive `match` maps the variant to its matching `FirstFinderRefusalDetailKind`, admits solely `FirstFinderStageDisposition::ValueRefusal`, and permits unconsumed single-use input recovery; `FirstFinderValueRefusalDetail::into_refusal_detail` widens infallibly into these three variants.
//!   Dependency: none.
//!   Outcome: returns the matching `FirstFinderRefusalDetailKind`, `admits_disposition(ValueRefusal) == true` (and `false` for all other dispositions), `forbids_unconsumed_inputs() == false`, and the exact widened `FirstFinderStageRefusalDetail`.
//! - `BRANCH-REFUSAL-DETAIL-LIVE-LEASE-CONFLICT`: Condition: `self` is `FirstFinderStageRefusalDetail::LiveLeaseConflict { .. }`.
//!   Decision: exhaustive `match` maps the variant to `FirstFinderRefusalDetailKind::LiveLeaseConflict`, admits solely `FirstFinderStageDisposition::PreEffectFailure`, and permits unconsumed single-use input recovery on `Fresh` callers encountering a live lease conflict (`FF-03`, `FF-07`).
//!   Dependency: none.
//!   Outcome: returns `FirstFinderRefusalDetailKind::LiveLeaseConflict`, `admits_disposition(PreEffectFailure) == true` (and `false` for all other dispositions), and `forbids_unconsumed_inputs() == false`.
//! - `BRANCH-REFUSAL-DETAIL-SETTLED-REPLAY-OR-CLAIMED`: Condition: `self` is `ReplayedFailure { .. }` or `AlreadyClaimedSingleUseOutput { .. }`.
//!   Decision: exhaustive `match` maps the variant to its matching `FirstFinderRefusalDetailKind`, admits `FirstFinderStageDisposition::ValueRefusal` and `FirstFinderStageDisposition::SettledPostEffectFailure` (refusing `PreEffectFailure` and `AmbiguousInFlightFailure`), and strictly forbids unconsumed single-use inputs because no single-use wrapper remains after initial refusal or settlement; `FirstFinderSettledRefusalDetail::into_refusal_detail` widens infallibly into these two variants.
//!   Dependency: none.
//!   Outcome: returns the matching `FirstFinderRefusalDetailKind`, `admits_disposition` `true` solely on `ValueRefusal` and `SettledPostEffectFailure`, `forbids_unconsumed_inputs() == true`, and the exact widened `FirstFinderStageRefusalDetail`.
//!
//! Branches (`BoundedRecovered*` and `NonEmptyRecovered*` collection constructors, narrowings, and widenings):
//! - `BRANCH-RECOVERED-COLLECTION-EXCEEDS-MAXIMUM`: Condition: caller-supplied `Vec` length in `*ConstructorParams` exceeds `MAX_RECOVERED_PIECE_GROUP_KEYS`, `MAX_RECOVERED_ENCAPSULATED_KEYS`, or `MAX_RECOVERED_SIGNED_INTENTS` in `BoundedRecovered*::try_new` or `NonEmptyRecovered*::try_new`.
//!   Decision: enforces bounded pre-effect recovery heap ceilings while dropping and zeroizing rejected move-only wrappers in place.
//!   Dependency: `Drop` / `ZeroizeOnDrop` across [`protocol_products::capsule_and_key_forms`] and [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(RecoveredPieceGroupKeyCountExceedsMaximum | RecoveredEncapsulatedKeyCountExceedsMaximum | RecoveredSignedIntentCountExceedsMaximum)`.
//! - `BRANCH-NON-EMPTY-RECOVERED-COLLECTION-EMPTY-REFUSED`: Condition: `NonEmptyRecovered*::try_new` receives an empty `Vec` in `NonEmptyRecovered*ConstructorParams`.
//!   Decision: refuses an empty vector so every `NonEmptyRecovered*` proves at least one move-only single-use input.
//!   Dependency: none.
//!   Outcome: returns `Err(EmptyRecoveredPieceGroupKeys | EmptyRecoveredEncapsulatedKeys | EmptyRecoveredSignedIntents)`.
//! - `BRANCH-RECOVERED-COLLECTION-VALID-NARROWING-AND-WIDENING`: Condition: `BoundedRecovered*::try_new` / `empty` / `into_non_empty` or `NonEmptyRecovered*::try_new` / `from_single` / `into_bounded` runs on in-bound collections.
//!   Decision: preserves exact caller submission order, narrows empty bounded collections to `Vacant` and non-empty bounded collections to `Populated(non_empty)`, and widens non-empty collections back to bounded collections without re-checking.
//!   Dependency: none.
//!   Outcome: returns valid bounded/non-empty collection wrappers or exact `Vacant`/`Populated` narrowing arms.
//!
//! Branches (`FirstFinderStageUnconsumedInputs::try_new` and `from_validated`):
//! - `BRANCH-UNCONSUMED-INPUTS-EMPTY-BUNDLE`: Condition: all five optional slots are `None` and `piece_group_keys`, `encapsulated_keys`, and `signed_intents` are all empty in `try_new`.
//!   Decision: refuses an empty recovery bundle so `Option<FirstFinderStageUnconsumedInputs>::Some` always proves at least one recovered single-use input.
//!   Dependency: none.
//!   Outcome: returns `Err(FirstFinderStageErrorValidationError::EmptyUnconsumedInputsBundle)`.
//! - `BRANCH-UNCONSUMED-INPUTS-COUNT-EXCEEDS-MAXIMUM`: Condition: checked in canonical slot order (`piece_group_keys`, then `encapsulated_keys`, then `signed_intents`), `piece_group_keys.len() > MAX_RECOVERED_PIECE_GROUP_KEYS`, `encapsulated_keys.len() > MAX_RECOVERED_ENCAPSULATED_KEYS`, or `signed_intents.len() > MAX_RECOVERED_SIGNED_INTENTS` in `try_new`.
//!   Decision: enforces bounded pre-effect recovery heap ceilings in canonical slot order ahead of error construction while dropping and zeroizing rejected move-only wrappers in place.
//!   Dependency: `Drop` / `ZeroizeOnDrop` on rejected wrappers across [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(RecoveredPieceGroupKeyCountExceedsMaximum | RecoveredEncapsulatedKeyCountExceedsMaximum | RecoveredSignedIntentCountExceedsMaximum)` for the first overflowing slot in canonical order.
//! - `BRANCH-UNCONSUMED-INPUTS-VALID-AND-FROM-VALIDATED`: Condition: `try_new` validates at least one present single-use input with all collection lengths within their declared ceilings, or production code invokes infallible `from_validated(params: FirstFinderValidatedUnconsumedInputsParams)`.
//!   Decision: `try_new` delegates to `from_validated`, and `from_validated` exhaustively moves all unconsumed single-use inputs unchanged into private validated custody in exact caller submission order — preserving even inputs whose form or scope failed receipt validation — with zero runtime checks, cloning, or raw secret byte exposure.
//!   Dependency: none.
//!   Outcome: `try_new` returns `Ok(FirstFinderStageUnconsumedInputs)` and `from_validated` returns `FirstFinderStageUnconsumedInputs`.
//!
//! Branches (`FirstFinderStageUnconsumedInputs::summary`, `total_count`, `into_parts`, `Debug`, and `Display`):
//! - `BRANCH-UNCONSUMED-INPUTS-SUMMARY-AND-EXTRACT`: Condition: `FirstFinderStageUnconsumedInputs` is summarized via `summary(&self)` / `total_count(&self)`, `FirstFinderStageUnconsumedInputsSummary::total_count(&self)` is queried, `Debug` / `Display` formats the bundle, or `into_parts(self)` consumes it by move.
//!   Decision: `summary` projects every present slot solely onto its non-secret `*FormDescriptor` preserving caller submission sequence, `total_count` sums slot counts via `usize::saturating_add` (exact across `1..=MAX_RECOVERED_TOTAL_SINGLE_USE_INPUTS` with explicit saturating overflow behavior and zero panics), `Debug` and `Display` render `summary` alone with zero raw secret bytes, and `into_parts` moves all eight fields out into `FirstFinderStageUnconsumedInputsParts`.
//!   Dependency: each single-use product's `form_descriptor` accessor, `usize::saturating_add`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: yields secret-free form-descriptor summary/diagnostics and exact move-out ownership of all recovered single-use inputs.
//!
//! Branches (`FirstFinderStageError::from_validated` and `FirstFinderStageError::try_new`):
//! - `BRANCH-ERROR-FROM-VALIDATED-MEMBER-SOURCE`: Condition: `FirstFinderStageError::from_validated` receives `FirstFinderValidatedErrorPayload::PreEffectMemberSource` or `PostEffectMemberSource`.
//!   Decision: exhaustive `match` widens the narrowed disposition via `into_disposition()` and pairs it with `MemberSource(source)` and `unconsumed_inputs` (`None` on `PostEffectMemberSource`) with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!   Dependency: `FirstFinderPreEffectDisposition::into_disposition` and `FirstFinderPostEffectDisposition::into_disposition`.
//!   Outcome: infallibly returns `FirstFinderStageError`.
//! - `BRANCH-ERROR-FROM-VALIDATED-REFUSAL-DETAIL`: Condition: `FirstFinderStageError::from_validated` receives `FirstFinderValidatedErrorPayload::ValueRefusalDetail`, `LiveLeaseConflict`, or `SettledRefusalDetail`.
//!   Decision: exhaustive `match` pairs `ValueRefusal` with `detail.into_refusal_detail()` and optional `unconsumed_inputs`, `PreEffectFailure` with `LiveLeaseConflict` and optional `unconsumed_inputs`, or `disposition.into_disposition()` with `detail.into_refusal_detail()` and `None` `unconsumed_inputs`, with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!   Dependency: `FirstFinderValueRefusalDetail::into_refusal_detail`, `FirstFinderSettledRefusalDetail::into_refusal_detail`, and `FirstFinderSettledRefusalDisposition::into_disposition`.
//!   Outcome: infallibly returns `FirstFinderStageError`.
//! - `BRANCH-ERROR-TRY-NEW-DISPOSITION-DETAIL-MISMATCH`: Condition: checked ahead of unconsumed-input eligibility, `params.cause` is `FirstFinderStageErrorCause::RefusalDetail(detail)` and `!detail.admits_disposition(params.disposition)`.
//!   Decision: refuses inconsistent disposition and family-level refusal-detail pairings ahead of error construction while dropping and zeroizing any rejected move-only wrappers in place.
//!   Dependency: `FirstFinderStageRefusalDetail::admits_disposition` and `FirstFinderStageRefusalDetail::kind`.
//!   Outcome: returns `Err(FirstFinderStageErrorValidationError::IncompatibleRefusalDetailDisposition { disposition: params.disposition, detail_kind: detail.kind() })`.
//! - `BRANCH-ERROR-TRY-NEW-UNCONSUMED-INPUTS-DISALLOWED`: Condition: after disposition-detail compatibility passes, `params.unconsumed_inputs.is_some()` while either `!params.disposition.permits_unconsumed_input_recovery()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`, checked first) or `params.disposition.permits_unconsumed_input_recovery()` holds and `params.cause` is `RefusalDetail(detail)` with `detail.forbids_unconsumed_inputs()` (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`, checked second).
//!   Decision: enforces pre-effect single-use recovery exclusivity (checking disposition eligibility ahead of refusal-detail eligibility so `SettledPostEffectFailure` with `ReplayedFailure` deterministically reports `UnconsumedInputsDisallowedForDisposition`) so in-flight, settled, replayed-failure, and already-claimed-output errors never carry unconsumed single-use inputs.
//!   Dependency: `FirstFinderStageDisposition::permits_unconsumed_input_recovery` and `FirstFinderStageRefusalDetail::forbids_unconsumed_inputs`.
//!   Outcome: drops and zeroizes rejected wrappers and returns `Err(UnconsumedInputsDisallowedForDisposition)` when disposition forbids recovery, or `Err(UnconsumedInputsDisallowedForRefusalDetail)` when disposition permits recovery and `detail.forbids_unconsumed_inputs()` holds.
//! - `BRANCH-ERROR-TRY-NEW-VALID-REFUSAL-DETAIL`: Condition: `params.cause` is `FirstFinderStageErrorCause::RefusalDetail(detail)`, `detail.admits_disposition(params.disposition)` holds, and `params.unconsumed_inputs` satisfies both disposition and refusal-detail recovery eligibility.
//!   Decision: maps the validated refusal detail and disposition into `FirstFinderValidatedErrorParams` and delegates to `FirstFinderStageError::from_validated`.
//!   Dependency: `FirstFinderStageError::from_validated`.
//!   Outcome: returns `Ok(FirstFinderStageError)`.
//! - `BRANCH-ERROR-TRY-NEW-VALID-MEMBER-SOURCE`: Condition: `params.cause` is `FirstFinderStageErrorCause::MemberSource(source)` and `params.unconsumed_inputs` is `None` whenever `!params.disposition.permits_unconsumed_input_recovery()`.
//!   Decision: narrows `params.disposition` via `into_narrowing()`, builds `FirstFinderValidatedErrorParams` preserving the uniquely owned opaque `Send + Sync + 'static` member error unchanged, and delegates to `FirstFinderStageError::from_validated`.
//!   Dependency: `FirstFinderStageDisposition::into_narrowing` and `FirstFinderStageError::from_validated`.
//!   Outcome: returns `Ok(FirstFinderStageError)`.
//!
//! Branches (`FirstFinderStageError` opaque-source recovery, single-use extraction, equality, `Debug`, `Display`, and `Error::source`):
//! - `BRANCH-ERROR-OPAQUE-MEMBER-SOURCE-RECOVERY`: Condition: `cause_kind`, `refusal_detail`, `member_source`, `downcast_member_source_ref::<E>`, or `std::error::Error::source` is called on a `FirstFinderStageError` holding `MemberSource` vs `RefusalDetail`.
//!   Decision: exposes `FirstFinderStageCauseKind::MemberSource`, `Some(source)` from `member_source` and `Error::source`, and `source.downcast_ref::<E>()` solely when `cause` is `MemberSource`, returning `FirstFinderStageCauseKind::RefusalDetail`, `Some(detail)` from `refusal_detail`, and `None` from `member_source`, `downcast_member_source_ref`, and `Error::source` when `cause` is `RefusalDetail`.
//!   Dependency: `std::error::Error::downcast_ref`.
//!   Outcome: preserves concrete/adapter member errors unchanged for typed reference downcasting without leaking concrete variants into `first-finder-stage-port`.
//! - `BRANCH-ERROR-SINGLE-USE-MOVE-EXTRACTION`: Condition: `has_unconsumed_inputs`, `unconsumed_inputs_summary`, or consuming `into_unconsumed_inputs(self)` is called on a `FirstFinderStageError` with `Some(inputs)` vs `None`.
//!   Decision: reports presence and secret-free form-descriptor summary non-destructively and transfers full move-only ownership of `FirstFinderStageUnconsumedInputs` out of the error on `into_unconsumed_inputs(self)`.
//!   Dependency: `FirstFinderStageUnconsumedInputs::summary`.
//!   Outcome: returns `Some(FirstFinderStageUnconsumedInputs)` by move when recovered inputs were carried on `ValueRefusal` or `PreEffectFailure` and `None` otherwise.
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `FirstFinderStageError` values are compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, `phase`, `failed_capability`, `recovery_action`, `cause` (`RefusalDetail` by exact value equality, `MemberSource` by arm-presence equality excluding opaque member internals), and `unconsumed_inputs_summary()` (form-descriptor equality without reading secret bytes).
//!   Dependency: `FirstFinderStageRefusalDetail::eq` and `FirstFinderStageUnconsumedInputs::summary`.
//!   Outcome: returns `true` iff all non-opaque outer error fields and recovered single-use form summaries match.
//! - `BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE`: Condition: `FirstFinderStageError` is formatted via `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: emits disposition (`disposition.name()`), bootstrap phase (`phase.name()`), failed capability (`failed_capability.name()`), safe recovery action (`recovery_action.name()` and `recovery_action.guidance_message()`), refusal detail or opaque member-source formatting, and form-descriptor-only `unconsumed_inputs_summary` without reading or formatting raw secret bytes or suggesting insecure bypasses (`XA-04`).
//!   Dependency: each closed identifier's `name()`, `FirstFinderRecoveryAction::guidance_message`, `FirstFinderStageUnconsumedInputs::summary`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free actionable diagnostic string and returns `std::fmt::Result`.
//!
//! Branches (`FirstFinderStageErrorValidationError::fmt` for `std::fmt::Display`):
//! - `BRANCH-VALIDATION-ERROR-DISPLAY-SECRET-FREE`: Condition: any `FirstFinderStageErrorValidationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats deterministic diagnostic text strictly from closed identifier canonical spellings (`name()`), form descriptors, and integer bounds with zero raw secret bytes.
//!   Dependency: each closed identifier's `name()` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.

mod error_fmt;
mod error_ops;
mod identifiers;
mod identifiers_xa04;
mod interface;
mod interface_error;
mod interface_identifiers;
mod interface_refusal;
mod interface_unconsumed;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_collections;
#[cfg(any(test, feature = "test-support"))]
mod mock_unconsumed;
mod refusal;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_error_diagnostics;
#[cfg(test)]
mod test_refusal;
#[cfg(test)]
mod test_unconsumed;
#[cfg(test)]
mod test_unconsumed_bundle;
mod unconsumed;
mod unconsumed_collections;
mod unconsumed_collections_fmt;
mod unconsumed_fmt;

pub use self::interface::{
    BoundedRecoveredEncapsulatedKeys, BoundedRecoveredEncapsulatedKeysConstructorParams,
    BoundedRecoveredEncapsulatedKeysNarrowing, BoundedRecoveredEncapsulatedKeysReturn,
    BoundedRecoveredPieceGroupKeys, BoundedRecoveredPieceGroupKeysConstructorParams,
    BoundedRecoveredPieceGroupKeysNarrowing, BoundedRecoveredPieceGroupKeysReturn,
    BoundedRecoveredSignedIntents, BoundedRecoveredSignedIntentsConstructorParams,
    BoundedRecoveredSignedIntentsNarrowing, BoundedRecoveredSignedIntentsReturn,
    DeploymentIdAllocationUnconsumedInputs, FirstFinderFailedCapability,
    FirstFinderFailedCapabilityAdmissionReturn, FirstFinderKeyPayloadComparison,
    FirstFinderKeyPayloadComparisonParams, FirstFinderKeyPayloadMismatch,
    FirstFinderKeyPayloadMismatchConstructorParams, FirstFinderKeyPayloadMismatchReturn,
    FirstFinderPostEffectDisposition, FirstFinderPreEffectDisposition,
    FirstFinderReceiptFormMismatch, FirstFinderReceiptFormMismatchConstructorParams,
    FirstFinderReceiptFormMismatchReturn, FirstFinderRecoveryAction,
    FirstFinderRecoveryActionAdmissionReturn, FirstFinderRefusalDetailKind,
    FirstFinderRefusalDetailKindAdmissionReturn, FirstFinderSettledRefusalDetail,
    FirstFinderSettledRefusalDisposition, FirstFinderSlotFormComparison, FirstFinderStageCauseKind,
    FirstFinderStageCauseKindAdmissionReturn, FirstFinderStageDisposition,
    FirstFinderStageDispositionAdmissionReturn, FirstFinderStageDispositionNarrowing,
    FirstFinderStageError, FirstFinderStageErrorCause, FirstFinderStageErrorConstructorParams,
    FirstFinderStageErrorDomain, FirstFinderStageErrorDomainAdmissionReturn,
    FirstFinderStageErrorReturn, FirstFinderStageErrorValidationError,
    FirstFinderStageMemberSource, FirstFinderStageRefusalDetail, FirstFinderStageSlotForm,
    FirstFinderStageUnconsumedInputs, FirstFinderStageUnconsumedInputsConstructorParams,
    FirstFinderStageUnconsumedInputsParts, FirstFinderStageUnconsumedInputsReturn,
    FirstFinderStageUnconsumedInputsSummary, FirstFinderValidatedErrorParams,
    FirstFinderValidatedErrorPayload, FirstFinderValidatedUnconsumedInputsParams,
    FirstFinderValueRefusalDetail, IssuanceSecretUnconsumedInputs, MAX_RECOVERED_ENCAPSULATED_KEYS,
    MAX_RECOVERED_PIECE_GROUP_KEYS, MAX_RECOVERED_SIGNED_INTENTS,
    MAX_RECOVERED_TOTAL_SINGLE_USE_INPUTS, MintReissueWitnessUnconsumedInputs,
    NonEmptyRecoveredEncapsulatedKeys, NonEmptyRecoveredEncapsulatedKeysConstructorParams,
    NonEmptyRecoveredEncapsulatedKeysReturn, NonEmptyRecoveredPieceGroupKeys,
    NonEmptyRecoveredPieceGroupKeysConstructorParams, NonEmptyRecoveredPieceGroupKeysReturn,
    NonEmptyRecoveredSignedIntents, NonEmptyRecoveredSignedIntentsConstructorParams,
    NonEmptyRecoveredSignedIntentsReturn, PayloadCipherIvUnconsumedInputs,
    SelfGrantWrapCoinsUnconsumedInputs, SingleRecoveredEncapsulatedKeyParams,
    SingleRecoveredPieceGroupKeyParams, SingleRecoveredSignedIntentParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BoundedRecoveredEncapsulatedKeysConstructorParamsOverrides,
    BoundedRecoveredEncapsulatedKeysOverrides,
    BoundedRecoveredPieceGroupKeysConstructorParamsOverrides,
    BoundedRecoveredPieceGroupKeysOverrides,
    BoundedRecoveredSignedIntentsConstructorParamsOverrides,
    BoundedRecoveredSignedIntentsOverrides, DeploymentIdAllocationUnconsumedInputsOverrides,
    FirstFinderKeyPayloadComparisonParamsOverrides,
    FirstFinderKeyPayloadMismatchConstructorParamsOverrides,
    FirstFinderKeyPayloadMismatchOverrides,
    FirstFinderReceiptFormMismatchConstructorParamsOverrides,
    FirstFinderReceiptFormMismatchOverrides, FirstFinderStageErrorConstructorParamsOverrides,
    FirstFinderStageErrorOverrides, FirstFinderStageUnconsumedInputsConstructorParamsOverrides,
    FirstFinderStageUnconsumedInputsOverrides, FirstFinderStageUnconsumedInputsPartsOverrides,
    FirstFinderStageUnconsumedInputsSummaryOverrides, FirstFinderValidatedErrorParamsOverrides,
    IssuanceSecretUnconsumedInputsOverrides, MintReissueWitnessUnconsumedInputsOverrides,
    NonEmptyRecoveredEncapsulatedKeysConstructorParamsOverrides,
    NonEmptyRecoveredEncapsulatedKeysOverrides,
    NonEmptyRecoveredPieceGroupKeysConstructorParamsOverrides,
    NonEmptyRecoveredPieceGroupKeysOverrides,
    NonEmptyRecoveredSignedIntentsConstructorParamsOverrides,
    NonEmptyRecoveredSignedIntentsOverrides, PayloadCipherIvUnconsumedInputsOverrides,
    SelfGrantWrapCoinsUnconsumedInputsOverrides, SingleRecoveredEncapsulatedKeyParamsOverrides,
    SingleRecoveredPieceGroupKeyParamsOverrides, SingleRecoveredSignedIntentParamsOverrides,
    build_bounded_recovered_encapsulated_keys,
    build_bounded_recovered_encapsulated_keys_constructor_params,
    build_bounded_recovered_piece_group_keys,
    build_bounded_recovered_piece_group_keys_constructor_params,
    build_bounded_recovered_signed_intents,
    build_bounded_recovered_signed_intents_constructor_params,
    build_deployment_id_allocation_unconsumed_inputs,
    build_first_finder_key_payload_comparison_params, build_first_finder_key_payload_mismatch,
    build_first_finder_key_payload_mismatch_constructor_params,
    build_first_finder_receipt_form_mismatch,
    build_first_finder_receipt_form_mismatch_constructor_params, build_first_finder_stage_error,
    build_first_finder_stage_error_constructor_params, build_first_finder_stage_unconsumed_inputs,
    build_first_finder_stage_unconsumed_inputs_constructor_params,
    build_first_finder_stage_unconsumed_inputs_parts,
    build_first_finder_stage_unconsumed_inputs_summary, build_first_finder_validated_error_params,
    build_issuance_secret_unconsumed_inputs, build_mint_reissue_witness_unconsumed_inputs,
    build_non_empty_recovered_encapsulated_keys,
    build_non_empty_recovered_encapsulated_keys_constructor_params,
    build_non_empty_recovered_piece_group_keys,
    build_non_empty_recovered_piece_group_keys_constructor_params,
    build_non_empty_recovered_signed_intents,
    build_non_empty_recovered_signed_intents_constructor_params,
    build_payload_cipher_iv_unconsumed_inputs, build_self_grant_wrap_coins_unconsumed_inputs,
    build_single_recovered_encapsulated_key_params, build_single_recovered_piece_group_key_params,
    build_single_recovered_signed_intent_params,
};
