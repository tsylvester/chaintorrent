//! Uniquely owned secret-safe thread-safe `SchnorrBls12_381ArkworksError` member error, move-only single-use recovery envelope, and `DeliveryProofError` lifting contract over [`crate::declaration`], [`entropy_port::declaration`], [`entropy_port::error`], [`hashing_port::declaration`], [`hashing_port::error`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`kem_port::declaration`], [`kem_port::error`], [`envelope_port::declaration`], [`envelope_port::error`], [`proof_port::declaration`], and [`proof_port::error`].
//!
//! This concrete error folder sits directly above [`crate::declaration`] inside `concrete-proof-schnorr-bls12-381-arkworks` with zero vendor, process-boundary, or algebraic-capability dependencies (zero `arkworks`, `lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, or `pairing-protocol-capability` imports) and zero `Arc` or `Rc` reference sharing.
//! It owns the concrete member error surface for `DeliveryProofIdentifier::SchnorrBls12_381Arkworks` (`PreviousEnvelopeEoChainedTransfer`, `VerifierForm::SchnorrG2Direct`, `Keccak256`, `Bls12_381CfrgEip2537`, `SuiteChainFormsIdentifier::Evm`), preserving declaration errors and all five declared inner family errors (`EntropyError`, `HashingError`, `ChainFormsError`, `KemError`, and `EnvelopeError`) unchanged while lifting failures into concrete-independent [`proof_port::error`] `DeliveryProofError` values carrying unconsumed move-only `ReissueWitnessProduct` and `WrapCoinsProduct` inputs inside `DeliveryProofUnconsumedInputs`.
//!
//! Requirements:
//! - `CD-01`
//! - `CD-02`
//! - `CR-09`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed failure-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`, omitting wire codes because member error classifications are in-memory failure values that are never persisted in durable outcome records:
//!   - `SchnorrBls12_381ArkworksSlotRefusalKind` (`ALL: [Self; 6]`; `MalformedEncoding` `"malformed_encoding"`, `UnexpectedByteWidth` `"unexpected_byte_width"`, `NonCanonicalGroupElement` `"non_canonical_group_element"`, `SubgroupCheckFailed` `"subgroup_check_failed"`, `ScalarOutOfRange` `"scalar_out_of_range"`, `UnexpectedFormDescriptor` `"unexpected_form_descriptor"`).
//!   - `SchnorrBls12_381ArkworksArithmeticStage` (`ALL: [Self; 5]`; `TranscriptChallengeHash` `"transcript_challenge_hash"`, `MaskingScalarSampling` `"masking_scalar_sampling"`, `GroupCommitmentEvaluation` `"group_commitment_evaluation"`, `ResponseScalarDerivation` `"response_scalar_derivation"`, `CanonicalProofSerialization` `"canonical_proof_serialization"`).
//!   - `SchnorrBls12_381ArkworksVerificationStage` (`ALL: [Self; 4]`; `ProofPointDecode` `"proof_point_decode"`, `ChallengeRecomputation` `"challenge_recomputation"`, `G2DirectMsmEquation` `"g2_direct_msm_equation"`, `PreviousEnvelopeChainCheck` `"previous_envelope_chain_check"`).
//! - Uniquely owned secret-safe thread-safe concrete member error `SchnorrBls12_381ArkworksError` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, zero raw secret bytes, zero vendor or algebraic-capability types):
//!   - Upstream declaration error variants (carrying each upstream error unchanged inside a uniquely owned `Box<...>`):
//!     - `Declaration(Box<SchnorrBls12_381ArkworksDeclarationError>)` from [`crate::declaration`];
//!     - `ProofDeclaration(Box<DeliveryProofDeclarationError>)` from [`proof_port::declaration`];
//!     - `EntropyDeclaration(Box<EntropyDeclarationError>)` from [`entropy_port::declaration`];
//!     - `HashingDeclaration(Box<HashingDeclarationError>)` from [`hashing_port::declaration`];
//!     - `ChainFormsDeclaration(Box<ChainFormsDeclarationError>)` from [`chain_forms_port::declaration`];
//!     - `KemDeclaration(Box<KemDeclarationError>)` from [`kem_port::declaration`];
//!     - `EnvelopeDeclaration(Box<EnvelopeDeclarationError>)` from [`envelope_port::declaration`].
//!   - Inner family collaborator error variants (preserving all five declared inner family errors from `SchnorrBls12_381ArkworksInnerSelections` unchanged inside a uniquely owned `Box<...>`):
//!     - `Entropy(Box<EntropyError>)` from [`entropy_port::error`] (`EntropyIdentifier::Os` from [`entropy_port::declaration`]);
//!     - `Hashing(Box<HashingError>)` from [`hashing_port::error`] (`HashingIdentifier::CtMerkle` from [`hashing_port::declaration`]);
//!     - `ChainForms(Box<ChainFormsError>)` from [`chain_forms_port::error`] (`ChainFormsIdentifier::Evm` from [`chain_forms_port::declaration`]);
//!     - `Kem(Box<KemError>)` from [`kem_port::error`] (`KemIdentifier::Bb1Bls12_381Arkworks` from [`kem_port::declaration`]);
//!     - `Envelope(Box<EnvelopeError>)` from [`envelope_port::error`] (`EnvelopeIdentifier::ElgamalBls12_381Arkworks` from [`envelope_port::declaration`]).
//!   - Concrete-originated refusal variants (typed strictly through closed identifiers from [`proof_port::declaration`] and this folder, with zero vendor or algebraic-capability error leakage):
//!     - `SlotEncoding { operation: DeliveryProofOperationKind, slot: DeliveryProofInputSlot, reason: SchnorrBls12_381ArkworksSlotRefusalKind }`;
//!     - `CrossSlotInvariant { operation: DeliveryProofOperationKind, relation: DeliveryProofCrossSlotRelation }`;
//!     - `MaskingEntropyWidth { operation: DeliveryProofOperationKind, expected_byte_length: usize, actual_byte_length: usize }` (reporting prover masking-entropy draw width mismatches against `[MIN_PROVER_MASKING_ENTROPY_BYTES, MAX_PROVER_MASKING_ENTROPY_BYTES]` from [`crate::declaration`]);
//!     - `ProvingArithmetic { operation: DeliveryProofOperationKind, stage: SchnorrBls12_381ArkworksArithmeticStage }`;
//!     - `VerificationFailed { stage: SchnorrBls12_381ArkworksVerificationStage }`;
//!     - `CollaboratorOutputMismatch { operation: DeliveryProofOperationKind, role: DeliveryProofCollaboratorRole }`.
//!   - Rationales:
//!     - Boxing each carried upstream error inside uniquely owned `Box<...>` keeps every enum variant balanced and `SchnorrBls12_381ArkworksError` compact under `-D clippy::large_enum_variant` and `-D clippy::result_large_err` with zero `Arc`/`Rc` sharing while surfacing every inner error intact via `std::error::Error::source` and typed reference accessors.
//!     - Unconditional outer `PartialEq` and `Eq` delegates directly to `PartialEq::eq` on declaration errors, `EntropyError`, `EnvelopeError`, and concrete-originated refusal fields, and compares `HashingError`, `ChainFormsError`, and `KemError` through their public non-secret outer accessors (`disposition`, `context`/`cause`, `refusal_detail`, `member_source().is_some()`, and single-use input form descriptors), keeping equality semantics identical across production and `test-support` feature sets without comparing opaque inner sources or raw secret bytes.
//!     - Exhaustive disposition classification maps non-`ValueRefusal` inner collaborator dispositions onto `DeliveryProofPreEffectDisposition::PreEffectFailure` while keeping the inner error unchanged, upholding `SchnorrBls12_381Arkworks`'s `DeliveryProofFinalityPosture::NoIrreversibleEffect` (`refusal_can_follow_own_effect == false`) posture and ensuring unconsumed single-use `ReissueWitnessProduct` and `WrapCoinsProduct` inputs are never dropped.
//!   - Exposes `pre_effect_disposition(&self) -> DeliveryProofPreEffectDisposition`, `disposition(&self) -> DeliveryProofDisposition`, non-consuming typed inner-error accessors (`declaration_error`, `proof_declaration_error`, `entropy_declaration_error`, `hashing_declaration_error`, `chain_forms_declaration_error`, `kem_declaration_error`, `envelope_declaration_error`, `entropy_error`, `hashing_error`, `chain_forms_error`, `kem_error`, and `envelope_error`), `std::error::Error::source(&self) -> Option<DeliveryProofStdErrorRef<'_>>`, and secret-free `std::fmt::Display`.
//! - Move-only single-use recovery envelope `SchnorrBls12_381ArkworksFailure` (`!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, zero raw secret bytes, private `error: SchnorrBls12_381ArkworksError` and private `unconsumed_inputs: DeliveryProofUnconsumedInputs` from [`proof_port::error`]):
//!   - Parameter and parts structs: `SchnorrBls12_381ArkworksFailureParams { pub error: SchnorrBls12_381ArkworksError, pub unconsumed_inputs: DeliveryProofUnconsumedInputs }` and `SchnorrBls12_381ArkworksFailureParts { pub error: SchnorrBls12_381ArkworksError, pub unconsumed_inputs: DeliveryProofUnconsumedInputs }` (both move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, form-descriptor-only `Debug`, and unconditional outer `PartialEq`/`Eq` over `error` and `unconsumed_inputs.descriptors()`).
//!   - Constructors: `SchnorrBls12_381ArkworksFailure::new(params: SchnorrBls12_381ArkworksFailureParams) -> Self` and `SchnorrBls12_381ArkworksFailure::without_unconsumed_inputs(error: SchnorrBls12_381ArkworksError) -> Self`.
//!   - Non-consuming inspection: `error(&self) -> &SchnorrBls12_381ArkworksError`, `pre_effect_disposition(&self) -> DeliveryProofPreEffectDisposition`, `disposition(&self) -> DeliveryProofDisposition`, `has_unconsumed_inputs(&self) -> bool`, and `unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors`.
//!   - Consuming by-move recovery and family lifting: `into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs`, `into_parts(self) -> SchnorrBls12_381ArkworksFailureParts`, and `into_delivery_proof_error(self, context: DeliveryProofErrorContext) -> DeliveryProofError`.
//! - Primary standalone four-slot lifting function and named aliases:
//!   - `LiftSchnorrBls12_381ArkworksErrorDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless dependency struct.
//!     - Rationale: preserves the four-slot standalone signature while holding zero collaborator handles because lifting a concrete member error and its unconsumed single-use inputs into `DeliveryProofError` performs no I/O and invokes no runtime family port.
//!   - `LiftSchnorrBls12_381ArkworksErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub context: DeliveryProofErrorContext }` over [`proof_port::error`].
//!     - Rationale: accepts the concrete-independent `DeliveryProofErrorContext` directly so this folder needs no `protocol-products` dependency while unconditionally binding `member_identifier` to `Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks)`.
//!   - `LiftSchnorrBls12_381ArkworksErrorPayload` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`): `{ pub failure: SchnorrBls12_381ArkworksFailure }`.
//!   - `LiftSchnorrBls12_381ArkworksErrorReturn`: `DeliveryProofError`.
//!     - Rationale: lifting is total because every `SchnorrBls12_381ArkworksFailure` carries a pre-effect disposition and valid member source, allowing `concrete` to construct `DeliveryProofError` without fallible error-of-error recursion or workspace-denied `unwrap`/`expect`.
//!   - `LiftSchnorrBls12_381ArkworksErrorFn`: `fn(&LiftSchnorrBls12_381ArkworksErrorDeps, LiftSchnorrBls12_381ArkworksErrorParams, LiftSchnorrBls12_381ArkworksErrorPayload) -> LiftSchnorrBls12_381ArkworksErrorReturn`.
//!   - `lift_schnorr_bls12_381_arkworks_error(deps: &LiftSchnorrBls12_381ArkworksErrorDeps, params: LiftSchnorrBls12_381ArkworksErrorParams, payload: LiftSchnorrBls12_381ArkworksErrorPayload) -> LiftSchnorrBls12_381ArkworksErrorReturn`: delegates directly to `payload.failure.into_delivery_proof_error(params.context)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and builders `LiftSchnorrBls12_381ArkworksErrorDepsOverrides`, `build_lift_schnorr_bls12_381_arkworks_error_deps`, `LiftSchnorrBls12_381ArkworksErrorParamsOverrides`, `build_lift_schnorr_bls12_381_arkworks_error_params`, `LiftSchnorrBls12_381ArkworksErrorPayloadOverrides`, `build_lift_schnorr_bls12_381_arkworks_error_payload`, `SchnorrBls12_381ArkworksFailureParamsOverrides`, `build_schnorr_bls12_381_arkworks_failure_params`, `SchnorrBls12_381ArkworksFailurePartsOverrides`, `build_schnorr_bls12_381_arkworks_failure_parts`, `SchnorrBls12_381ArkworksFailureOverrides`, and `build_schnorr_bls12_381_arkworks_failure`.
//!
//! Branches (`SchnorrBls12_381ArkworksSlotRefusalKind`, `SchnorrBls12_381ArkworksArithmeticStage`, `SchnorrBls12_381ArkworksVerificationStage`, `LiftSchnorrBls12_381ArkworksErrorDeps`, and `LiftSchnorrBls12_381ArkworksErrorParams` canonical `Ord`, `ALL`, `name`, and `Display`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `SchnorrBls12_381ArkworksSlotRefusalKind::ALL`, `SchnorrBls12_381ArkworksArithmeticStage::ALL`, and `SchnorrBls12_381ArkworksVerificationStage::ALL` are inspected across adjacent pairs and `BTreeSet` insertion, and `LiftSchnorrBls12_381ArkworksErrorDeps` and `LiftSchnorrBls12_381ArkworksErrorParams` are compared via `PartialOrd` / `Ord`.
//!   Decision: derived total `Ord` ranks every parameterless closed set strictly in ascending `ALL` declaration order and orders parameter structs lexicographically by declared field order without hash iteration (`CR-09`).
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration match in strictly ascending order and return deterministic `std::cmp::Ordering`.
//! - `BRANCH-CLASSIFICATION-SPELLING-AND-DISPLAY`:
//!   Condition: any closed variant of `SchnorrBls12_381ArkworksSlotRefusalKind`, `SchnorrBls12_381ArkworksArithmeticStage`, or `SchnorrBls12_381ArkworksVerificationStage` is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()` directly (`CR-09`).
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns the variant's distinct static `&'static str` spelling or writes it returning `std::fmt::Result`.
//!
//! Branches (`SchnorrBls12_381ArkworksError::pre_effect_disposition` and `SchnorrBls12_381ArkworksError::disposition`):
//! - `BRANCH-DISPOSITION-VALUE-REFUSAL-MEMBER-AND-DECLARATION`:
//!   Condition: `self` is any upstream declaration variant (`Declaration`, `ProofDeclaration`, `EntropyDeclaration`, `HashingDeclaration`, `ChainFormsDeclaration`, `KemDeclaration`, or `EnvelopeDeclaration`) or any concrete-originated refusal variant (`SlotEncoding`, `CrossSlotInvariant`, `MaskingEntropyWidth`, `ProvingArithmetic`, `VerificationFailed`, or `CollaboratorOutputMismatch`).
//!   Decision: exhaustive `match` classifies static declaration refusals, malformed-slot decode refusals, cross-slot invariant mismatches, masking-entropy width mismatches, proving-arithmetic refusals, verification failures, and unexpected collaborator output variants as pre-effect value refusals (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: `DeliveryProofPreEffectDisposition::to_disposition` from [`proof_port::error`].
//!   Outcome: returns `DeliveryProofPreEffectDisposition::ValueRefusal` and `DeliveryProofDisposition::ValueRefusal`.
//! - `BRANCH-DISPOSITION-INNER-COLLABORATOR-VALUE-REFUSAL`:
//!   Condition: `self` is `Entropy(err)`, `Hashing(err)`, `ChainForms(err)`, `Kem(err)`, or `Envelope(err)` whose inner family error reports `ValueRefusal` (`EntropyDisposition::ValueRefusal`, `HashingDisposition::ValueRefusal`, `ChainFormsDisposition::ValueRefusal`, `KemDisposition::ValueRefusal`, or `EnvelopeDisposition::ValueRefusal`).
//!   Decision: exhaustive `match` inspects the inner family error's disposition via `disposition()` and preserves `ValueRefusal` without altering the inner error (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: `EntropyError::disposition` from [`entropy_port::error`], `HashingError::disposition` from [`hashing_port::error`], `ChainFormsError::disposition` from [`chain_forms_port::error`], `KemError::disposition` from [`kem_port::error`], `EnvelopeError::disposition` from [`envelope_port::error`], and `DeliveryProofPreEffectDisposition::to_disposition` from [`proof_port::error`].
//!   Outcome: returns `DeliveryProofPreEffectDisposition::ValueRefusal` and `DeliveryProofDisposition::ValueRefusal`.
//! - `BRANCH-DISPOSITION-INNER-COLLABORATOR-PRE-EFFECT-FAILURE`:
//!   Condition: `self` is `Entropy(err)`, `Hashing(err)`, `ChainForms(err)`, `Kem(err)`, or `Envelope(err)` whose inner family error reports `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` inspects the inner family error's disposition via `disposition()` and maps non-`ValueRefusal` inner collaborator failures onto `DeliveryProofPreEffectDisposition::PreEffectFailure` while keeping the inner error unchanged so `SchnorrBls12_381Arkworks` upholds its `NoIrreversibleEffect` posture and never drops unconsumed single-use `ReissueWitnessProduct` or `WrapCoinsProduct` inputs (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: `EntropyError::disposition` from [`entropy_port::error`], `HashingError::disposition` from [`hashing_port::error`], `ChainFormsError::disposition` from [`chain_forms_port::error`], `KemError::disposition` from [`kem_port::error`], `EnvelopeError::disposition` from [`envelope_port::error`], and `DeliveryProofPreEffectDisposition::to_disposition` from [`proof_port::error`].
//!   Outcome: returns `DeliveryProofPreEffectDisposition::PreEffectFailure` and `DeliveryProofDisposition::PreEffectFailure`.
//!
//! Branches (`SchnorrBls12_381ArkworksError` typed inner-error accessors and `std::error::Error::source`):
//! - `BRANCH-INNER-ERROR-ACCESSORS-AND-SOURCE-UPSTREAM`:
//!   Condition: `self` is any of the twelve upstream-error variants (`Declaration`, `ProofDeclaration`, `EntropyDeclaration`, `HashingDeclaration`, `ChainFormsDeclaration`, `KemDeclaration`, `EnvelopeDeclaration`, `Entropy`, `Hashing`, `ChainForms`, `Kem`, or `Envelope`) queried via its typed accessor or `std::error::Error::source`.
//!   Decision: exhaustive `match` borrows the uniquely owned inner error in place (`&**inner`) on its matching typed accessor and on `std::error::Error::source`, returning `None` on every non-matching typed accessor while preserving intact nested opaque-source downcasting across `EntropyError`, `HashingError`, `ChainFormsError`, `KemError`, and `EnvelopeError` (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: none.
//!   Outcome: matching typed accessor returns `Some(&InnerError)`, non-matching typed accessors return `None`, and `std::error::Error::source` returns `Some(DeliveryProofStdErrorRef<'_>)` downcasting by reference to the exact carried upstream error type.
//! - `BRANCH-INNER-ERROR-ACCESSORS-AND-SOURCE-MEMBER-ORIGINATED`:
//!   Condition: `self` is any of the six concrete-originated refusal variants (`SlotEncoding`, `CrossSlotInvariant`, `MaskingEntropyWidth`, `ProvingArithmetic`, `VerificationFailed`, or `CollaboratorOutputMismatch`) queried via any typed upstream accessor or `std::error::Error::source`.
//!   Decision: exhaustive `match` reports no lower upstream error source (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: none.
//!   Outcome: every typed upstream accessor and `std::error::Error::source` return `None`.
//!
//! Branches (`SchnorrBls12_381ArkworksError::eq` for `PartialEq` and `Eq`):
//! - `BRANCH-MEMBER-ERROR-EQUALITY-MATCH`:
//!   Condition: two `SchnorrBls12_381ArkworksError` values carry the same variant with equal outer payloads — directly via `PartialEq::eq` on declaration errors, `EntropyError`, `EnvelopeError`, and concrete-originated refusal fields, or via matching outer non-secret fields on `HashingError` (`disposition`, `cause`, and `unconsumed_single_use_inputs` length plus per-input `form_descriptor`), `ChainFormsError` (`disposition`, `context`, `refusal_detail`, `member_source().is_some()`, and per-input `kind`, `single_use_form_descriptor`, `signed_intent_form_descriptor`, and `claim_voucher_form_descriptor`), and `KemError` (`disposition`, `cause`, and `unconsumed_single_use` descriptor tuple `(kind, credential_form, identity_scope, single_use_scope)`).
//!   Decision: exhaustive pair `match` compares outer structural equality identically across production and `test-support` builds without comparing opaque inner member sources or raw secret bytes (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: `PartialEq::eq` on carried upstream errors and public outer accessors of `HashingError` from [`hashing_port::error`], `ChainFormsError` from [`chain_forms_port::error`], and `KemError` from [`kem_port::error`].
//!   Outcome: returns `true`.
//! - `BRANCH-MEMBER-ERROR-EQUALITY-MISMATCH`:
//!   Condition: two `SchnorrBls12_381ArkworksError` values differ in variant discriminant or in any compared outer payload field.
//!   Decision: exhaustive pair `match` detects variant or outer-field inequality without reading opaque member sources or raw secret bytes (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: `PartialEq::eq` on carried upstream errors and public outer accessors of `HashingError` from [`hashing_port::error`], `ChainFormsError` from [`chain_forms_port::error`], and `KemError` from [`kem_port::error`].
//!   Outcome: returns `false`.
//!
//! Branches (`SchnorrBls12_381ArkworksError::fmt` for `std::fmt::Display`):
//! - `BRANCH-MEMBER-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any of the eighteen `SchnorrBls12_381ArkworksError` variants is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` prefixes `DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name()` (`"schnorr_bls12_381_arkworks"`) and renders only closed identifier spellings (`DeliveryProofOperationKind::name`, `DeliveryProofInputSlot::name`, `DeliveryProofCrossSlotRelation::name`, `DeliveryProofCollaboratorRole::name`, `SchnorrBls12_381ArkworksSlotRefusalKind::name`, `SchnorrBls12_381ArkworksArithmeticStage::name`, `SchnorrBls12_381ArkworksVerificationStage::name`, and fixed collaborator names `EntropyIdentifier::Os.name()`, `HashingIdentifier::CtMerkle.name()`, `ChainFormsIdentifier::Evm.name()`, `KemIdentifier::Bb1Bls12_381Arkworks.name()`, `EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()`), declared byte widths, or upstream secret-free `Display` output (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: `DeliveryProofIdentifier::name`, `DeliveryProofOperationKind::name`, `DeliveryProofInputSlot::name`, `DeliveryProofCrossSlotRelation::name`, and `DeliveryProofCollaboratorRole::name` from [`proof_port::declaration`], collaborator `name()` getters from [`entropy_port::declaration`], [`hashing_port::declaration`], [`chain_forms_port::declaration`], [`kem_port::declaration`], and [`envelope_port::declaration`], inner error `Display` implementations, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`SchnorrBls12_381ArkworksFailure` construction, inspection, diagnostics, and by-move single-use recovery, plus outer `PartialEq` on `SchnorrBls12_381ArkworksFailure`, `SchnorrBls12_381ArkworksFailureParams`, and `SchnorrBls12_381ArkworksFailureParts`):
//! - `BRANCH-FAILURE-NEW-AND-INSPECT-WITH-RECOVERY`:
//!   Condition: `SchnorrBls12_381ArkworksFailure::new(params)` receives a `SchnorrBls12_381ArkworksError` paired with populated `DeliveryProofUnconsumedInputs` (holding unconsumed move-only `ReissueWitnessProduct` and/or `WrapCoinsProduct` inputs on `ProveMint` `CD-01` or `ProveTransfer` `CD-02`), and the failure, `SchnorrBls12_381ArkworksFailureParams`, or `SchnorrBls12_381ArkworksFailureParts` is inspected via `error`, `pre_effect_disposition`, `disposition`, `has_unconsumed_inputs`, `unconsumed_input_descriptors`, `PartialEq`, `Debug`, or `Display`, or consumed via `into_unconsumed_inputs` or `into_parts`.
//!   Decision: moves `params.error` and `params.unconsumed_inputs` into private custody without cloning or reading wrapped secret bytes, projects descriptors via `DeliveryProofUnconsumedInputs::descriptors`, evaluates outer `PartialEq` over `(error, unconsumed_input_descriptors)`, renders form-descriptor-only `Debug` and `Display`, and moves `unconsumed_inputs` out intact on `into_unconsumed_inputs` or `into_parts` (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `SchnorrBls12_381ArkworksError::pre_effect_disposition`, `SchnorrBls12_381ArkworksError::disposition`, `DeliveryProofUnconsumedInputs::has_unconsumed_inputs` and `DeliveryProofUnconsumedInputs::descriptors` from [`proof_port::error`], and `std::fmt::Formatter`.
//!   Outcome: preserves unconsumed single-use inputs intact by move and returns the inspected metadata, outer equality boolean, secret-free diagnostic formatting, `DeliveryProofUnconsumedInputs`, or `SchnorrBls12_381ArkworksFailureParts`.
//! - `BRANCH-FAILURE-WITHOUT-UNCONSUMED-INPUTS`:
//!   Condition: `SchnorrBls12_381ArkworksFailure::without_unconsumed_inputs(error)` is invoked (such as on stateless `Verify` refusal where no single-use inputs are supplied).
//!   Decision: binds `DeliveryProofUnconsumedInputs::none()` beside `error` (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: `DeliveryProofUnconsumedInputs::none` from [`proof_port::error`].
//!   Outcome: returns `SchnorrBls12_381ArkworksFailure` with `has_unconsumed_inputs() == false` and all `unconsumed_input_descriptors()` fields set to `None`.
//!
//! Branches (`lift_schnorr_bls12_381_arkworks_error` and `SchnorrBls12_381ArkworksFailure::into_delivery_proof_error`):
//! - `BRANCH-LIFT-VALUE-REFUSAL-WITH-RECOVERY`:
//!   Condition: `payload.failure.error().pre_effect_disposition()` equals `DeliveryProofPreEffectDisposition::ValueRefusal` (carrying populated `ReissueWitnessProduct`/`WrapCoinsProduct` inputs on `ProveMint` / `ProveTransfer` or empty inputs on `Verify`).
//!   Decision: normalizes `context.member_identifier` unconditionally to `Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks)` while preserving `operation`, `purpose`, and `verifier_form`, boxes `error` unchanged as `DeliveryProofMemberSource`, and passes `DeliveryProofErrorConstructorParams { context, envelope: DeliveryProofFailureEnvelope::ValueRefusalWithMember { source, unconsumed_inputs } }` to `DeliveryProofError::new` (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: `SchnorrBls12_381ArkworksError::pre_effect_disposition` and `DeliveryProofError::new` from [`proof_port::error`].
//!   Outcome: returns `DeliveryProofError` with `DeliveryProofDisposition::ValueRefusal`, `context.member_identifier == Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks)`, intact reference recovery via `downcast_member_source::<SchnorrBls12_381ArkworksError>()`, and moved `unconsumed_inputs` recoverable via `into_unconsumed_inputs()`.
//! - `BRANCH-LIFT-PRE-EFFECT-FAILURE-WITH-RECOVERY`:
//!   Condition: `payload.failure.error().pre_effect_disposition()` equals `DeliveryProofPreEffectDisposition::PreEffectFailure` (such as an inner collaborator `PreEffectFailure` during `ProveMint` or `ProveTransfer`).
//!   Decision: normalizes `context.member_identifier` unconditionally to `Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks)` while preserving `operation`, `purpose`, and `verifier_form`, boxes `error` unchanged as `DeliveryProofMemberSource`, and passes `DeliveryProofErrorConstructorParams { context, envelope: DeliveryProofFailureEnvelope::PreEffectWithMember { source, unconsumed_inputs } }` to `DeliveryProofError::new` (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: `SchnorrBls12_381ArkworksError::pre_effect_disposition` and `DeliveryProofError::new` from [`proof_port::error`].
//!   Outcome: returns `DeliveryProofError` with `DeliveryProofDisposition::PreEffectFailure`, `context.member_identifier == Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks)`, intact reference recovery via `downcast_member_source::<SchnorrBls12_381ArkworksError>()`, and moved `unconsumed_inputs` recoverable via `into_unconsumed_inputs()`.

mod diagnostics_and_equality;
mod interface;
mod member_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_failure_and_lift;
#[cfg(test)]
mod test_member_error;
#[cfg(test)]
mod test_member_error_eq_and_display;

use std::fmt;

use proof_port::declaration::DeliveryProofIdentifier;
use proof_port::error::{
    DeliveryProofDisposition, DeliveryProofError, DeliveryProofErrorConstructorParams,
    DeliveryProofErrorContext, DeliveryProofFailureEnvelope, DeliveryProofMemberSource,
    DeliveryProofPreEffectDisposition, DeliveryProofUnconsumedInputDescriptors,
    DeliveryProofUnconsumedInputs,
};

pub use self::interface::{
    LiftSchnorrBls12_381ArkworksErrorDeps, LiftSchnorrBls12_381ArkworksErrorFn,
    LiftSchnorrBls12_381ArkworksErrorParams, LiftSchnorrBls12_381ArkworksErrorPayload,
    LiftSchnorrBls12_381ArkworksErrorReturn, SchnorrBls12_381ArkworksArithmeticStage,
    SchnorrBls12_381ArkworksError, SchnorrBls12_381ArkworksFailure,
    SchnorrBls12_381ArkworksFailureParams, SchnorrBls12_381ArkworksFailureParts,
    SchnorrBls12_381ArkworksSlotRefusalKind, SchnorrBls12_381ArkworksVerificationStage,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    LiftSchnorrBls12_381ArkworksErrorDepsOverrides,
    LiftSchnorrBls12_381ArkworksErrorParamsOverrides,
    LiftSchnorrBls12_381ArkworksErrorPayloadOverrides, SchnorrBls12_381ArkworksFailureOverrides,
    SchnorrBls12_381ArkworksFailureParamsOverrides, SchnorrBls12_381ArkworksFailurePartsOverrides,
    build_lift_schnorr_bls12_381_arkworks_error_deps,
    build_lift_schnorr_bls12_381_arkworks_error_params,
    build_lift_schnorr_bls12_381_arkworks_error_payload, build_schnorr_bls12_381_arkworks_failure,
    build_schnorr_bls12_381_arkworks_failure_params,
    build_schnorr_bls12_381_arkworks_failure_parts,
};

impl PartialEq for SchnorrBls12_381ArkworksFailureParams {
    fn eq(&self, other: &Self) -> bool {
        self.error == other.error
            && self.unconsumed_inputs.descriptors() == other.unconsumed_inputs.descriptors()
    }
}

impl Eq for SchnorrBls12_381ArkworksFailureParams {}

impl PartialEq for SchnorrBls12_381ArkworksFailureParts {
    fn eq(&self, other: &Self) -> bool {
        self.error == other.error
            && self.unconsumed_inputs.descriptors() == other.unconsumed_inputs.descriptors()
    }
}

impl Eq for SchnorrBls12_381ArkworksFailureParts {}

impl PartialEq for SchnorrBls12_381ArkworksFailure {
    fn eq(&self, other: &Self) -> bool {
        self.error == other.error
            && self.unconsumed_inputs.descriptors() == other.unconsumed_inputs.descriptors()
    }
}

impl Eq for SchnorrBls12_381ArkworksFailure {}

impl fmt::Display for SchnorrBls12_381ArkworksFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (unconsumed_inputs={})",
            self.error, self.unconsumed_inputs
        )
    }
}

impl PartialEq for LiftSchnorrBls12_381ArkworksErrorPayload {
    fn eq(&self, other: &Self) -> bool {
        self.failure == other.failure
    }
}

impl Eq for LiftSchnorrBls12_381ArkworksErrorPayload {}

impl SchnorrBls12_381ArkworksFailure {
    /// Constructs a move-only [`SchnorrBls12_381ArkworksFailure`] moving `params.error` and `params.unconsumed_inputs` into private custody (`CD-01`, `CD-02`, `CR-09`).
    #[must_use]
    pub fn new(params: SchnorrBls12_381ArkworksFailureParams) -> Self {
        Self {
            error: params.error,
            unconsumed_inputs: params.unconsumed_inputs,
        }
    }

    /// Constructs a move-only [`SchnorrBls12_381ArkworksFailure`] paired with [`DeliveryProofUnconsumedInputs::none`] (`CD-01`, `CD-02`, `CR-09`).
    #[must_use]
    pub fn without_unconsumed_inputs(error: SchnorrBls12_381ArkworksError) -> Self {
        Self {
            error,
            unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
        }
    }

    /// Borrows the preserved [`SchnorrBls12_381ArkworksError`] without consuming `self`.
    #[must_use]
    pub const fn error(&self) -> &SchnorrBls12_381ArkworksError {
        &self.error
    }

    /// Classifies the preserved member error onto [`DeliveryProofPreEffectDisposition`].
    #[must_use]
    pub fn pre_effect_disposition(&self) -> DeliveryProofPreEffectDisposition {
        self.error.pre_effect_disposition()
    }

    /// Projects the preserved member error onto [`DeliveryProofDisposition`].
    #[must_use]
    pub fn disposition(&self) -> DeliveryProofDisposition {
        self.error.disposition()
    }

    /// Returns `true` when this failure carries one or more unconsumed single-use inputs.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        self.unconsumed_inputs.has_unconsumed_inputs()
    }

    /// Projects non-secret form descriptors for every unconsumed single-use input slot without consuming `self`.
    #[must_use]
    pub fn unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors {
        self.unconsumed_inputs.descriptors()
    }

    /// Consumes `self` by value and moves out [`DeliveryProofUnconsumedInputs`] intact (`CD-01`, `CD-02`, `CR-09`).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs {
        self.unconsumed_inputs
    }

    /// Consumes `self` by value and moves out [`SchnorrBls12_381ArkworksFailureParts`] intact (`CD-01`, `CD-02`, `CR-09`).
    #[must_use]
    pub fn into_parts(self) -> SchnorrBls12_381ArkworksFailureParts {
        SchnorrBls12_381ArkworksFailureParts {
            error: self.error,
            unconsumed_inputs: self.unconsumed_inputs,
        }
    }

    /// Lifts `self` into concrete-independent [`DeliveryProofError`], unconditionally normalizing `context.member_identifier` to `Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks)` (`CD-01`, `CD-02`, `CR-09`).
    #[must_use]
    pub fn into_delivery_proof_error(
        self,
        mut context: DeliveryProofErrorContext,
    ) -> DeliveryProofError {
        context.member_identifier = Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks);
        let disposition = self.error.pre_effect_disposition();
        let source: DeliveryProofMemberSource = Box::new(self.error);
        let unconsumed_inputs = self.unconsumed_inputs;
        let envelope = match disposition {
            DeliveryProofPreEffectDisposition::ValueRefusal => {
                DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                    source,
                    unconsumed_inputs,
                }
            }
            DeliveryProofPreEffectDisposition::PreEffectFailure => {
                DeliveryProofFailureEnvelope::PreEffectWithMember {
                    source,
                    unconsumed_inputs,
                }
            }
        };
        DeliveryProofError::new(DeliveryProofErrorConstructorParams { context, envelope })
    }
}

/// Four-slot standalone lifting function delegating `payload.failure.into_delivery_proof_error(params.context)` (`CD-01`, `CD-02`, `CR-09`).
#[must_use]
pub fn lift_schnorr_bls12_381_arkworks_error(
    deps: &LiftSchnorrBls12_381ArkworksErrorDeps,
    params: LiftSchnorrBls12_381ArkworksErrorParams,
    payload: LiftSchnorrBls12_381ArkworksErrorPayload,
) -> LiftSchnorrBls12_381ArkworksErrorReturn {
    let _ = deps;
    payload.failure.into_delivery_proof_error(params.context)
}
