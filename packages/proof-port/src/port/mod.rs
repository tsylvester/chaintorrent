//! Cohesive dynamically dispatchable verifiable-delivery proof port trait and boundary invocation envelopes over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port interface folder sits directly above [`crate::declaration`] and [`crate::error`] inside `proof-port` with zero concrete, vendor, or algebraic-capability types on port signatures and zero direct process-boundary coupling.
//! It owns the cohesive `dyn`-compatible `IDeliveryProofPort` (`prove_mint`, `prove_transfer`, and `verify`) trait implemented whole by `lnp22_ve_cat5`, `lnp22_ve_cat3`, `dual_lnp22_schnorr_bls12_381`, `schnorr_bls12_381_arkworks`, `schnorr_bls12_381_halo2curves`, `schnorr_bn254_arkworks`, and `schnorr_bn254_halo2curves`, together with the boundary parameter, execution-context, slot-input, invocation-envelope, payload, verified-binding, and output objects over canonical delivery-statement, delivery-proof, parameter-set, move-only single-use witness and wrap-coins, and recipient-envelope products.
//!
//! Requirements:
//! - `CD-01`
//! - `CD-02`
//! - `CR-09`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero concrete, vendor, or algebraic-capability types):
//! - Closed-descriptor addressing, execution-context, and per-operation parameter records (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `DeliveryProofAddressingForms` (`{ pub principal_form: PrincipalIdFormDescriptor, pub entitlement_form: EntitlementIdFormDescriptor, pub interval_forms: DeliveryProofIntervalSlotForms }` over `PrincipalIdFormDescriptor`, `EntitlementIdFormDescriptor`, and `IntervalIndexFormDescriptor` from [`protocol_products::deployment_identity`] and `DeliveryProofIntervalSlotForms` from [`crate::declaration`]):
//!     - Rationale: carries received chain-addressing and interval slot form descriptors explicitly alongside `DeliveryStatementProduct` so receipt-time acceptance checks project a complete `DeliveryProofInputFormSet` and refuse unaccepted addressing or interval forms ahead of `decode_receipt` payload parsing.
//!     - Exposes `const fn for_purpose(principal_form: PrincipalIdFormDescriptor, entitlement_form: EntitlementIdFormDescriptor, purpose: DeliveryPurpose) -> Self` over `DeliveryPurpose` from [`protocol_products::delivery_statements`], mapping `Mint` onto `(GenesisZero, GenesisZero)`, `Grant` onto `(UnconstrainedU64, GenesisZero)`, and `Resale` or `Replacement` onto `(UnconstrainedU64, PostGenesisPositive)`.
//!   - `DeliveryProofExecutionContext` (`{ pub idempotency_key: StageIdempotencyKey, pub input_fingerprint: Option<InputFingerprint> }` over `StageIdempotencyKey` and secret-safe `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`]).
//!   - `ProveMintParams` (`{ pub plan_params: DeliveryProofStagePlanParams }`), `ProveTransferParams` (`{ pub plan_params: DeliveryProofStagePlanParams }`), and `VerifyDeliveryParams` (`{ pub plan_params: DeliveryProofStagePlanParams }`) over `DeliveryProofStagePlanParams` and `DeliveryProofOperationKind` from [`crate::declaration`], each exposing `const fn expected_operation() -> DeliveryProofOperationKind` (`ProveMint`, `ProveTransfer`, and `Verify`) and `const fn matches_expected_operation(self) -> bool`.
//! - Slot-input records, per-method payloads, and closed boundary invocation envelope:
//!   - `ProveMintInput` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `{ pub parameter_set: ParameterSetProduct, pub statement: DeliveryStatementProduct, pub addressing_forms: DeliveryProofAddressingForms, pub witness: ReissueWitnessProduct, pub witness_single_use_descriptor: Option<SingleUseFormDescriptor>, pub wrap_coins: WrapCoinsProduct, pub wrap_coins_single_use_descriptor: Option<SingleUseFormDescriptor> }`) and `ProveMintPayload` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `{ pub context: DeliveryProofExecutionContext, pub input: ProveMintInput }`):
//!     - Consumes `ParameterSetProduct` and move-only `ReissueWitnessProduct` from [`protocol_products::credential_forms`], `DeliveryStatementProduct` from [`protocol_products::delivery_statements`], move-only `WrapCoinsProduct` from [`protocol_products::envelope_and_pop_forms`], and `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`].
//!     - Exposes `input_form_set(&self) -> DeliveryProofInputFormSet`, non-consuming `unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors`, consuming `into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs` over [`crate::error`], form-descriptor-only `std::fmt::Debug` and `std::fmt::Display`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`.
//!   - `ProveTransferInput` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `{ pub parameter_set: ParameterSetProduct, pub statement: DeliveryStatementProduct, pub addressing_forms: DeliveryProofAddressingForms, pub witness: ReissueWitnessProduct, pub witness_single_use_descriptor: Option<SingleUseFormDescriptor>, pub wrap_coins: WrapCoinsProduct, pub wrap_coins_single_use_descriptor: Option<SingleUseFormDescriptor>, pub author_envelope_secret_key: Option<EnvelopeSecretKeyProduct>, pub author_secret_descriptor: Option<SecretFormDescriptor> }`) and `ProveTransferPayload` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `{ pub context: DeliveryProofExecutionContext, pub input: ProveTransferInput }`):
//!     - Carries optional `EnvelopeSecretKeyProduct` (`CustodyProtected` `RecipientEnvelopeSecret`) from [`protocol_products::envelope_and_pop_forms`] and `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] so unchained `Lnp22VeCat5` and `Lnp22VeCat3` resales and asset-scope grants pass `None` while `E_o`-chained `Schnorr*` and conjunctive `Alternative D` transfers pass `Some(EnvelopeSecretKeyProduct)` (`CD-02`).
//!     - Exposes `input_form_set(&self) -> DeliveryProofInputFormSet`, non-consuming `unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors`, consuming `into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs` (moving `witness` and `wrap_coins` intact while dropping and zeroize-scrubbing any `author_envelope_secret_key`), form-descriptor-only `std::fmt::Debug` and `std::fmt::Display`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`.
//!   - `VerifyDeliveryInput` (`Clone`, `PartialEq`, `Eq`, `Hash`, `Send + Sync + 'static`, `{ pub parameter_set: ParameterSetProduct, pub statement: DeliveryStatementProduct, pub addressing_forms: DeliveryProofAddressingForms, pub proof: DeliveryProofProduct }`) and `VerifyDeliveryPayload` (`Clone`, `PartialEq`, `Eq`, `Hash`, `Send + Sync + 'static`, `{ pub context: DeliveryProofExecutionContext, pub input: VerifyDeliveryInput }`):
//!     - Binds public `ParameterSetProduct`, `DeliveryStatementProduct`, and `DeliveryProofProduct` from [`protocol_products::delivery_statements`] with zero secret or single-use wrappers, exposing `input_form_set(&self) -> DeliveryProofInputFormSet`, `unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors`, `into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs`, and form-descriptor-only `std::fmt::Debug` and `std::fmt::Display`.
//!   - `DeliveryProofInvocationEnvelope` (`!Clone`, `!Copy`, `Send + Sync + 'static`, enumerating `ProveMint(ProveMintInput)`, `ProveTransfer(ProveTransferInput)`, and `Verify(VerifyDeliveryInput)`):
//!     - Rationale: omits a key-only store-custody resume arm because `DeliveryProofFinalityPosture::NoIrreversibleEffect` and `SecretCustodyClass::MemoryOnly` (`ProtocolWitness`) forbid persisting single-use witness or wrap-coins material in an idempotency store (`DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash`), making key-only resume structurally unrepresentable; `PartialEq` and `Eq` on witness- and secret-bearing inputs, payloads, and envelopes stay gated behind `#[cfg(any(test, feature = "test-support"))]` because `ReissueWitnessProduct`, `WrapCoinsProduct`, and `EnvelopeSecretKeyProduct` expose constant-time equality strictly under test configurations.
//!     - Exposes `const fn operation_kind(&self) -> DeliveryProofOperationKind`, `input_form_set(&self) -> DeliveryProofInputFormSet`, `unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors`, `into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs`, form-descriptor-only `std::fmt::Debug` and `std::fmt::Display`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`.
//! - Verified settlement binding, per-operation output records, and closed operation output (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!   - `VerifiedDeliveryBinding`:
//!     - Statement and identity fields: `pub purpose: DeliveryPurpose`, `pub statement_version: DeliveryStatementVersion`, `pub verifier_form: VerifierForm`, `pub credential_form: CredentialForm`, `pub identity_scope: IdentityScope`, `pub suite_id: CompatibilitySuiteId`, `pub chain_id: u64`, `pub entitlement_contract: PrincipalId`, `pub asset_root: MerkleRoot`, `pub parameter_set_digest: ParameterSetDigest`, `pub source_entitlement: EntitlementId`, `pub target_entitlement: EntitlementId`, `pub old_interval: IntervalIndex`, `pub new_interval: IntervalIndex`, `pub author_principal: PrincipalId`, `pub recipient_principal: PrincipalId`, `pub recipient_pq_key_commitment: PqKeyCommitment`, and `pub expiry_unix_seconds: u64` over [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::delivery_statements`].
//!     - Envelope, chaining, and conjunctive-context fields: `pub recipient_envelope_public_key: EnvelopePublicKeyProduct`, `pub new_envelope: EnvelopeProduct`, `pub author_envelope_public_key: Option<EnvelopePublicKeyProduct>`, `pub previous_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>`, `pub previous_envelope: Option<EnvelopeProduct>`, and `pub shared_t3_context_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>` over [`protocol_products::deployment_identity`] and [`protocol_products::envelope_and_pop_forms`].
//!     - Exposes `VerifiedDeliveryBinding::from_statement_view(view: DeliveryStatementView) -> Self` centralizing exhaustive unpacking across all `16` `DeliveryStatementView` variants so concrete verifiers share one canonical binding projection.
//!   - `ProveMintOutput` (`{ pub proof: DeliveryProofProduct, pub statement_form: DeliveryStatementFormDescriptor, pub credential_form: CredentialForm, pub witness_commit_receipt: SingleUseCommitReceipt, pub wrap_coins_commit_receipt: SingleUseCommitReceipt }`):
//!     - Rationale: requires `witness_commit_receipt` and `wrap_coins_commit_receipt` (`SingleUseCommitReceipt` from [`boundary_wrappers::single_use_wrapper`]) by value on `ProveMintOutput` and `ProveTransferOutput` so no prover concrete can construct a success output without committing single-use witness and wrap-coins consumption under `SingleUseCommitMode::OutputEmission`.
//!     - Exposes `proof_form(&self) -> DeliveryProofFormDescriptor` and `matches_output_form(&self, expected: DeliveryProofOutputForm) -> bool`.
//!   - `ProveTransferOutput` (`{ pub proof: DeliveryProofProduct, pub statement_form: DeliveryStatementFormDescriptor, pub credential_form: CredentialForm, pub witness_commit_receipt: SingleUseCommitReceipt, pub wrap_coins_commit_receipt: SingleUseCommitReceipt, pub used_author_envelope_secret_key: Option<EnvelopeSecretKeyFormDescriptor> }`), exposing `proof_form(&self) -> DeliveryProofFormDescriptor` and `matches_output_form(&self, expected: DeliveryProofOutputForm) -> bool`.
//!   - `VerifyDeliveryOutput` (`{ pub statement_form: DeliveryStatementFormDescriptor, pub proof_form: DeliveryProofFormDescriptor, pub binding: Box<VerifiedDeliveryBinding> }`), exposing `const fn credential_form(&self) -> CredentialForm` and `const fn matches_output_form(&self, expected: DeliveryProofOutputForm) -> bool`.
//!   - `DeliveryProofOperationOutput` (enumerating `MintProof(ProveMintOutput)`, `TransferProof(ProveTransferOutput)`, and `VerifiedDelivery(VerifyDeliveryOutput)`), exposing `const fn operation_kind(&self) -> DeliveryProofOperationKind`, `statement_form(&self) -> DeliveryStatementFormDescriptor`, `proof_form(&self) -> DeliveryProofFormDescriptor`, `credential_form(&self) -> CredentialForm`, and `matches_output_form(&self, expected: DeliveryProofOutputForm) -> bool`.
//! - Direct return aliases, sendable future aliases, dynamic-dispatch handle aliases, and cohesive `dyn`-compatible `IDeliveryProofPort` trait in `interface.rs`:
//!   - Direct two-arm return aliases over `DeliveryProofError` from [`crate::error`] (with zero per-function return wrappers): `ProveMintPortReturn` (`Result<ProveMintOutput, DeliveryProofError>`), `ProveTransferPortReturn` (`Result<ProveTransferOutput, DeliveryProofError>`), and `VerifyDeliveryPortReturn` (`Result<VerifyDeliveryOutput, DeliveryProofError>`).
//!   - Heap-allocated sendable future and port-handle aliases: `ProveMintPortFuture<'a>` (`Pin<Box<dyn Future<Output = ProveMintPortReturn> + Send + 'a>>`), `ProveTransferPortFuture<'a>` (`Pin<Box<dyn Future<Output = ProveTransferPortReturn> + Send + 'a>>`), `VerifyDeliveryPortFuture<'a>` (`Pin<Box<dyn Future<Output = VerifyDeliveryPortReturn> + Send + 'a>>`), `DeliveryProofPortRef<'a>` (`&'a dyn IDeliveryProofPort`), and `DeliveryProofPortBox` (`Box<dyn IDeliveryProofPort>`).
//!   - `IDeliveryProofPort: Send + Sync` (declaring zero `Sized` bounds, zero associated constants or types, zero generic methods, zero `async fn`, and zero `impl Trait` returns), exposing fixed three-arity `fn prove_mint<'a>(&'a self, params: ProveMintParams, payload: ProveMintPayload) -> ProveMintPortFuture<'a>`, `fn prove_transfer<'a>(&'a self, params: ProveTransferParams, payload: ProveTransferPayload) -> ProveTransferPortFuture<'a>`, and `fn verify<'a>(&'a self, params: VerifyDeliveryParams, payload: VerifyDeliveryPayload) -> VerifyDeliveryPortFuture<'a>`:
//!     - Rationale: returns heap-allocated `Send` futures across all three cohesive operations because `IDeliveryProofPort` concretes invoke the future-returning `entropy-port` process-boundary family (`DeliveryProofCollaboratorRole::ProverMaskingEntropy`) for zero-knowledge masking and blinding randomness, keeping `dyn IDeliveryProofPort` object-safe and uniform across `proof-port/call`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for `DeliveryProofAddressingForms`, `DeliveryProofExecutionContext`, `ProveMintParams`, `ProveMintInput`, `ProveMintPayload`, `ProveMintOutput`, `ProveTransferParams`, `ProveTransferInput`, `ProveTransferPayload`, `ProveTransferOutput`, `VerifyDeliveryParams`, `VerifyDeliveryInput`, `VerifyDeliveryPayload`, `VerifiedDeliveryBinding`, and `VerifyDeliveryOutput`.
//!
//! Branches (`DeliveryProofAddressingForms`, `DeliveryProofExecutionContext`, `ProveMintParams`, `ProveTransferParams`, and `VerifyDeliveryParams` canonical `Ord` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `DeliveryProofAddressingForms`, `DeliveryProofExecutionContext`, `ProveMintParams`, `ProveTransferParams`, and `VerifyDeliveryParams` values are compared across distinct closed-descriptor, idempotency-key, input-fingerprint, and `DeliveryProofStagePlanParams` fields or inserted into `BTreeSet`.
//!   Decision: derived `Ord` ranks every closed-descriptor and execution-context record deterministically by declared field order without hand-written `Ord` implementations. Dependency: `Ord::cmp`.
//!   Outcome: returns `std::cmp::Ordering` matching deterministic field-by-field total order across `BTreeSet` iteration.
//!
//! Branches (`DeliveryProofAddressingForms::for_purpose`):
//! - `BRANCH-ADDRESSING-FORMS-MINT-GENESIS`: Condition: `purpose == DeliveryPurpose::Mint`.
//!   Decision: exhaustive `match` binds `(IntervalIndexFormDescriptor::GenesisZero, IntervalIndexFormDescriptor::GenesisZero)` alongside `(principal_form, entitlement_form)` for interval-zero mint issuance (`CD-01`). Dependency: none.
//!   Outcome: returns `DeliveryProofAddressingForms` with `old_interval_form: IntervalIndexFormDescriptor::GenesisZero` and `new_interval_form: IntervalIndexFormDescriptor::GenesisZero`.
//! - `BRANCH-ADDRESSING-FORMS-GRANT-GENESIS-TARGET`: Condition: `purpose == DeliveryPurpose::Grant`.
//!   Decision: exhaustive `match` binds `(IntervalIndexFormDescriptor::UnconstrainedU64, IntervalIndexFormDescriptor::GenesisZero)` alongside `(principal_form, entitlement_form)` for holder-assisted asset-scope grant issuance recording interval zero on the target entitlement (`CD-02`). Dependency: none.
//!   Outcome: returns `DeliveryProofAddressingForms` with `old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64` and `new_interval_form: IntervalIndexFormDescriptor::GenesisZero`.
//! - `BRANCH-ADDRESSING-FORMS-TRANSFER-OR-REPLACEMENT-POST-GENESIS`: Condition: `purpose` is `DeliveryPurpose::Resale` or `DeliveryPurpose::Replacement`.
//!   Decision: exhaustive `match` binds `(IntervalIndexFormDescriptor::UnconstrainedU64, IntervalIndexFormDescriptor::PostGenesisPositive)` alongside `(principal_form, entitlement_form)` for post-genesis interval transitions (`CD-01`, `CD-02`). Dependency: none.
//!   Outcome: returns `DeliveryProofAddressingForms` with `old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64` and `new_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive`.
//!
//! Branches (`expected_operation` and `matches_expected_operation` across `ProveMintParams`, `ProveTransferParams`, and `VerifyDeliveryParams`):
//! - `BRANCH-PARAMS-OPERATION-MATCH`: Condition: `expected_operation()` is queried or `self.plan_params.operation == Self::expected_operation()` (`ProveMint` on `ProveMintParams`, `ProveTransfer` on `ProveTransferParams`, or `Verify` on `VerifyDeliveryParams`).
//!   Decision: compares `self.plan_params.operation` directly as a typed `DeliveryProofOperationKind` identifier against the port method's fixed operation kind. Dependency: none.
//!   Outcome: returns `Self::expected_operation()` from `expected_operation` and `true` from `matches_expected_operation`.
//! - `BRANCH-PARAMS-OPERATION-MISMATCH`: Condition: `self.plan_params.operation != Self::expected_operation()`.
//!   Decision: typed `DeliveryProofOperationKind` equality check detects disagreement between `plan_params.operation` and the invoked port method. Dependency: none.
//!   Outcome: returns `false` from `matches_expected_operation`.
//!
//! Branches (`input_form_set`, `unconsumed_input_descriptors`, and `DeliveryProofInvocationEnvelope::operation_kind` across `ProveMintInput`, `ProveTransferInput`, `VerifyDeliveryInput`, `ProveMintPayload`, `ProveTransferPayload`, `VerifyDeliveryPayload`, and `DeliveryProofInvocationEnvelope`):
//! - `BRANCH-INPUT-FORM-SET-PROVE-MINT`: Condition: `input_form_set` or `unconsumed_input_descriptors` is invoked on `ProveMintInput`, `ProveMintPayload`, or `DeliveryProofInvocationEnvelope::ProveMint` (or `operation_kind` on `DeliveryProofInvocationEnvelope::ProveMint`).
//!   Decision: borrows `parameter_set`, `statement`, `witness`, and `wrap_coins` in place to project their closed form descriptors alongside `addressing_forms` and optional `SingleUseFormDescriptor` fields, leaving `author_envelope_secret_key_form: None`, `author_secret_descriptor: None`, and `delivery_proof_form: None` without decoding product encodings or consuming single-use wrappers (`CD-01`, `CR-09`).
//!   Dependency: `ParameterSetProduct::form_descriptor` and `ReissueWitnessProduct::form_descriptor` from [`protocol_products::credential_forms`], `WrapCoinsProduct::form_descriptor` from [`protocol_products::envelope_and_pop_forms`], and `DeliveryStatementProduct::form_descriptor` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `DeliveryProofOperationKind::ProveMint`, `DeliveryProofInputFormSet` with populated mint witness and wrap-coins descriptors, and `DeliveryProofUnconsumedInputDescriptors` with `witness_form: Some(...)`, `credential_form: None`, `wrap_coins_form: Some(...)`, and `single_use_wrapper_form: None`.
//! - `BRANCH-INPUT-FORM-SET-PROVE-TRANSFER-UNCHAINED`: Condition: `input_form_set` or `unconsumed_input_descriptors` is invoked on `ProveTransferInput`, `ProveTransferPayload`, or `DeliveryProofInvocationEnvelope::ProveTransfer` with `author_envelope_secret_key: None` (unchained `Lnp22VeCat5` and `Lnp22VeCat3` resales and asset-scope grants, `CD-02`).
//!   Decision: borrows `parameter_set`, `statement`, `witness`, and `wrap_coins` in place to project their closed form descriptors alongside `addressing_forms` and optional `SingleUseFormDescriptor` fields, leaving `author_envelope_secret_key_form: None` and `delivery_proof_form: None` without touching raw secret bytes or consuming single-use wrappers.
//!   Dependency: `ParameterSetProduct::form_descriptor` and `ReissueWitnessProduct::form_descriptor` from [`protocol_products::credential_forms`], `WrapCoinsProduct::form_descriptor` from [`protocol_products::envelope_and_pop_forms`], and `DeliveryStatementProduct::form_descriptor` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `DeliveryProofOperationKind::ProveTransfer`, `DeliveryProofInputFormSet` with `author_envelope_secret_key_form: None`, and `DeliveryProofUnconsumedInputDescriptors` with `witness_form: Some(...)`, `credential_form: None`, `wrap_coins_form: Some(...)`, and `single_use_wrapper_form: None`.
//! - `BRANCH-INPUT-FORM-SET-PROVE-TRANSFER-WITH-AUTHOR-SECRET`: Condition: `input_form_set` or `unconsumed_input_descriptors` is invoked on `ProveTransferInput`, `ProveTransferPayload`, or `DeliveryProofInvocationEnvelope::ProveTransfer` with `author_envelope_secret_key: Some(secret_key)` (`E_o`-chained `Schnorr*` and conjunctive `Alternative D` transfers, `CD-02`).
//!   Decision: projects `Some(secret_key.form_descriptor())` and `author_secret_descriptor` alongside `parameter_set`, `statement`, `witness`, and `wrap_coins` closed descriptors without exposing wrapped `RecipientEnvelopeSecret` bytes or consuming single-use wrappers.
//!   Dependency: `ParameterSetProduct::form_descriptor` and `ReissueWitnessProduct::form_descriptor` from [`protocol_products::credential_forms`], `WrapCoinsProduct::form_descriptor` and `EnvelopeSecretKeyProduct::form_descriptor` from [`protocol_products::envelope_and_pop_forms`], and `DeliveryStatementProduct::form_descriptor` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `DeliveryProofOperationKind::ProveTransfer`, `DeliveryProofInputFormSet` with `author_envelope_secret_key_form: Some(...)`, and `DeliveryProofUnconsumedInputDescriptors` with `witness_form: Some(...)`, `credential_form: None`, `wrap_coins_form: Some(...)`, and `single_use_wrapper_form: None`.
//! - `BRANCH-INPUT-FORM-SET-VERIFY`: Condition: `input_form_set` or `unconsumed_input_descriptors` is invoked on `VerifyDeliveryInput`, `VerifyDeliveryPayload`, or `DeliveryProofInvocationEnvelope::Verify` (or `operation_kind` on `DeliveryProofInvocationEnvelope::Verify`).
//!   Decision: borrows `parameter_set`, `statement`, and `proof` in place to project `Some(proof.form_descriptor())` alongside `addressing_forms`, setting all single-use and secret slot descriptor fields to `None` (`CR-09`).
//!   Dependency: `ParameterSetProduct::form_descriptor` from [`protocol_products::credential_forms`], and `DeliveryStatementProduct::form_descriptor` and `DeliveryProofProduct::form_descriptor` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `DeliveryProofOperationKind::Verify`, `DeliveryProofInputFormSet` with `delivery_proof_form: Some(...)` and empty secret/single-use slots, and `DeliveryProofUnconsumedInputDescriptors` with all four fields set to `None`.
//!
//! Branches (`into_unconsumed_inputs` across `ProveMintInput`, `ProveTransferInput`, `VerifyDeliveryInput`, `ProveMintPayload`, `ProveTransferPayload`, `VerifyDeliveryPayload`, and `DeliveryProofInvocationEnvelope`):
//! - `BRANCH-INTO-UNCONSUMED-INPUTS-PROVE-STAGE`: Condition: `into_unconsumed_inputs(self)` consumes `ProveMintInput`, `ProveTransferInput`, `ProveMintPayload`, `ProveTransferPayload`, `DeliveryProofInvocationEnvelope::ProveMint`, or `DeliveryProofInvocationEnvelope::ProveTransfer` on a pre-effect `ValueRefusal` or `PreEffectFailure`.
//!   Decision: destructures `self`, drops public products and any optional `EnvelopeSecretKeyProduct` (zeroizing its private `SecretWrapper` bytes on drop), and moves `witness` and `wrap_coins` intact into `DeliveryProofUnconsumedInputs` without cloning or exposing raw secret bytes (`CD-01`, `CD-02`, `CR-09`). Dependency: none.
//!   Outcome: returns `DeliveryProofUnconsumedInputs` by move holding `witness: Some(witness)`, `credential: None`, `wrap_coins: Some(wrap_coins)`, and `single_use_wrapper: None`.
//! - `BRANCH-INTO-UNCONSUMED-INPUTS-VERIFY-STAGE`: Condition: `into_unconsumed_inputs(self)` consumes `VerifyDeliveryInput`, `VerifyDeliveryPayload`, or `DeliveryProofInvocationEnvelope::Verify`.
//!   Decision: drops public `parameter_set`, `statement`, and `proof` products and constructs an empty recovery bundle via `DeliveryProofUnconsumedInputs::none()`. Dependency: `DeliveryProofUnconsumedInputs::none` from [`crate::error`].
//!   Outcome: returns empty `DeliveryProofUnconsumedInputs` with all four single-use fields set to `None`.
//!
//! Branches (`VerifiedDeliveryBinding::from_statement_view`):
//! - `BRANCH-VERIFIED-BINDING-UNCHAINED-OR-MINT`: Condition: `view` is any `UnchainedLnp22*` (`Cat5` or `Cat3`, `RegimeB` or `RegimeA`) or `ChainedSchnorr*Mint` (`BLS12-381` or `BN254`, `Asset` or `Entitlement`) variant of `DeliveryStatementView`.
//!   Decision: exhaustive `match` extracts `statement_version`, `verifier_form`, `credential_form`, `identity_scope`, `common` (`purpose`, `suite_id`, `chain_id`, `entitlement_contract`, `asset_root`, `parameter_set_digest`, `source_entitlement`, `target_entitlement`, `old_interval`, `new_interval`, `author_principal`, `recipient_principal`, `recipient_pq_key_commitment`, `expiry_unix_seconds`), `recipient_envelope_public_key`, and `new_envelope`, setting `author_envelope_public_key: None`, `previous_envelope_digest: None`, `previous_envelope: None`, and `shared_t3_context_digest: None` (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `DeliveryStatementView::statement_version`, `DeliveryStatementView::verifier_form`, `DeliveryStatementView::credential_form`, and `DeliveryStatementView::identity_scope` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `VerifiedDeliveryBinding` with `None` across chained previous-envelope and conjunctive `T3`-digest fields.
//! - `BRANCH-VERIFIED-BINDING-CHAINED-SCHNORR-TRANSFER`: Condition: `view` is any `ChainedSchnorr*Transfer` (`BLS12-381` or `BN254`, `Asset` or `Entitlement`) variant of `DeliveryStatementView`.
//!   Decision: exhaustive `match` extracts `common`, `recipient_envelope_public_key`, `new_envelope`, and `Some(...)` for `author_envelope_public_key`, `previous_envelope_digest`, and `previous_envelope`, setting `shared_t3_context_digest: None` (`CD-02`, `CR-09`).
//!   Dependency: `DeliveryStatementView::statement_version`, `DeliveryStatementView::verifier_form`, `DeliveryStatementView::credential_form`, and `DeliveryStatementView::identity_scope` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `VerifiedDeliveryBinding` carrying `Some(...)` across all three `E_o`-chaining fields and `shared_t3_context_digest: None`.
//! - `BRANCH-VERIFIED-BINDING-CONJUNCTIVE-ALTERNATIVE-D`: Condition: `view` is any `AlternativeDConjunctive*` (`RegimeBMint`, `RegimeBTransfer`, `RegimeAMint`, or `RegimeATransfer`) variant of `DeliveryStatementView`.
//!   Decision: exhaustive `match` binds `shared_t3_context_digest: Some(shared_t3_context_digest)` alongside `common`, `recipient_envelope_public_key`, and `new_envelope`, setting `author_envelope_public_key`, `previous_envelope_digest`, and `previous_envelope` to `None` on `*Mint` and `Some(...)` on `*Transfer` (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `DeliveryStatementView::statement_version`, `DeliveryStatementView::verifier_form`, `DeliveryStatementView::credential_form`, and `DeliveryStatementView::identity_scope` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `VerifiedDeliveryBinding` carrying `Some(shared_t3_context_digest)` and the mint or transfer envelope-chaining fields.
//!
//! Branches (`proof_form`, `statement_form`, `credential_form`, `operation_kind`, and `matches_output_form` across `ProveMintOutput`, `ProveTransferOutput`, `VerifyDeliveryOutput`, and `DeliveryProofOperationOutput`):
//! - `BRANCH-OUTPUT-PROJECTIONS-AND-FORM-MATCH`: Condition: `proof_form`, `statement_form`, `credential_form`, `operation_kind`, or `matches_output_form(expected)` is evaluated on `ProveMintOutput`, `ProveTransferOutput`, `VerifyDeliveryOutput`, or `DeliveryProofOperationOutput` where `expected` selects `EmittedDeliveryProof` for a mint/transfer output or `VerifiedDelivery` for a verified output with matching `(proof_form, statement_form, credential_form)`.
//!   Decision: exhaustive `match` projects the output's `DeliveryProofOperationKind` and closed descriptors and confirms exact equality against `expected` without reading private canonical product encodings (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `DeliveryProofProduct::form_descriptor` from [`protocol_products::delivery_statements`].
//!   Outcome: returns the projected identifier or descriptor, or `true` from `matches_output_form`.
//! - `BRANCH-OUTPUT-FORM-MISMATCH`: Condition: `matches_output_form(expected)` is evaluated on `ProveMintOutput`, `ProveTransferOutput`, `VerifyDeliveryOutput`, or `DeliveryProofOperationOutput` where `expected` selects the non-matching `DeliveryProofOutputForm` arm or disagrees in `proof_form`, `statement_form`, or `credential_form`.
//!   Decision: exhaustive `match` detects arm or closed-descriptor disagreement against the computed `DeliveryProofOutputForm`.
//!   Dependency: `DeliveryProofProduct::form_descriptor` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `false`.
//!
//! Branches (`std::fmt::Debug`, `std::fmt::Display`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq::eq` across `ProveMintInput`, `ProveTransferInput`, `VerifyDeliveryInput`, `ProveMintPayload`, `ProveTransferPayload`, `VerifyDeliveryPayload`, and `DeliveryProofInvocationEnvelope`):
//! - `BRANCH-DIAGNOSTIC-FORM-DESCRIPTOR-ONLY-RENDERING`: Condition: `ProveMintInput`, `ProveTransferInput`, `VerifyDeliveryInput`, `ProveMintPayload`, `ProveTransferPayload`, `VerifyDeliveryPayload`, or `DeliveryProofInvocationEnvelope` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: renders diagnostic output strictly from `DeliveryProofExecutionContext`, `DeliveryProofOperationKind::name`, and `input_form_set()` closed form-descriptor summaries, never reading, copying, or emitting wrapped secret bytes or variable-length canonical product encodings (`CR-09`).
//!   Dependency: `DeliveryProofOperationKind::name` from [`crate::declaration`], `SecretFormDescriptor::fmt` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], `PrincipalIdFormDescriptor::name`, `EntitlementIdFormDescriptor::name`, and `IntervalIndexFormDescriptor::name` from [`protocol_products::deployment_identity`], `ParameterSetFormDescriptor::name` and `ReissueWitnessFormDescriptor::name` from [`protocol_products::credential_forms`], `WrapCoinsFormDescriptor::name` and `EnvelopeSecretKeyFormDescriptor::name` from [`protocol_products::envelope_and_pop_forms`], `DeliveryStatementFormDescriptor::name` and `DeliveryProofFormDescriptor::name` from [`protocol_products::delivery_statements`], and `std::fmt::Formatter`.
//!   Outcome: writes secret-free form-descriptor diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-SECRET-BEARING-ENVELOPE-TEST-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two instances of `ProveMintInput`, `ProveTransferInput`, `ProveMintPayload`, `ProveTransferPayload`, or `DeliveryProofInvocationEnvelope` are compared via `PartialEq::eq`.
//!   Decision: compares execution context, addressing descriptors, public products (`parameter_set`, `statement`, `proof`), and optional wrapper descriptors alongside test-configuration constant-time equality on `ReissueWitnessProduct`, `WrapCoinsProduct`, and optional `EnvelopeSecretKeyProduct`.
//!   Dependency: `ReissueWitnessProduct::eq` from [`protocol_products::credential_forms`], and `WrapCoinsProduct::eq` and `EnvelopeSecretKeyProduct::eq` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `true` when every variant, descriptor, public product, and secret or single-use product matches in form and content, and `false` when any field differs.

mod bindings_and_outputs;
mod diagnostics_and_equality;
mod interface;
mod interface_outputs_and_port;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_bindings_and_outputs;
#[cfg(test)]
mod test_diagnostics_and_equality;
#[cfg(test)]
mod test_input_form_sets;
#[cfg(test)]
mod test_inputs_and_recovery;

use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProduct;

use crate::declaration::{
    DeliveryProofInputFormSet, DeliveryProofIntervalSlotForms, DeliveryProofOperationKind,
};
use crate::error::{DeliveryProofUnconsumedInputDescriptors, DeliveryProofUnconsumedInputs};

pub use self::interface::{
    DeliveryProofAddressingForms, DeliveryProofExecutionContext, DeliveryProofInvocationEnvelope,
    DeliveryProofOperationOutput, DeliveryProofPortBox, DeliveryProofPortRef, IDeliveryProofPort,
    ProveMintInput, ProveMintOutput, ProveMintParams, ProveMintPayload, ProveMintPortFuture,
    ProveMintPortReturn, ProveTransferInput, ProveTransferOutput, ProveTransferParams,
    ProveTransferPayload, ProveTransferPortFuture, ProveTransferPortReturn,
    VerifiedDeliveryBinding, VerifyDeliveryInput, VerifyDeliveryOutput, VerifyDeliveryParams,
    VerifyDeliveryPayload, VerifyDeliveryPortFuture, VerifyDeliveryPortReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeliveryProofAddressingFormsOverrides, DeliveryProofExecutionContextOverrides,
    ProveMintInputOverrides, ProveMintParamsOverrides, ProveMintPayloadOverrides,
    ProveTransferInputOverrides, ProveTransferParamsOverrides, ProveTransferPayloadOverrides,
    VerifyDeliveryInputOverrides, VerifyDeliveryParamsOverrides, VerifyDeliveryPayloadOverrides,
    build_delivery_proof_addressing_forms, build_delivery_proof_execution_context,
    build_prove_mint_input, build_prove_mint_params, build_prove_mint_payload,
    build_prove_transfer_input, build_prove_transfer_params, build_prove_transfer_payload,
    build_verify_delivery_input, build_verify_delivery_params, build_verify_delivery_payload,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_outputs::{
    ProveMintOutputOverrides, ProveTransferOutputOverrides, VerifiedDeliveryBindingOverrides,
    VerifyDeliveryOutputOverrides, build_prove_mint_output, build_prove_transfer_output,
    build_verified_delivery_binding, build_verify_delivery_output,
};

impl DeliveryProofAddressingForms {
    /// Maps `(principal_form, entitlement_form, purpose)` onto canonical `(old_interval_form, new_interval_form)` descriptors (`CD-01`, `CD-02`).
    #[must_use]
    pub const fn for_purpose(
        principal_form: PrincipalIdFormDescriptor,
        entitlement_form: EntitlementIdFormDescriptor,
        purpose: DeliveryPurpose,
    ) -> Self {
        let interval_forms = match purpose {
            DeliveryPurpose::Mint => DeliveryProofIntervalSlotForms {
                old_interval_form: IntervalIndexFormDescriptor::GenesisZero,
                new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
            },
            DeliveryPurpose::Grant => DeliveryProofIntervalSlotForms {
                old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
            },
            DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
                DeliveryProofIntervalSlotForms {
                    old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                    new_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                }
            }
        };
        Self {
            principal_form,
            entitlement_form,
            interval_forms,
        }
    }
}

const fn operation_kinds_equal(
    left: DeliveryProofOperationKind,
    right: DeliveryProofOperationKind,
) -> bool {
    match (left, right) {
        (DeliveryProofOperationKind::ProveMint, DeliveryProofOperationKind::ProveMint)
        | (DeliveryProofOperationKind::ProveTransfer, DeliveryProofOperationKind::ProveTransfer)
        | (DeliveryProofOperationKind::Verify, DeliveryProofOperationKind::Verify) => true,
        (
            DeliveryProofOperationKind::ProveMint,
            DeliveryProofOperationKind::ProveTransfer | DeliveryProofOperationKind::Verify,
        )
        | (
            DeliveryProofOperationKind::ProveTransfer,
            DeliveryProofOperationKind::ProveMint | DeliveryProofOperationKind::Verify,
        )
        | (
            DeliveryProofOperationKind::Verify,
            DeliveryProofOperationKind::ProveMint | DeliveryProofOperationKind::ProveTransfer,
        ) => false,
    }
}

impl ProveMintParams {
    /// Returns the fixed [`DeliveryProofOperationKind::ProveMint`] expected by [`IDeliveryProofPort::prove_mint`].
    #[must_use]
    pub const fn expected_operation() -> DeliveryProofOperationKind {
        DeliveryProofOperationKind::ProveMint
    }

    /// Checks whether `self.plan_params.operation` equals [`Self::expected_operation`].
    #[must_use]
    pub const fn matches_expected_operation(self) -> bool {
        operation_kinds_equal(self.plan_params.operation, Self::expected_operation())
    }
}

impl ProveTransferParams {
    /// Returns the fixed [`DeliveryProofOperationKind::ProveTransfer`] expected by [`IDeliveryProofPort::prove_transfer`].
    #[must_use]
    pub const fn expected_operation() -> DeliveryProofOperationKind {
        DeliveryProofOperationKind::ProveTransfer
    }

    /// Checks whether `self.plan_params.operation` equals [`Self::expected_operation`].
    #[must_use]
    pub const fn matches_expected_operation(self) -> bool {
        operation_kinds_equal(self.plan_params.operation, Self::expected_operation())
    }
}

impl VerifyDeliveryParams {
    /// Returns the fixed [`DeliveryProofOperationKind::Verify`] expected by [`IDeliveryProofPort::verify`].
    #[must_use]
    pub const fn expected_operation() -> DeliveryProofOperationKind {
        DeliveryProofOperationKind::Verify
    }

    /// Checks whether `self.plan_params.operation` equals [`Self::expected_operation`].
    #[must_use]
    pub const fn matches_expected_operation(self) -> bool {
        operation_kinds_equal(self.plan_params.operation, Self::expected_operation())
    }
}

impl ProveMintInput {
    /// Projects the closed [`DeliveryProofInputFormSet`] across public products, addressing descriptors, and single-use mint wrappers without consuming `self`.
    #[must_use]
    pub fn input_form_set(&self) -> DeliveryProofInputFormSet {
        DeliveryProofInputFormSet {
            parameter_set_form: self.parameter_set.form_descriptor(),
            statement_form: self.statement.form_descriptor(),
            principal_form: self.addressing_forms.principal_form,
            entitlement_form: self.addressing_forms.entitlement_form,
            interval_forms: self.addressing_forms.interval_forms,
            single_use_witness_form: Some(self.witness.form_descriptor()),
            witness_single_use_descriptor: self.witness_single_use_descriptor,
            single_use_wrap_coins_form: Some(self.wrap_coins.form_descriptor()),
            wrap_coins_single_use_descriptor: self.wrap_coins_single_use_descriptor,
            author_envelope_secret_key_form: None,
            author_secret_descriptor: None,
            delivery_proof_form: None,
        }
    }

    /// Projects [`DeliveryProofUnconsumedInputDescriptors`] for the single-use mint witness and wrap-coins wrappers without consuming `self`.
    #[must_use]
    pub fn unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors {
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: Some(self.witness.form_descriptor()),
            credential_form: None,
            wrap_coins_form: Some(self.wrap_coins.form_descriptor()),
            single_use_wrapper_form: None,
        }
    }

    /// Consumes `self`, drops public products, and moves single-use `witness` and `wrap_coins` intact into [`DeliveryProofUnconsumedInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs {
        let Self {
            parameter_set: _,
            statement: _,
            addressing_forms: _,
            witness,
            witness_single_use_descriptor: _,
            wrap_coins,
            wrap_coins_single_use_descriptor: _,
        } = self;
        DeliveryProofUnconsumedInputs {
            witness: Some(witness),
            credential: None,
            wrap_coins: Some(wrap_coins),
            single_use_wrapper: None,
        }
    }
}

impl ProveMintPayload {
    /// Projects the closed [`DeliveryProofInputFormSet`] from `self.input` without consuming `self`.
    #[must_use]
    pub fn input_form_set(&self) -> DeliveryProofInputFormSet {
        self.input.input_form_set()
    }

    /// Projects [`DeliveryProofUnconsumedInputDescriptors`] from `self.input` without consuming `self`.
    #[must_use]
    pub fn unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors {
        self.input.unconsumed_input_descriptors()
    }

    /// Consumes `self` and moves unconsumed single-use mint inputs into [`DeliveryProofUnconsumedInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs {
        self.input.into_unconsumed_inputs()
    }
}

impl ProveTransferInput {
    /// Projects the closed [`DeliveryProofInputFormSet`] across public products, addressing descriptors, single-use transfer wrappers, and optional author envelope secret key without consuming `self`.
    #[must_use]
    pub fn input_form_set(&self) -> DeliveryProofInputFormSet {
        DeliveryProofInputFormSet {
            parameter_set_form: self.parameter_set.form_descriptor(),
            statement_form: self.statement.form_descriptor(),
            principal_form: self.addressing_forms.principal_form,
            entitlement_form: self.addressing_forms.entitlement_form,
            interval_forms: self.addressing_forms.interval_forms,
            single_use_witness_form: Some(self.witness.form_descriptor()),
            witness_single_use_descriptor: self.witness_single_use_descriptor,
            single_use_wrap_coins_form: Some(self.wrap_coins.form_descriptor()),
            wrap_coins_single_use_descriptor: self.wrap_coins_single_use_descriptor,
            author_envelope_secret_key_form: self
                .author_envelope_secret_key
                .as_ref()
                .map(EnvelopeSecretKeyProduct::form_descriptor),
            author_secret_descriptor: self.author_secret_descriptor,
            delivery_proof_form: None,
        }
    }

    /// Projects [`DeliveryProofUnconsumedInputDescriptors`] for the single-use transfer witness and wrap-coins wrappers without consuming `self`.
    #[must_use]
    pub fn unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors {
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: Some(self.witness.form_descriptor()),
            credential_form: None,
            wrap_coins_form: Some(self.wrap_coins.form_descriptor()),
            single_use_wrapper_form: None,
        }
    }

    /// Consumes `self`, drops public products and zeroize-scrubs any `author_envelope_secret_key`, and moves single-use `witness` and `wrap_coins` intact into [`DeliveryProofUnconsumedInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs {
        let Self {
            parameter_set: _,
            statement: _,
            addressing_forms: _,
            witness,
            witness_single_use_descriptor: _,
            wrap_coins,
            wrap_coins_single_use_descriptor: _,
            author_envelope_secret_key: _,
            author_secret_descriptor: _,
        } = self;
        DeliveryProofUnconsumedInputs {
            witness: Some(witness),
            credential: None,
            wrap_coins: Some(wrap_coins),
            single_use_wrapper: None,
        }
    }
}

impl ProveTransferPayload {
    /// Projects the closed [`DeliveryProofInputFormSet`] from `self.input` without consuming `self`.
    #[must_use]
    pub fn input_form_set(&self) -> DeliveryProofInputFormSet {
        self.input.input_form_set()
    }

    /// Projects [`DeliveryProofUnconsumedInputDescriptors`] from `self.input` without consuming `self`.
    #[must_use]
    pub fn unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors {
        self.input.unconsumed_input_descriptors()
    }

    /// Consumes `self` and moves unconsumed single-use transfer inputs into [`DeliveryProofUnconsumedInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs {
        self.input.into_unconsumed_inputs()
    }
}

impl VerifyDeliveryInput {
    /// Projects the closed [`DeliveryProofInputFormSet`] across public parameter-set, statement, addressing, and delivery-proof descriptors with empty secret and single-use slots.
    #[must_use]
    pub fn input_form_set(&self) -> DeliveryProofInputFormSet {
        DeliveryProofInputFormSet {
            parameter_set_form: self.parameter_set.form_descriptor(),
            statement_form: self.statement.form_descriptor(),
            principal_form: self.addressing_forms.principal_form,
            entitlement_form: self.addressing_forms.entitlement_form,
            interval_forms: self.addressing_forms.interval_forms,
            single_use_witness_form: None,
            witness_single_use_descriptor: None,
            single_use_wrap_coins_form: None,
            wrap_coins_single_use_descriptor: None,
            author_envelope_secret_key_form: None,
            author_secret_descriptor: None,
            delivery_proof_form: Some(self.proof.form_descriptor()),
        }
    }

    /// Returns empty [`DeliveryProofUnconsumedInputDescriptors`] because verification consumes zero single-use wrappers.
    #[must_use]
    pub const fn unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors {
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: None,
            credential_form: None,
            wrap_coins_form: None,
            single_use_wrapper_form: None,
        }
    }

    /// Consumes `self`, drops public products, and returns [`DeliveryProofUnconsumedInputs::none`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs {
        let Self {
            parameter_set: _,
            statement: _,
            addressing_forms: _,
            proof: _,
        } = self;
        DeliveryProofUnconsumedInputs::none()
    }
}

impl VerifyDeliveryPayload {
    /// Projects the closed [`DeliveryProofInputFormSet`] from `self.input` without consuming `self`.
    #[must_use]
    pub fn input_form_set(&self) -> DeliveryProofInputFormSet {
        self.input.input_form_set()
    }

    /// Returns empty [`DeliveryProofUnconsumedInputDescriptors`] from `self.input` without consuming `self`.
    #[must_use]
    pub const fn unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors {
        self.input.unconsumed_input_descriptors()
    }

    /// Consumes `self` and returns [`DeliveryProofUnconsumedInputs::none`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs {
        self.input.into_unconsumed_inputs()
    }
}

impl DeliveryProofInvocationEnvelope {
    /// Projects the [`DeliveryProofOperationKind`] targeted by this invocation envelope variant.
    #[must_use]
    pub const fn operation_kind(&self) -> DeliveryProofOperationKind {
        match self {
            Self::ProveMint(_) => DeliveryProofOperationKind::ProveMint,
            Self::ProveTransfer(_) => DeliveryProofOperationKind::ProveTransfer,
            Self::Verify(_) => DeliveryProofOperationKind::Verify,
        }
    }

    /// Projects the closed [`DeliveryProofInputFormSet`] across the active operation arm without consuming `self`.
    #[must_use]
    pub fn input_form_set(&self) -> DeliveryProofInputFormSet {
        match self {
            Self::ProveMint(input) => input.input_form_set(),
            Self::ProveTransfer(input) => input.input_form_set(),
            Self::Verify(input) => input.input_form_set(),
        }
    }

    /// Projects [`DeliveryProofUnconsumedInputDescriptors`] across the active operation arm without consuming `self`.
    #[must_use]
    pub fn unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors {
        match self {
            Self::ProveMint(input) => input.unconsumed_input_descriptors(),
            Self::ProveTransfer(input) => input.unconsumed_input_descriptors(),
            Self::Verify(input) => input.unconsumed_input_descriptors(),
        }
    }

    /// Consumes `self` and moves any single-use proving wrappers intact into [`DeliveryProofUnconsumedInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs {
        match self {
            Self::ProveMint(input) => input.into_unconsumed_inputs(),
            Self::ProveTransfer(input) => input.into_unconsumed_inputs(),
            Self::Verify(input) => input.into_unconsumed_inputs(),
        }
    }
}
