//! Delivery-proof cross-slot form acceptance for pre-run DAG fold admission and pre-decode receipt validation over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`].
//!
//! This pure in-process family-port folder depends on [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and the five [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`] shared-product folders, with zero sibling `error` or `port` dependencies, zero process-boundary handles, and zero concrete, vendor, or algebraic-capability types.
//! It owns the single `proof-port` family acceptance function `accept_delivery_proof_forms` and its distinct `DeliveryProofCompositionRefusal` error surface (separate from runtime family value refusals), enforcing member-declaration, KEM `CredentialForm` and `IdentityScope` (including refusing holder-assisted `DeliveryPurpose::Grant` authorship and verification under `IdentityScope::Entitlement`), recipient `EnvelopeAlgebraIdentifier` (isolating and refusing `Q17g` pairwise device-pairing algebras), `SuiteChainFormsIdentifier` principal/entitlement addressing widths and purpose interval transitions, wrapper custody/byte-ceiling expectations, compatibility-suite pairing collaborators, and `VerifierForm` (`LNP22` `1`-step unchained `E_n`, `Alternative D` conjunctive shared-`T3`-digest, and classical `E_o`-chained Schnorr) agreement across slots while computing output statement and proof form descriptors without inspecting runtime payload bytes.
//!
//! Requirements:
//! - `CR-09`
//! - `IC-05`
//! - `S32`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Standalone four-slot acceptance signature, input/companion form bundles, and admitted output record (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), with direct named two-arm return alias `DeliveryProofAcceptanceReturn` (`Result<DeliveryProofAcceptedForms, DeliveryProofCompositionRefusal>`, carrying zero per-function return wrapper) and function-pointer alias `DeliveryProofAcceptanceFn` (`fn(&DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceParams, DeliveryProofAcceptancePayload) -> DeliveryProofAcceptanceReturn`) in `interface.rs`:
//!   - `DeliveryProofAcceptanceDeps` (`Copy`, fieldless struct holding zero port handles because form acceptance is deterministic over declarations, plan parameters, and form descriptors alone).
//!   - `DeliveryProofAcceptanceParams` (`{ pub declaration: DeliveryProofMemberDeclaration, pub plan_params: DeliveryProofStagePlanParams }` over `DeliveryProofMemberDeclaration` and `DeliveryProofStagePlanParams` from [`crate::declaration`]).
//!   - `DeliveryProofCompanionForms` (`Copy`, cross-family companion descriptor bundle over [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`]):
//!     - Suite and KEM fields: `pub compatibility_statement_form: CompatibilityStatementFormDescriptor`, `pub kem_construction: SuiteKemConstructionIdentifier`, `pub kem_credential_form: CredentialForm`, `pub kem_identity_scope: IdentityScope`, and `pub kem_capability_choice: AlgebraicCapabilityChoice`.
//!     - Recipient-envelope fields: `pub envelope_construction: SuiteEnvelopeConstructionIdentifier`, `pub envelope_algebra: EnvelopeAlgebraIdentifier`, `pub recipient_public_key_form: EnvelopePublicKeyFormDescriptor`, and `pub envelope_form: EnvelopeProductFormDescriptor`.
//!     - Proof, chain-forms, ledger-verifier, and collaborator fields: `pub proof_construction: SuiteProofConstructionIdentifier`, `pub chain_forms: SuiteChainFormsIdentifier`, `pub chain_principal_form: PrincipalIdFormDescriptor`, `pub chain_entitlement_form: EntitlementIdFormDescriptor`, `pub ledger_statement_version: DeliveryStatementVersion`, `pub ledger_verifier_form: VerifierForm`, `pub hash_to_scalar: Option<SuiteHashToScalarIdentifier>`, and `pub target_group_encoding: Option<SuiteTargetGroupEncodingIdentifier>`.
//!   - `DeliveryProofAcceptancePayload` (`Copy`, `{ pub input_forms: DeliveryProofInputFormSet, pub companion_forms: Option<DeliveryProofCompanionForms> }` over `DeliveryProofInputFormSet` from [`crate::declaration`]):
//!     - Rationale: pre-run DAG fold admission supplies `companion_forms: Some(...)` to check cross-family KEM, recipient-envelope, chain-forms, ledger-verifier, and compatibility-suite collaborator agreement before variable-length lattice encodings have a single runtime byte length, while pre-decode concrete receipt validation passes received product descriptors (`companion_forms: None`) and optional wrapper-level `SingleUseFormDescriptor` / `SecretFormDescriptor` custody descriptors through the same single family acceptance entrypoint without duplicating slot checks across fold and receipt paths.
//!   - `DeliveryProofAcceptedForms` (admitted stage, suite, wrapper-custody, and output form record):
//!     - Stage, suite, and soundness fields: `pub slot_profile: DeliveryProofSlotProfile`, `pub compatibility_statement_form: CompatibilityStatementFormDescriptor`, `pub kem_construction: SuiteKemConstructionIdentifier`, `pub envelope_construction: SuiteEnvelopeConstructionIdentifier`, `pub proof_construction: SuiteProofConstructionIdentifier`, `pub capability_choice: AlgebraicCapabilityChoice`, `pub identity_scope: IdentityScope`, `pub envelope_algebra: EnvelopeAlgebraIdentifier`, `pub statement_version: DeliveryStatementVersion`, `pub chaining_mode: DeliveryProofChainingMode`, `pub soundness_mode: DeliveryProofSoundnessMode`, `pub lnp22_soundness_profile: Option<Lnp22QromSoundnessProfile>`, `pub hash_to_scalar: Option<SuiteHashToScalarIdentifier>`, and `pub target_group_encoding: Option<SuiteTargetGroupEncodingIdentifier>`.
//!     - Accepted wrapper-descriptor and execution-posture fields: `pub accepted_witness_single_use_descriptor: Option<SingleUseFormDescriptor>`, `pub accepted_wrap_coins_single_use_descriptor: Option<SingleUseFormDescriptor>`, `pub accepted_author_secret_descriptor: Option<SecretFormDescriptor>`, `pub finality_posture: DeliveryProofFinalityPosture`, and `pub requires_prover_entropy: bool`.
//!     - Stage, output, and identity projections: `const fn member_identifier(&self) -> DeliveryProofIdentifier`, `const fn plan_params(&self) -> DeliveryProofStagePlanParams`, `const fn slot_profile(&self) -> &DeliveryProofSlotProfile`, `const fn output_form(&self) -> DeliveryProofOutputForm`, `const fn statement_form(&self) -> DeliveryStatementFormDescriptor`, `const fn proof_form(&self) -> DeliveryProofFormDescriptor`, `const fn verifier_form(&self) -> VerifierForm`, `const fn statement_version(&self) -> DeliveryStatementVersion`, `const fn credential_form(&self) -> CredentialForm`, `const fn identity_scope(&self) -> IdentityScope`, `const fn capability_choice(&self) -> AlgebraicCapabilityChoice`, and `const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier`.
//!     - Chain, chaining, posture, constraint, inheritance, and companion projections: `const fn chain_forms(&self) -> SuiteChainFormsIdentifier`, `const fn principal_form(&self) -> PrincipalIdFormDescriptor`, `const fn entitlement_form(&self) -> EntitlementIdFormDescriptor`, `const fn interval_forms(&self) -> DeliveryProofIntervalSlotForms`, `const fn chains_previous_envelope(&self) -> bool`, `const fn carries_shared_t3_context_digest(&self) -> bool`, `const fn consumes_single_use_inputs(&self) -> bool`, `const fn crash_repetition_policy(&self) -> DeliveryProofCrashRepetitionPolicy`, `const fn cross_slot_constraints(&self) -> &BTreeSet<DeliveryProofCrossSlotConstraint>`, `const fn collaborator_expectations(&self) -> &BTreeSet<DeliveryProofCollaboratorExpectation>`, `const fn output_inheritance(&self) -> &BTreeSet<DeliveryProofOutputInheritance>`, and `const fn expected_companion_forms(&self) -> DeliveryProofCompanionForms`.
//!   - Primary acceptance function `accept_delivery_proof_forms(deps: &DeliveryProofAcceptanceDeps, params: DeliveryProofAcceptanceParams, payload: DeliveryProofAcceptancePayload) -> DeliveryProofAcceptanceReturn`.
//! - Uniquely owned secret-free thread-safe composition refusal `DeliveryProofCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero closed-set text strings, and zero raw secret bytes, distinct from `DeliveryProofError` runtime value refusals):
//!   - Declaration and public-slot variants: `StageDeclaration(DeliveryProofDeclarationError)` (surfaced intact via `std::error::Error::source`), `ParameterSetFormMismatch { expected_form: ParameterSetFormDescriptor, actual_form: ParameterSetFormDescriptor }`, `DeliveryStatementFormMismatch { expected_form: DeliveryStatementFormDescriptor, actual_form: DeliveryStatementFormDescriptor }`, `PrincipalFormMismatch { chain_forms: SuiteChainFormsIdentifier, expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, `EntitlementFormMismatch { chain_forms: SuiteChainFormsIdentifier, expected_form: EntitlementIdFormDescriptor, actual_form: EntitlementIdFormDescriptor }`, and `IntervalSlotFormsMismatch { purpose: DeliveryPurpose, expected_forms: DeliveryProofIntervalSlotForms, actual_forms: DeliveryProofIntervalSlotForms }`.
//!   - Operation-slot, pairwise-isolation, and product-form variants: `MissingRequiredInputSlot { operation: DeliveryProofOperationKind, slot: DeliveryProofInputSlot }`, `UnexpectedInputSlot { operation: DeliveryProofOperationKind, slot: DeliveryProofInputSlot }`, `NonRecipientEnvelopeAlgebra { slot: DeliveryProofInputSlot, actual_algebra: EnvelopeAlgebraIdentifier }`, `WitnessFormMismatch { expected_form: ReissueWitnessFormDescriptor, actual_form: ReissueWitnessFormDescriptor }`, `WrapCoinsFormMismatch { expected_form: WrapCoinsFormDescriptor, actual_form: WrapCoinsFormDescriptor }`, `AuthorSecretKeyFormMismatch { expected_form: EnvelopeSecretKeyFormDescriptor, actual_form: EnvelopeSecretKeyFormDescriptor }`, and `DeliveryProofFormMismatch { expected_form: DeliveryProofFormDescriptor, actual_form: DeliveryProofFormDescriptor }`.
//!   - Wrapper-custody variants: `WrapperByteLengthOutOfBounds { slot: DeliveryProofInputSlot, min_bytes: usize, max_bytes: usize, actual_bytes: usize }`, `SingleUseWrapperDescriptorMismatch { slot: DeliveryProofInputSlot, expected_descriptor: SingleUseFormDescriptor, actual_descriptor: SingleUseFormDescriptor }`, and `AuthorSecretDescriptorMismatch { expected_descriptor: SecretFormDescriptor, actual_descriptor: SecretFormDescriptor }`.
//!   - Companion KEM and envelope variants:
//!     - `CompanionKemMismatch { expected_construction: SuiteKemConstructionIdentifier, actual_construction: SuiteKemConstructionIdentifier, expected_credential_form: CredentialForm, actual_credential_form: CredentialForm, expected_identity_scope: IdentityScope, actual_identity_scope: IdentityScope, expected_capability_choice: AlgebraicCapabilityChoice, actual_capability_choice: AlgebraicCapabilityChoice }`.
//!     - `CompanionEnvelopeMismatch { expected_construction: SuiteEnvelopeConstructionIdentifier, actual_construction: SuiteEnvelopeConstructionIdentifier, expected_algebra: EnvelopeAlgebraIdentifier, actual_algebra: EnvelopeAlgebraIdentifier, expected_public_key_form: EnvelopePublicKeyFormDescriptor, actual_public_key_form: EnvelopePublicKeyFormDescriptor, expected_envelope_form: EnvelopeProductFormDescriptor, actual_envelope_form: EnvelopeProductFormDescriptor }`.
//!   - Companion chain-forms, ledger-verifier, and compatibility-suite collaborator variants:
//!     - `CompanionChainOrVerifierMismatch { expected_chain_forms: SuiteChainFormsIdentifier, actual_chain_forms: SuiteChainFormsIdentifier, expected_principal_form: PrincipalIdFormDescriptor, actual_principal_form: PrincipalIdFormDescriptor, expected_entitlement_form: EntitlementIdFormDescriptor, actual_entitlement_form: EntitlementIdFormDescriptor, expected_statement_version: DeliveryStatementVersion, actual_statement_version: DeliveryStatementVersion, expected_verifier_form: VerifierForm, actual_verifier_form: VerifierForm }`.
//!     - `CompanionSuiteCollaboratorMismatch { expected_statement_form: CompatibilityStatementFormDescriptor, actual_statement_form: CompatibilityStatementFormDescriptor, expected_proof_construction: SuiteProofConstructionIdentifier, actual_proof_construction: SuiteProofConstructionIdentifier, expected_hash_to_scalar: Option<SuiteHashToScalarIdentifier>, actual_hash_to_scalar: Option<SuiteHashToScalarIdentifier>, expected_target_group_encoding: Option<SuiteTargetGroupEncodingIdentifier>, actual_target_group_encoding: Option<SuiteTargetGroupEncodingIdentifier> }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Grouped acceptance-case record `DeliveryProofAcceptanceCase` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub params: DeliveryProofAcceptanceParams, pub payload: DeliveryProofAcceptancePayload }`) pairing coherent stage acceptance inputs without inline tuples.
//!   - Owned-object `Overrides` and `build_*` builders (`DeliveryProofAcceptanceDepsOverrides`, `build_delivery_proof_acceptance_deps`, `DeliveryProofCompanionFormsOverrides`, `build_delivery_proof_companion_forms`, `DeliveryProofAcceptanceParamsOverrides`, `build_delivery_proof_acceptance_params`, `DeliveryProofAcceptancePayloadOverrides`, `build_delivery_proof_acceptance_payload`, `DeliveryProofAcceptedFormsOverrides`, `build_delivery_proof_accepted_forms`, `DeliveryProofAcceptanceCaseOverrides`, `build_delivery_proof_acceptance_case`) and standalone function mock `mock_accept_delivery_proof_forms`.
//!   - Multi-sample seeded `proptest` strategy alias `DeliveryProofAcceptanceCaseStrategy` (`proptest::strategy::BoxedStrategy<DeliveryProofAcceptanceCase>`) with `arb_admitted_delivery_proof_acceptance_case_for_member(identifier: DeliveryProofIdentifier) -> DeliveryProofAcceptanceCaseStrategy` and `arb_admitted_delivery_proof_acceptance_case() -> DeliveryProofAcceptanceCaseStrategy` covering all seven `DeliveryProofIdentifier` members across every admitted `(DeliveryProofOperationKind, DeliveryPurpose, VerifierForm, CredentialForm, SuiteChainFormsIdentifier)` stage combination, optional `DeliveryProofCompanionForms`, and optional wrapper-custody descriptors.
//!
//! Branches (`accept_delivery_proof_forms`):
//! - `BRANCH-ACCEPT-STAGE-DECLARATION-REFUSED`:
//!   Condition: `params.declaration.resolve_slot_profile(params.plan_params)` returns `Err(error)` because `plan_params.verifier_form`, `plan_params.credential_form`, or `plan_params.chain_forms` lies outside `params.declaration`, `(verifier_form, credential_form)` disagrees across NIST category or algebra, `(plan_params.operation, plan_params.purpose)` is disallowed, or `plan_params.purpose == DeliveryPurpose::Grant` targets `IdentityScope::Entitlement` (`BonehBoyen*Entitlement` or `AlternativeDDualEntitlement`).
//!   Decision: refuses incompatible stage plan parameters and holder-assisted `Grant` under `IdentityScope::Entitlement` before inspecting input or companion slot descriptors (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `DeliveryProofMemberDeclaration::resolve_slot_profile` from [`crate::declaration`].
//!   Outcome: surfaces `error` intact as `Err(DeliveryProofCompositionRefusal::StageDeclaration(error))`.
//! - `BRANCH-ACCEPT-PARAMETER-SET-FORM-MISMATCH`:
//!   Condition: `slot_profile` resolves, and `payload.input_forms.parameter_set_form != slot_profile.parameter_set_form` (or is absent from `params.declaration.admitted_parameter_set_forms()`).
//!   Decision: refuses `ParameterSet` slot descriptor disagreeing with the resolved `CredentialForm`, NIST lattice category, curve, or `IdentityScope` (`CR-09`, `IC-05`).
//!   Dependency: `DeliveryProofMemberDeclaration::admitted_parameter_set_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::ParameterSetFormMismatch { expected_form: slot_profile.parameter_set_form, actual_form: payload.input_forms.parameter_set_form })`.
//! - `BRANCH-ACCEPT-STATEMENT-FORM-MISMATCH`:
//!   Condition: `parameter_set_form` matches, and `payload.input_forms.statement_form != slot_profile.statement_form` (or is absent from `params.declaration.admitted_statement_forms()`).
//!   Decision: refuses `DeliveryStatement` slot descriptor disagreeing with `VerifierForm`, `DeliveryStatementVersion` (`UnchainedLnp22`, `AlternativeDConjunctive`, or `ChainedSchnorr`), `CredentialForm`, or `DeliveryPurpose` mint/transfer sub-frame layout (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `DeliveryProofMemberDeclaration::admitted_statement_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::DeliveryStatementFormMismatch { expected_form: slot_profile.statement_form, actual_form: payload.input_forms.statement_form })`.
//! - `BRANCH-ACCEPT-PRINCIPAL-FORM-MISMATCH`:
//!   Condition: `parameter_set_form` and `statement_form` match, and `payload.input_forms.principal_form != slot_profile.principal_form` (or is absent from `params.declaration.admitted_principal_forms()`).
//!   Decision: refuses principal-width descriptor (`EvmBytes20` vs `ProtocolBytes64`) disagreeing with `params.plan_params.chain_forms` (`CR-09`, `IC-05`).
//!   Dependency: `DeliveryProofMemberDeclaration::admitted_principal_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::PrincipalFormMismatch { chain_forms: params.plan_params.chain_forms, expected_form: slot_profile.principal_form, actual_form: payload.input_forms.principal_form })`.
//! - `BRANCH-ACCEPT-ENTITLEMENT-FORM-MISMATCH`:
//!   Condition: `parameter_set_form`, `statement_form`, and `principal_form` match, and `payload.input_forms.entitlement_form != slot_profile.entitlement_form` (or is absent from `params.declaration.admitted_entitlement_forms()`).
//!   Decision: refuses entitlement-width descriptor (`EvmUint256` vs `ProtocolBytes64`) disagreeing with `params.plan_params.chain_forms` (`CR-09`, `IC-05`).
//!   Dependency: `DeliveryProofMemberDeclaration::admitted_entitlement_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::EntitlementFormMismatch { chain_forms: params.plan_params.chain_forms, expected_form: slot_profile.entitlement_form, actual_form: payload.input_forms.entitlement_form })`.
//! - `BRANCH-ACCEPT-INTERVAL-FORMS-MISMATCH`:
//!   Condition: public parameter-set, statement, principal, and entitlement forms match, and `payload.input_forms.interval_forms != slot_profile.interval_forms`.
//!   Decision: refuses `(old_interval_form, new_interval_form)` disagreeing with `params.plan_params.purpose` (`(GenesisZero, GenesisZero)` for `Mint`, `(UnconstrainedU64, GenesisZero)` for `Grant`, `(UnconstrainedU64, PostGenesisPositive)` for `Resale` and `Replacement`, `CR-09`, `IC-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::IntervalSlotFormsMismatch { purpose: params.plan_params.purpose, expected_forms: slot_profile.interval_forms, actual_forms: payload.input_forms.interval_forms })`.
//! - `BRANCH-ACCEPT-MISSING-REQUIRED-SLOT`:
//!   Condition: mandatory public forms match, and when operation-conditioned slots are inspected in closed `DeliveryProofInputSlot` order (`SingleUseWitness`, `SingleUseWrapCoins`, `AuthorEnvelopeSecretKey`, `DeliveryProof`) after confirming no earlier slot in that sequence failed, a slot required by `slot_profile` (`SingleUseWitness` or `SingleUseWrapCoins` on `ProveMint`/`ProveTransfer`; `AuthorEnvelopeSecretKey` on `E_o`-chained `Schnorr*` and `Alternative D` `DualLnp22SchnorrBls12_381` `ProveTransfer`; `DeliveryProof` on `Verify`) is `None`.
//!   Decision: refuses incomplete stage compositions or receipts lacking a required single-use witness, wrap-coins, chained-transfer author envelope secret key, or verification proof product (`CR-09`, `IC-05`, `S32`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::MissingRequiredInputSlot { operation: params.plan_params.operation, slot })`.
//! - `BRANCH-ACCEPT-UNEXPECTED-FORBIDDEN-SLOT`:
//!   Condition: mandatory public forms match, and in `DeliveryProofInputSlot` order (`SingleUseWitness`, `SingleUseWrapCoins`, `AuthorEnvelopeSecretKey`, `DeliveryProof`), a slot omitted from `slot_profile` carries `Some(...)` on its product form or wrapper descriptor (`SingleUseWitness` or `SingleUseWrapCoins` on `Verify`; `AuthorEnvelopeSecretKey` on `ProveMint`, `Verify`, or `1`-step unchained `Lnp22VeCat5`/`Lnp22VeCat3` `ProveTransfer`; `DeliveryProof` on `ProveMint` or `ProveTransfer`).
//!   Decision: enforces least-authority slot isolation so stateless `Verify` stages never receive secret material and `1`-step unchained `LNP22` `ProveTransfer` stages never receive custody-protected `RecipientEnvelopeSecret` keys (`CR-09`, `IC-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::UnexpectedInputSlot { operation: params.plan_params.operation, slot })`.
//! - `BRANCH-ACCEPT-NON-RECIPIENT-ENVELOPE-ALGEBRA-REFUSED`:
//!   Condition: mandatory public forms match, and `single_use_wrap_coins_form` on `SingleUseWrapCoins`, `author_envelope_secret_key_form` on `AuthorEnvelopeSecretKey`, or `companion_forms` (`envelope_algebra`, `recipient_public_key_form`, or `envelope_form`, reported under `DeliveryProofInputSlot::DeliveryStatement`) carries an `EnvelopeAlgebraIdentifier` with `!algebra.is_recipient_delivery_algebra()` (`MlKem1024Pairwise` or `MlKem1024P384Pairwise`), ahead of form-equality checks on that slot.
//!   Decision: isolates `Q17g` pairwise reader-pairing ephemeral transport artifacts from settlement delivery-proof slots so pairwise sync keys or coins never alias recipient delivery material (`IC-05`).
//!   Dependency: `WrapCoinsFormDescriptor::envelope_algebra`, `EnvelopeSecretKeyFormDescriptor::envelope_algebra`, `EnvelopePublicKeyFormDescriptor::envelope_algebra`, `EnvelopeProductFormDescriptor::envelope_algebra`, and `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra { slot, actual_algebra })`.
//! - `BRANCH-ACCEPT-WITNESS-FORM-MISMATCH`:
//!   Condition: `slot_profile.witness_slot` is `Some(expectation)`, `payload.input_forms.single_use_witness_form` is `Some(actual_form)`, and `actual_form != expectation.witness_form` (or is absent from `admitted_mint_witness_forms` on `ProveMint` / `admitted_transfer_witness_forms` on `ProveTransfer`).
//!   Decision: refuses single-use KEM witness descriptors disagreeing on `CredentialForm`, NIST category, `IdentityScope`, or `WitnessOrigin` (`MintIssuance` vs `TransferReissue`, `CR-09`, `IC-05`, `S32`).
//!   Dependency: `DeliveryProofMemberDeclaration::admitted_mint_witness_forms` and `DeliveryProofMemberDeclaration::admitted_transfer_witness_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::WitnessFormMismatch { expected_form: expectation.witness_form, actual_form })`.
//! - `BRANCH-ACCEPT-WRAP-COINS-FORM-MISMATCH`:
//!   Condition: `SingleUseWitness` passes, `slot_profile.wrap_coins_slot` is `Some(expectation)`, `payload.input_forms.single_use_wrap_coins_form` is `Some(actual_form)` with a recipient delivery algebra, and `actual_form != expectation.wrap_coins_form` (or is absent from `params.declaration.admitted_wrap_coins_forms()`).
//!   Decision: refuses single-use recipient wrap-coins descriptors disagreeing with the stage's `CredentialForm` and recipient `EnvelopeAlgebraIdentifier` (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `DeliveryProofMemberDeclaration::admitted_wrap_coins_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::WrapCoinsFormMismatch { expected_form: expectation.wrap_coins_form, actual_form })`.
//! - `BRANCH-ACCEPT-AUTHOR-SECRET-KEY-FORM-MISMATCH`:
//!   Condition: `SingleUseWitness` and `SingleUseWrapCoins` pass, `slot_profile.author_secret_key_slot` is `Some(expectation)` (`E_o`-chained `Schnorr*` or `Alternative D` `DualLnp22SchnorrBls12_381` `ProveTransfer`), `payload.input_forms.author_envelope_secret_key_form` is `Some(actual_form)` with a recipient delivery algebra, and `actual_form != expectation.secret_key_form`.
//!   Decision: refuses author envelope secret-key descriptors disagreeing with the member's declared transfer recipient `EnvelopeAlgebraIdentifier` (`CR-09`, `IC-05`, `S32`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::AuthorSecretKeyFormMismatch { expected_form: expectation.secret_key_form, actual_form })`.
//! - `BRANCH-ACCEPT-DELIVERY-PROOF-FORM-MISMATCH`:
//!   Condition: `slot_profile.delivery_proof_input_form` is `Some(expected_form)` (`Verify`), `payload.input_forms.delivery_proof_form` is `Some(actual_form)`, and `actual_form != expected_form` (or is absent from `params.declaration.admitted_proof_forms()`).
//!   Decision: refuses verification `DeliveryProof` descriptors disagreeing with `statement_form.expected_proof_form()`, `VerifierForm`, `Regime B` vs `Regime A`, NIST `Cat5` vs `Cat3`, `Alternative D` shared-`T3` conjunctive form, or `Mint` vs `Transfer` proof layout (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `DeliveryProofMemberDeclaration::admitted_proof_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::DeliveryProofFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPT-WRAPPER-BYTE-LENGTH-OUT-OF-BOUNDS`:
//!   Condition: an admitted slot's product form matches, and its accompanied `witness_single_use_descriptor` (`SingleUseWitness`), `wrap_coins_single_use_descriptor` (`SingleUseWrapCoins`), or `author_secret_descriptor` (`AuthorEnvelopeSecretKey`) carries `actual_bytes == 0` (below `MIN_SINGLE_USE_BYTE_LENGTH` / `MIN_SECRET_BYTE_LENGTH`) or `actual_bytes > expectation.max_encoded_bytes`.
//!   Decision: refuses zero-length or ceiling-exceeding secret and single-use wrapper descriptors before receipt decode (`CR-09`, `IC-05`).
//!   Dependency: `SingleUseFormDescriptor::declared_byte_length` from [`boundary_wrappers::single_use_wrapper`] and `SecretFormDescriptor::declared_byte_length` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds { slot, min_bytes: 1, max_bytes: expectation.max_encoded_bytes, actual_bytes })`.
//! - `BRANCH-ACCEPT-SINGLE-USE-WRAPPER-DESCRIPTOR-MISMATCH`:
//!   Condition: `witness_single_use_descriptor` on `SingleUseWitness` or `wrap_coins_single_use_descriptor` on `SingleUseWrapCoins` has an in-bounds `actual_bytes` in `1..=expectation.max_encoded_bytes` and `actual_descriptor != expectation.expected_single_use_form(actual_bytes)`.
//!   Decision: enforces `SingleUseScope` (`AssetScope` vs `EntitlementScope`, refusing `Unscoped` and `PublicUnscoped`), `SingleUsePayloadKind::Secret`, `SecretMaterialKind::ProtocolWitness`, and `SecretCustodyClass::MemoryOnly` custody invariants across single-use witness and wrap-coins wrappers (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `DeliveryProofWitnessSlotExpectation::expected_single_use_form` and `DeliveryProofWrapCoinsSlotExpectation::expected_single_use_form` from [`crate::declaration`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::SingleUseWrapperDescriptorMismatch { slot, expected_descriptor: expectation.expected_single_use_form(actual_bytes), actual_descriptor })`.
//! - `BRANCH-ACCEPT-AUTHOR-SECRET-DESCRIPTOR-MISMATCH`:
//!   Condition: `author_secret_descriptor` on `AuthorEnvelopeSecretKey` (`E_o`-chained `Schnorr*` or `Alternative D` `DualLnp22SchnorrBls12_381` `ProveTransfer`) has an in-bounds `actual_bytes` in `1..=expectation.max_encoded_bytes` and `actual_descriptor != expectation.expected_secret_form(actual_bytes)`.
//!   Decision: enforces `SecretMaterialKind::RecipientEnvelopeSecret` and `SecretCustodyClass::CustodyProtected` custody on chained-transfer author envelope secret keys (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `DeliveryProofAuthorSecretSlotExpectation::expected_secret_form` from [`crate::declaration`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::AuthorSecretDescriptorMismatch { expected_descriptor: expectation.expected_secret_form(actual_bytes), actual_descriptor })`.
//! - `BRANCH-ACCEPT-COMPANION-KEM-MISMATCH`:
//!   Condition: all `payload.input_forms` slots pass, `payload.companion_forms` is `Some(companion)`, and `(companion.kem_construction, companion.kem_credential_form, companion.kem_identity_scope, companion.kem_capability_choice)` disagrees with `(params.declaration.kem_construction(), params.plan_params.credential_form, params.plan_params.credential_form.identity_scope(), params.declaration.capability_choice())` or `!companion.kem_construction.admits_credential_form(params.plan_params.credential_form)`.
//!   Decision: refuses cross-family KEM composition mismatches across `SuiteKemConstructionIdentifier`, `CredentialForm` (including `Cat5` vs `Cat3`), `IdentityScope`, and `AlgebraicCapabilityChoice` (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `CredentialForm::identity_scope` from [`protocol_products::credential_forms`] and `SuiteKemConstructionIdentifier::admits_credential_form` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::CompanionKemMismatch { expected_construction: params.declaration.kem_construction(), actual_construction: companion.kem_construction, expected_credential_form: params.plan_params.credential_form, actual_credential_form: companion.kem_credential_form, expected_identity_scope: params.plan_params.credential_form.identity_scope(), actual_identity_scope: companion.kem_identity_scope, expected_capability_choice: params.declaration.capability_choice(), actual_capability_choice: companion.kem_capability_choice })`.
//! - `BRANCH-ACCEPT-COMPANION-ENVELOPE-MISMATCH`:
//!   Condition: `payload.input_forms` and companion KEM fields pass, `payload.companion_forms` is `Some(companion)` with recipient delivery algebras on `envelope_algebra`, `recipient_public_key_form`, and `envelope_form`, and `(companion.envelope_construction, companion.envelope_algebra, companion.recipient_public_key_form, companion.envelope_form)` disagrees with `(params.declaration.envelope_construction(), params.declaration.envelope_algebra(), slot_profile.recipient_public_key_form, slot_profile.envelope_form)` or fails `admits_envelope_algebra` / `admits_credential_form`.
//!   Decision: refuses cross-family recipient-envelope mismatches across `SuiteEnvelopeConstructionIdentifier`, `EnvelopeAlgebraIdentifier`, `EnvelopePublicKeyFormDescriptor`, and `EnvelopeProductFormDescriptor` (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `EnvelopeAlgebraIdentifier::admits_credential_form` from [`protocol_products::envelope_and_pop_forms`] and `SuiteEnvelopeConstructionIdentifier::admits_envelope_algebra` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::CompanionEnvelopeMismatch { expected_construction: params.declaration.envelope_construction(), actual_construction: companion.envelope_construction, expected_algebra: params.declaration.envelope_algebra(), actual_algebra: companion.envelope_algebra, expected_public_key_form: slot_profile.recipient_public_key_form, actual_public_key_form: companion.recipient_public_key_form, expected_envelope_form: slot_profile.envelope_form, actual_envelope_form: companion.envelope_form })`.
//! - `BRANCH-ACCEPT-COMPANION-CHAIN-OR-VERIFIER-MISMATCH`:
//!   Condition: `payload.input_forms`, companion KEM, and companion recipient-envelope fields pass, `payload.companion_forms` is `Some(companion)`, and `(companion.chain_forms, companion.chain_principal_form, companion.chain_entitlement_form, companion.ledger_statement_version, companion.ledger_verifier_form)` disagrees with `(params.plan_params.chain_forms, slot_profile.principal_form, slot_profile.entitlement_form, params.declaration.statement_version(), params.plan_params.verifier_form)` or `!companion.chain_forms.admits_capability_choice(params.declaration.capability_choice())`.
//!   Decision: refuses cross-family chain-forms addressing width (`Evm` `bytes20`/`uint256` vs `ChainPq` `bytes64`/`bytes64`), classical-suite-on-`ChainPq`, `DeliveryStatementVersion`, or ledger `VerifierForm` disagreements (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `SuiteChainFormsIdentifier::admits_capability_choice` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::CompanionChainOrVerifierMismatch { expected_chain_forms: params.plan_params.chain_forms, actual_chain_forms: companion.chain_forms, expected_principal_form: slot_profile.principal_form, actual_principal_form: companion.chain_principal_form, expected_entitlement_form: slot_profile.entitlement_form, actual_entitlement_form: companion.chain_entitlement_form, expected_statement_version: params.declaration.statement_version(), actual_statement_version: companion.ledger_statement_version, expected_verifier_form: params.plan_params.verifier_form, actual_verifier_form: companion.ledger_verifier_form })`.
//! - `BRANCH-ACCEPT-COMPANION-SUITE-COLLABORATOR-MISMATCH`:
//!   Condition: `payload.input_forms` and companion KEM, envelope, and chain/verifier fields pass, `payload.companion_forms` is `Some(companion)`, and `(companion.compatibility_statement_form, companion.proof_construction, companion.hash_to_scalar, companion.target_group_encoding)` disagrees with `(params.declaration.compatibility_statement_form(), params.declaration.proof_construction(), params.declaration.hash_to_scalar(), params.declaration.target_group_encoding())` or `!companion.proof_construction.admits_verifier_form(params.plan_params.verifier_form)`.
//!   Decision: enforces exact compatibility-statement form (`PurePostQuantumLattice` with `None` pairing collaborators, `HybridDualCombiner` with `Some(CShake256Wide)` and `Some(Bls12_381CfrgEip2537)` under `Alternative D` `S32`, and `ClassicalPairingLaunch` with `Some(Keccak256)`) and proof-construction agreement (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `SuiteProofConstructionIdentifier::admits_verifier_form` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(DeliveryProofCompositionRefusal::CompanionSuiteCollaboratorMismatch { expected_statement_form: params.declaration.compatibility_statement_form(), actual_statement_form: companion.compatibility_statement_form, expected_proof_construction: params.declaration.proof_construction(), actual_proof_construction: companion.proof_construction, expected_hash_to_scalar: params.declaration.hash_to_scalar(), actual_hash_to_scalar: companion.hash_to_scalar, expected_target_group_encoding: params.declaration.target_group_encoding(), actual_target_group_encoding: companion.target_group_encoding })`.
//! - `BRANCH-ACCEPT-PROVE-UNCHAINED-LNP22-ADMITTED`:
//!   Condition: all `payload.input_forms` and optional `payload.companion_forms` checks succeed, `params.plan_params.operation` is `ProveMint` or `ProveTransfer`, and `params.declaration.chaining_mode() == DeliveryProofChainingMode::OneStepUnchainedEn` (`Lnp22VeCat5` or `Lnp22VeCat3`).
//!   Decision: admits pure post-quantum `1`-step unchained `E_n` proof generation (`chains_previous_envelope == false`, `carries_shared_t3_context_digest == false`, `author_secret_key_slot: None`, `Some(Lnp22QromSoundnessProfile)` with `c_bar = 1`, `alpha_slack = 1`, `4` QROM rounds, `512`-bit digests, and `0` outer parallel repetitions, `hash_to_scalar: None`, `target_group_encoding: None`, `requires_prover_entropy == true`, `FreshSingleUseInputsAfterCrash`) and computes `DeliveryProofOutputForm::EmittedDeliveryProof` (`CR-09`, `IC-05`).
//!   Dependency: `DeliveryProofMemberDeclaration` getters from [`crate::declaration`].
//!   Outcome: returns `Ok(DeliveryProofAcceptedForms)` carrying `DeliveryProofOutputForm::EmittedDeliveryProof` and full `output_inheritance`.
//! - `BRANCH-ACCEPT-PROVE-ALTERNATIVE-D-CONJUNCTIVE-ADMITTED`:
//!   Condition: all `payload.input_forms` and optional `payload.companion_forms` checks succeed, `params.plan_params.operation` is `ProveMint` or `ProveTransfer`, and `params.declaration.chaining_mode() == DeliveryProofChainingMode::ConjunctiveHybridSharedT3Context` (`DualLnp22SchnorrBls12_381`).
//!   Decision: admits `Alternative D` conjunctive `C11a` + `C12-MP` proof generation under `IdentityScope::Entitlement` (`carries_shared_t3_context_digest == true`, `author_secret_key_slot: None` on `ProveMint` vs `Some(AlternativeDDualRecipient)` on `ProveTransfer`, `Some(Lnp22QromSoundnessProfile)`, `Some(CShake256Wide)`, `Some(Bls12_381CfrgEip2537)`, `requires_prover_entropy == true`, `FreshSingleUseInputsAfterCrash`) and computes `DeliveryProofOutputForm::EmittedDeliveryProof` (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `DeliveryProofMemberDeclaration` getters from [`crate::declaration`].
//!   Outcome: returns `Ok(DeliveryProofAcceptedForms)` carrying `DeliveryProofOutputForm::EmittedDeliveryProof` and full `output_inheritance`.
//! - `BRANCH-ACCEPT-PROVE-CHAINED-SCHNORR-ADMITTED`:
//!   Condition: all `payload.input_forms` and optional `payload.companion_forms` checks succeed, `params.plan_params.operation` is `ProveMint` or `ProveTransfer`, and `params.declaration.chaining_mode() == DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer` (`SchnorrBls12_381Arkworks`, `SchnorrBls12_381Halo2curves`, `SchnorrBn254Arkworks`, or `SchnorrBn254Halo2curves`).
//!   Decision: admits classical `E_o`-chained Schnorr proof generation on `SuiteChainFormsIdentifier::Evm` (`author_secret_key_slot: None` on `ProveMint` vs `Some(ElGamal*Recipient)` on `ProveTransfer`, `lnp22_soundness_profile: None`, `Some(Keccak256)`, `requires_prover_entropy == true`, `FreshSingleUseInputsAfterCrash`) and computes `DeliveryProofOutputForm::EmittedDeliveryProof` (`CR-09`, `IC-05`).
//!   Dependency: `DeliveryProofMemberDeclaration` getters from [`crate::declaration`].
//!   Outcome: returns `Ok(DeliveryProofAcceptedForms)` carrying `DeliveryProofOutputForm::EmittedDeliveryProof` and full `output_inheritance`.
//! - `BRANCH-ACCEPT-VERIFY-ADMITTED`:
//!   Condition: all `payload.input_forms` and optional `payload.companion_forms` checks succeed and `params.plan_params.operation == DeliveryProofOperationKind::Verify` across any `DeliveryProofChainingMode` (`OneStepUnchainedEn`, `ConjunctiveHybridSharedT3Context`, or `PreviousEnvelopeEoChainedTransfer`).
//!   Decision: admits stateless deterministic proof verification (`witness_slot: None`, `wrap_coins_slot: None`, `author_secret_key_slot: None`, `delivery_proof_input_form: Some(expected_proof_form)`, `requires_prover_entropy == false`, `SafeStatelessReplay`) and computes `DeliveryProofOutputForm::VerifiedDelivery` (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `DeliveryProofMemberDeclaration` getters from [`crate::declaration`].
//!   Outcome: returns `Ok(DeliveryProofAcceptedForms)` carrying `DeliveryProofOutputForm::VerifiedDelivery` and full `output_inheritance`.
//!
//! Branches (`DeliveryProofAcceptedForms` projections and `DeliveryProofAcceptedForms::expected_companion_forms`):
//! - `BRANCH-ACCEPTED-FORMS-PROJECTIONS-AND-EXPECTED-COMPANION`:
//!   Condition: any projection getter or `expected_companion_forms(&self)` is called on an admitted `DeliveryProofAcceptedForms`.
//!   Decision: projects the stage's resolved `DeliveryProofSlotProfile`, `DeliveryProofOutputForm`, `DeliveryStatementFormDescriptor`, `DeliveryProofFormDescriptor`, `VerifierForm`, `DeliveryStatementVersion`, `CredentialForm`, `IdentityScope`, `AlgebraicCapabilityChoice`, `EnvelopeAlgebraIdentifier`, `SuiteChainFormsIdentifier`, principal/entitlement/interval forms, chaining and shared-`T3` flags, single-use/crash-repetition posture, `BTreeSet` constraints/collaborators/inheritance, or expected `DeliveryProofCompanionForms` without reading runtime payload bytes (`CR-09`, `IC-05`, `S32`).
//!   Dependency: `DeliveryProofOutputForm` and `DeliveryProofOperationKind::consumes_single_use_inputs` from [`crate::declaration`].
//!   Outcome: returns the projected closed identifier, form descriptor, `&BTreeSet<...>`, `bool`, or `DeliveryProofCompanionForms`.
//!
//! Branches (`DeliveryProofCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE`:
//!   Condition: any `DeliveryProofCompositionRefusal` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic message (delegating to `DeliveryProofDeclarationError` on `StageDeclaration` and rendering canonical `.name()` spellings, numeric byte bounds, and form-descriptor `Display` summaries across all leaf variants) and returns `Some(error)` from `Error::source` on `StageDeclaration(error)` and `None` on all leaf refusal variants (`IC-05`).
//!   Dependency: upstream `.name()` and form-descriptor `Display` methods across [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`].
//!   Outcome: writes the secret-free diagnostic message returning `std::fmt::Result`, or returns `Some(error)` on `StageDeclaration(error)` and `None` across all leaf refusal variants.
//!
//! Branches (canonical derived ordering across `DeliveryProofAcceptanceDeps`, `DeliveryProofCompanionForms`, `DeliveryProofAcceptanceParams`, `DeliveryProofAcceptancePayload`, `DeliveryProofAcceptedForms`, and `#[cfg(any(test, feature = "test-support"))]` `DeliveryProofAcceptanceCase`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: owned acceptance structs are compared via `PartialOrd` or `Ord` or inserted into a `BTreeSet`.
//!   Decision: derived `Ord` orders every owned struct deterministically by its declared closed-set and bounded-integer fields without hand-written `Ord` implementations (`IC-05`).
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` consistent with field declaration order and `Eq`.

mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod projections_and_fmt;
mod slot_and_companion_checks;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_companions_and_projections;
#[cfg(test)]
mod test_declaration_and_public_slots;
#[cfg(test)]
mod test_fmt_order_and_proptest;
#[cfg(test)]
mod test_operation_slots;
#[cfg(test)]
mod test_slot_forms_and_wrappers;

use crate::declaration::{DeliveryProofChainingMode, DeliveryProofOperationKind};

#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{DeliveryProofAcceptanceCase, DeliveryProofAcceptanceCaseStrategy};
pub use self::interface::{
    DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceFn, DeliveryProofAcceptanceParams,
    DeliveryProofAcceptancePayload, DeliveryProofAcceptanceReturn, DeliveryProofAcceptedForms,
    DeliveryProofCompanionForms, DeliveryProofCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeliveryProofAcceptanceCaseOverrides, DeliveryProofAcceptanceDepsOverrides,
    DeliveryProofAcceptanceParamsOverrides, DeliveryProofAcceptancePayloadOverrides,
    DeliveryProofAcceptedFormsOverrides, DeliveryProofCompanionFormsOverrides,
    arb_admitted_delivery_proof_acceptance_case,
    arb_admitted_delivery_proof_acceptance_case_for_member, build_delivery_proof_acceptance_case,
    build_delivery_proof_acceptance_deps, build_delivery_proof_acceptance_params,
    build_delivery_proof_acceptance_payload, build_delivery_proof_accepted_forms,
    build_delivery_proof_companion_forms, mock_accept_delivery_proof_forms,
};
use self::slot_and_companion_checks::{
    validate_companion_forms, validate_operation_input_slots, validate_public_input_forms,
};

/// Validates delivery-proof stage plan parameters, mandatory and operation-conditioned input slot descriptors, pairwise envelope algebra isolation, optional wrapper-custody descriptors, and optional cross-family companion descriptors without reading runtime payload bytes (`CR-09`, `IC-05`, `S32`).
pub fn accept_delivery_proof_forms(
    deps: &DeliveryProofAcceptanceDeps,
    params: DeliveryProofAcceptanceParams,
    payload: DeliveryProofAcceptancePayload,
) -> DeliveryProofAcceptanceReturn {
    let _ = deps;
    let slot_profile = params
        .declaration
        .resolve_slot_profile(params.plan_params)
        .map_err(DeliveryProofCompositionRefusal::StageDeclaration)?;

    validate_public_input_forms(&params, &slot_profile, &payload.input_forms)?;
    let accepted_wrappers =
        validate_operation_input_slots(&params, &slot_profile, &payload.input_forms)?;

    if let Some(companion) = payload.companion_forms {
        validate_companion_forms(&params, &slot_profile, companion)?;
    }

    let (chaining_mode, requires_prover_entropy) = match (
        params.plan_params.operation,
        params.declaration.chaining_mode(),
    ) {
        (
            DeliveryProofOperationKind::ProveMint | DeliveryProofOperationKind::ProveTransfer,
            DeliveryProofChainingMode::OneStepUnchainedEn,
        ) => (
            DeliveryProofChainingMode::OneStepUnchainedEn,
            params
                .declaration
                .requires_entropy_for_operation(params.plan_params.operation),
        ),
        (
            DeliveryProofOperationKind::ProveMint | DeliveryProofOperationKind::ProveTransfer,
            DeliveryProofChainingMode::ConjunctiveHybridSharedT3Context,
        ) => (
            DeliveryProofChainingMode::ConjunctiveHybridSharedT3Context,
            params
                .declaration
                .requires_entropy_for_operation(params.plan_params.operation),
        ),
        (
            DeliveryProofOperationKind::ProveMint | DeliveryProofOperationKind::ProveTransfer,
            DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer,
        ) => (
            DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer,
            params
                .declaration
                .requires_entropy_for_operation(params.plan_params.operation),
        ),
        (
            DeliveryProofOperationKind::Verify,
            mode @ (DeliveryProofChainingMode::OneStepUnchainedEn
            | DeliveryProofChainingMode::ConjunctiveHybridSharedT3Context
            | DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer),
        ) => (
            mode,
            params
                .declaration
                .requires_entropy_for_operation(DeliveryProofOperationKind::Verify),
        ),
    };

    Ok(DeliveryProofAcceptedForms {
        slot_profile,
        compatibility_statement_form: params.declaration.compatibility_statement_form(),
        kem_construction: params.declaration.kem_construction(),
        envelope_construction: params.declaration.envelope_construction(),
        proof_construction: params.declaration.proof_construction(),
        capability_choice: params.declaration.capability_choice(),
        identity_scope: params.plan_params.credential_form.identity_scope(),
        envelope_algebra: params.declaration.envelope_algebra(),
        statement_version: params.declaration.statement_version(),
        chaining_mode,
        soundness_mode: params.declaration.soundness_mode(),
        lnp22_soundness_profile: params.declaration.lnp22_soundness_profile(),
        hash_to_scalar: params.declaration.hash_to_scalar(),
        target_group_encoding: params.declaration.target_group_encoding(),
        accepted_witness_single_use_descriptor: accepted_wrappers.witness,
        accepted_wrap_coins_single_use_descriptor: accepted_wrappers.wrap_coins,
        accepted_author_secret_descriptor: accepted_wrappers.author_secret,
        finality_posture: params.declaration.finality_posture(),
        requires_prover_entropy,
    })
}
