//! Pre-fold and receipt credential KEM identity-scope and slot-form acceptance over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`].
//!
//! This pure family-port folder owns the single credential-KEM acceptance entrypoint invoked both during pre-run DAG fold admission (before non-service-reading member construction or any chain, swarm, authorization, or secret side effect) and on member receipt ahead of product `decode_receipt` conformance checks, with zero process-boundary dependencies and zero concrete, vendor, or algebraic-capability types.
//! It evaluates `KemMemberDeclaration`, `KemStagePlanParams`, optional cross-family `KemSuiteExpectations`, `KemInputSlotForms`, and optional outer `SingleUseFormDescriptor` metadata across `IdentityScope::Asset` (`SingleUseScope::AssetScope`) and `IdentityScope::Entitlement` (`SingleUseScope::EntitlementScope`), refusing holder-assisted `DeliveryPurpose::Grant` authorship under `IdentityScope::Entitlement` across classical `C11a` and hybrid `Alternative D` suites and returning computed `KemOutputSlotForms` or a pre-run `KemCompositionRefusal` directly with no per-function return wrapper.
//! Owning `KemCompositionRefusal` here keeps pre-run composition refusals type-distinct from runtime `KemError` values without inverting package dependencies toward `plan-orchestrator`, while allowing receipt callers to run the identical slot, scope, and wrapper check ahead of decoding before mapping a receipt refusal onto `ValueRefusal` / `ReceiptFormRefusal` with unconsumed single-use input move recovery.
//!
//! Requirements:
//! - `CD-08`
//! - `IC-05`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Acceptance signature aliases and sole family acceptance function (`Result<KemOutputSlotForms, KemCompositionRefusal>` returned directly with zero per-function return wrapper):
//!   - `KemAcceptanceReturn` (`Result<KemOutputSlotForms, KemCompositionRefusal>`), `KemAcceptanceFn` (`fn(&KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload) -> KemAcceptanceReturn`), and `accept_kem_forms(deps: &KemAcceptanceDeps, params: KemAcceptanceParams, payload: KemAcceptancePayload) -> KemAcceptanceReturn`.
//! - Trusted collaborator, suite-expectation, parameter, and payload data objects (omitting `Default` in production):
//!   - `KemAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless `pub struct KemAcceptanceDeps {}` because credential-KEM acceptance is a pure deterministic check over closed descriptors calling zero injected process-boundary ports while preserving the four-slot standalone signature).
//!   - `KemSuiteExpectations` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub kem_construction: SuiteKemConstructionIdentifier, pub statement_form: CompatibilityStatementFormDescriptor, pub collaborator_set: KemCollaboratorSet, pub collaborator_profile: KemCollaboratorProfile, pub suite_kdf: SuiteKdfIdentifier, pub sidecar_wrap_suite: SidecarWrapSuiteIdentifier, pub chain_forms: SuiteChainFormsIdentifier, pub verifier_form: Option<VerifierForm> }`) over [`crate::declaration`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`], declaring `verifier_form: Option<VerifierForm>` so full compatibility-statement and write-path delivery folds enforce `VerifierForm` agreement while read-only capsule and sidecar folds without a delivery-proof stage supply `None`.
//!   - `KemAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub declaration: KemMemberDeclaration, pub plan_params: KemStagePlanParams, pub suite_expectations: Option<KemSuiteExpectations> }`) over [`crate::declaration`], holding `KemMemberDeclaration` by value without lifetime parameters and carrying `suite_expectations: Option<KemSuiteExpectations>` (`Some` during pre-run compatibility-statement and DAG fold admission for `IC-05`, `None` during per-invocation receipt checks ahead of `decode_receipt`).
//!   - `KemAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub input_forms: KemInputSlotForms, pub single_use_input_form: Option<SingleUseFormDescriptor> }`) over [`crate::declaration`] and [`boundary_wrappers::single_use_wrapper`], carrying `single_use_input_form: Option<SingleUseFormDescriptor>` so receipt and fold checks with an attached `SingleUseWrapper` descriptor enforce secret payload kind, `SingleUseScope`, `SecretMaterialKind` / `SecretCustodyClass` separation from [`boundary_wrappers::secret_wrapper`], and encoded byte-length bounds from [`protocol_products::credential_forms`] ahead of receipt decode.
//! - Secret-free uniquely owned pre-run composition refusal error `KemCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and zero `String` or `&'static str` closed-set identifier fields):
//!   - Plan-parameter, operation-slot, member-scope, and `CD-08` grant-scope variants: `InvalidOperationDeliveryPurpose { identifier: KemIdentifier, operation: KemOperation, attempted_purpose: Option<DeliveryPurpose> }`, `OperationInputSlotsDisagreement { identifier: KemIdentifier, planned_operation: KemOperation, provided_slots_operation: KemOperation }`, `Declaration(KemDeclarationError)` (surfaced intact via `std::error::Error::source`), and `HolderAssistedGrantUnderEntitlementScope { identifier: KemIdentifier, operation: KemOperation, identity_scope: IdentityScope, credential_form: CredentialForm, attempted_purpose: DeliveryPurpose, required_grant_scope: IdentityScope }`.
//!   - Cross-family compatibility-suite variants (`IC-05`): `SuiteKemConstructionMismatch { identifier: KemIdentifier, declared_construction: SuiteKemConstructionIdentifier, expected_construction: SuiteKemConstructionIdentifier }`, `CompatibilityStatementFormMismatch { identifier: KemIdentifier, declared_form: CompatibilityStatementFormDescriptor, expected_form: CompatibilityStatementFormDescriptor }`, `CollaboratorSetMismatch { identifier: KemIdentifier, declared_collaborators: KemCollaboratorSet, expected_collaborators: KemCollaboratorSet }`, and `CollaboratorProfileMismatch { identifier: KemIdentifier, declared_profile: KemCollaboratorProfile, expected_profile: KemCollaboratorProfile }`.
//!   - Cross-family KDF, wrap-suite, chain-forms, and verifier-form variants (`IC-05`): `UnsupportedSuiteKdf { identifier: KemIdentifier, capability_choice: AlgebraicCapabilityChoice, suite_kdf: SuiteKdfIdentifier }`, `UnsupportedSidecarWrapSuite { identifier: KemIdentifier, credential_form: CredentialForm, sidecar_wrap_suite: SidecarWrapSuiteIdentifier }`, `UnsupportedChainForms { identifier: KemIdentifier, capability_choice: AlgebraicCapabilityChoice, chain_forms: SuiteChainFormsIdentifier }`, and `UnsupportedVerifierForm { identifier: KemIdentifier, credential_form: CredentialForm, verifier_form: VerifierForm }`.
//!   - Input-slot descriptor variants: `ParameterSetSlotFormMismatch { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, expected_form: ParameterSetFormDescriptor, actual_form: ParameterSetFormDescriptor }`, `IssuanceSecretSlotFormMismatch { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, expected_form: IssuanceSecretFormDescriptor, actual_form: IssuanceSecretFormDescriptor }`, `CredentialSlotFormMismatch { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, expected_form: CredentialProductFormDescriptor, actual_form: CredentialProductFormDescriptor }`, and `CapsuleSlotFormMismatch { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, expected_form: CapsuleFormDescriptor, actual_form: CapsuleFormDescriptor }`.
//!   - Single-use slot-scope and identity-binding variants: `SourceSingleUseScopeMismatch { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, expected_scope: SingleUseScope, actual_scope: SingleUseScope }`, `IdentityBindingScopeMismatch { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, expected_scope: IdentityScope, actual_scope: IdentityScope }`, `IdentityBindingCapabilityMismatch { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, capability_choice: AlgebraicCapabilityChoice, identity_binding: KemIdentityBindingForm }`, and `EntitlementIdChainFormsMismatch { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, chain_forms: SuiteChainFormsIdentifier, expected_form: EntitlementIdFormDescriptor, actual_form: EntitlementIdFormDescriptor }`.
//!   - Outer single-use wrapper presence, payload-kind, and scope variants over [`boundary_wrappers::single_use_wrapper`]: `UnexpectedSingleUseInputForOperation { identifier: KemIdentifier, operation: KemOperation, actual_form: SingleUseFormDescriptor }`, `SingleUseInputPayloadKindMismatch { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, expected_kind: SingleUsePayloadKind, actual_kind: SingleUsePayloadKind }`, and `SingleUseInputScopeMismatch { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, expected_scope: SingleUseScope, actual_scope: SingleUseScope }`.
//!   - Outer single-use wrapper secret-classification and byte-bound variants over [`boundary_wrappers::secret_wrapper`] and [`protocol_products::credential_forms`]: `SingleUseInputSecretMaterialMismatch { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, expected_material: SecretMaterialKind, expected_custody: SecretCustodyClass, actual_material: SecretMaterialKind, actual_custody: SecretCustodyClass }` and `SingleUseInputByteLengthOutOfBounds { identifier: KemIdentifier, operation: KemOperation, slot: KemInputSlot, min_bytes: usize, max_bytes: usize, actual_bytes: usize }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `Overrides` and `build_*` builders (`KemAcceptanceDepsOverrides`, `build_kem_acceptance_deps`, `KemSuiteExpectationsOverrides`, `build_kem_suite_expectations`, `KemAcceptanceParamsOverrides`, `build_kem_acceptance_params`, `KemAcceptancePayloadOverrides`, `build_kem_acceptance_payload`) and standalone function mock `mock_accept_kem_forms` implementing `KemAcceptanceFn`.
//!
//! Branches (`accept_kem_forms`):
//! - `BRANCH-ACCEPT-INVALID-OPERATION-PURPOSE`:
//!   Condition: `!params.plan_params.admits_operation_purpose()` (`Setup`, `Encapsulate`, or `Decapsulate` carries `Some(purpose)`, `Issue` carries `None` or `Some(DeliveryPurpose::Resale | DeliveryPurpose::Grant)`, or `Reissue` carries `None` or `Some(DeliveryPurpose::Mint | DeliveryPurpose::Replacement)`).
//!   Decision: refuses incompatible `(KemOperation, Option<DeliveryPurpose>)` plan parameters ahead of member-scope, suite, and slot checks (`IC-05`, `CD-08`).
//!   Dependency: `KemStagePlanParams::admits_operation_purpose` and `KemMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::InvalidOperationDeliveryPurpose { identifier: params.declaration.identifier(), operation: params.plan_params.operation, attempted_purpose: params.plan_params.delivery_purpose })`.
//! - `BRANCH-ACCEPT-OPERATION-SLOTS-DISAGREEMENT`:
//!   Condition: `params.plan_params.admits_operation_purpose()` holds and `payload.input_forms.operation() != params.plan_params.operation`.
//!   Decision: refuses an input-slot descriptor envelope whose `KemOperation` variant disagrees with `params.plan_params.operation` (`IC-05`).
//!   Dependency: `KemInputSlotForms::operation` and `KemMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::OperationInputSlotsDisagreement { identifier: params.declaration.identifier(), planned_operation: params.plan_params.operation, provided_slots_operation: payload.input_forms.operation() })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-MEMBER-IDENTITY-SCOPE`:
//!   Condition: operation purpose and input-slot operation match, and `params.declaration.resolve_credential_form(params.plan_params.identity_scope)` returns `Err(error)` (such as `IdentityScope::Entitlement` on `AssetOnly` `C12MpCat5` or `C12MpCat3`, or `IdentityScope::Asset` on `EntitlementOnly` `DualC12Bls12_381`).
//!   Decision: resolves member scope eligibility before grant-purpose evaluation so members lacking `params.plan_params.identity_scope` fail on member capability rather than grant posture, surfacing `KemDeclarationError` intact (`CD-08`, `IC-05`).
//!   Dependency: `KemMemberDeclaration::resolve_credential_form` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::Declaration(error))`.
//! - `BRANCH-ACCEPT-REFUSE-HOLDER-GRANT-ENTITLEMENT-SCOPE`:
//!   Condition: `params.declaration.resolve_credential_form(params.plan_params.identity_scope)` resolves `credential_form`, and `params.plan_params.is_holder_assisted_grant_under_entitlement_scope()` is `true` (`params.plan_params.operation == KemOperation::Reissue`, `params.plan_params.identity_scope == IdentityScope::Entitlement`, and `params.plan_params.delivery_purpose == Some(DeliveryPurpose::Grant)` across classical `C11a` `BonehBoyen*Entitlement` and hybrid `Alternative D` `AlternativeDDualEntitlement` members).
//!   Decision: verifies `!params.declaration.supported_scopes().admits_holder_assisted_grant_for_scope(params.plan_params.identity_scope)` and `!credential_form.admits_holder_assisted_grant()`, refusing holder-assisted zero-price grant authorship under `IdentityScope::Entitlement` while preserving typed member, operation, scope, and `CredentialForm` identifiers (`CD-08`).
//!   Dependency: `KemStagePlanParams::is_holder_assisted_grant_under_entitlement_scope` and `KemSupportedScopes::admits_holder_assisted_grant_for_scope` from [`crate::declaration`], and `CredentialForm::admits_holder_assisted_grant` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope { identifier: params.declaration.identifier(), operation: params.plan_params.operation, identity_scope: params.plan_params.identity_scope, credential_form, attempted_purpose: DeliveryPurpose::Grant, required_grant_scope: IdentityScope::Asset })`.
//! - `BRANCH-ACCEPT-SUITE-KEM-CONSTRUCTION-MISMATCH`:
//!   Condition: plan parameters, member scope, and grant posture pass, `params.suite_expectations` is `Some(expectations)`, and `params.declaration.kem_construction() != expectations.kem_construction`.
//!   Decision: refuses a selected KEM member whose `SuiteKemConstructionIdentifier` disagrees with the compatibility statement's KEM construction (`IC-05`).
//!   Dependency: `KemMemberDeclaration::kem_construction` and `KemMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::SuiteKemConstructionMismatch { identifier: params.declaration.identifier(), declared_construction: params.declaration.kem_construction(), expected_construction: expectations.kem_construction })`.
//! - `BRANCH-ACCEPT-COMPATIBILITY-STATEMENT-FORM-MISMATCH`:
//!   Condition: `params.suite_expectations` is `Some(expectations)` with matching `kem_construction`, and `params.declaration.compatibility_statement_form() != expectations.statement_form`.
//!   Decision: refuses a selected KEM member whose projected `CompatibilityStatementFormDescriptor` (`PurePostQuantumLattice`, `HybridDualCombiner`, or `ClassicalPairingLaunch`) disagrees with the suite statement form (`IC-05`).
//!   Dependency: `KemMemberDeclaration::compatibility_statement_form` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::CompatibilityStatementFormMismatch { identifier: params.declaration.identifier(), declared_form: params.declaration.compatibility_statement_form(), expected_form: expectations.statement_form })`.
//! - `BRANCH-ACCEPT-COLLABORATOR-SET-MISMATCH`:
//!   Condition: `params.suite_expectations` is `Some(expectations)` with matching construction and statement form, and `params.declaration.collaborator_set() != expectations.collaborator_set`.
//!   Decision: refuses a selected KEM member whose declared `KemCollaboratorSet` (`LatticeXof`, `PairingAndHashToScalar`, or `DualLatticeAndPairing`) disagrees with the expected collaborator bundle (`IC-05`).
//!   Dependency: `KemMemberDeclaration::collaborator_set` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::CollaboratorSetMismatch { identifier: params.declaration.identifier(), declared_collaborators: params.declaration.collaborator_set(), expected_collaborators: expectations.collaborator_set })`.
//! - `BRANCH-ACCEPT-COLLABORATOR-PROFILE-MISMATCH`:
//!   Condition: `params.suite_expectations` is `Some(expectations)` with matching construction, statement form, and `collaborator_set`, and `params.declaration.collaborator_profile() != expectations.collaborator_profile`.
//!   Decision: refuses pairing or dual-combiner collaborator mismatches across `SuiteHashToScalarIdentifier` (`Keccak256` vs `CShake256Wide`) and `SuiteTargetGroupEncodingIdentifier` (`Bls12_381CfrgEip2537` vs `Bn254Eip197`) (`IC-05`).
//!   Dependency: `KemMemberDeclaration::collaborator_profile` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::CollaboratorProfileMismatch { identifier: params.declaration.identifier(), declared_profile: params.declaration.collaborator_profile(), expected_profile: expectations.collaborator_profile })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-SUITE-KDF`:
//!   Condition: `params.suite_expectations` is `Some(expectations)` with matching construction, statement form, and collaborator profile, and `!params.declaration.admits_suite_kdf(expectations.suite_kdf)` (such as classical `SuiteKdfIdentifier::Blake3Keyed` paired with `C12MpCat5`, `C12MpCat3`, or `DualC12Bls12_381`).
//!   Decision: refuses sub-post-quantum KDF composition on lattice and `Alternative D` KEM members (`IC-05`).
//!   Dependency: `KemMemberDeclaration::admits_suite_kdf` and `KemMemberDeclaration::capability_choice` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::UnsupportedSuiteKdf { identifier: params.declaration.identifier(), capability_choice: params.declaration.capability_choice(), suite_kdf: expectations.suite_kdf })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-SIDECAR-WRAP-SUITE`:
//!   Condition: `params.suite_expectations` is `Some(expectations)` with admitted `suite_kdf`, and `!params.declaration.admits_sidecar_wrap_suite(expectations.sidecar_wrap_suite, credential_form)` (such as `SidecarWrapSuiteIdentifier::Blake3KeyedClassical` paired with `C12MpCat5Asset`, `C12MpCat3Asset`, or `AlternativeDDualEntitlement`).
//!   Decision: refuses incompatible sidecar key-wrapping suites against the resolved `CredentialForm` (`IC-05`).
//!   Dependency: `KemMemberDeclaration::admits_sidecar_wrap_suite` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::UnsupportedSidecarWrapSuite { identifier: params.declaration.identifier(), credential_form, sidecar_wrap_suite: expectations.sidecar_wrap_suite })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-CHAIN-FORMS`:
//!   Condition: `params.suite_expectations` is `Some(expectations)` with admitted `suite_kdf` and `sidecar_wrap_suite`, and `!params.declaration.admits_chain_forms(expectations.chain_forms)` (such as purely classical `Bb1*` members paired with `SuiteChainFormsIdentifier::ChainPq`).
//!   Decision: refuses purely classical pairing KEM members on post-quantum `Chain_PQ` transcripts (`IC-05`).
//!   Dependency: `KemMemberDeclaration::admits_chain_forms` and `KemMemberDeclaration::capability_choice` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::UnsupportedChainForms { identifier: params.declaration.identifier(), capability_choice: params.declaration.capability_choice(), chain_forms: expectations.chain_forms })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-VERIFIER-FORM`:
//!   Condition: `params.suite_expectations` is `Some(expectations)` with admitted construction, collaborators, KDF, wrap suite, and chain forms, `expectations.verifier_form` is `Some(verifier_form)`, and `!params.declaration.admits_verifier_form(verifier_form, credential_form)`.
//!   Decision: refuses delivery-proof `VerifierForm` selections whose curve, lattice security category, or hybrid combiner construction disagrees with `credential_form` (`IC-05`).
//!   Dependency: `KemMemberDeclaration::admits_verifier_form` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::UnsupportedVerifierForm { identifier: params.declaration.identifier(), credential_form, verifier_form })`.
//! - `BRANCH-ACCEPT-PARAMETER-SET-SLOT-MISMATCH`:
//!   Condition: `payload.input_forms` is `Issue`, `Reissue`, `Encapsulate`, or `Decapsulate`, and `parameter_set_form != ParameterSetFormDescriptor::from_credential_form(credential_form)`.
//!   Decision: refuses `KemInputSlot::ParameterSet` descriptor disagreement against the member's resolved `CredentialForm` (`IC-05`, `CD-08`).
//!   Dependency: `ParameterSetFormDescriptor::from_credential_form` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(KemCompositionRefusal::ParameterSetSlotFormMismatch { identifier: params.declaration.identifier(), operation: params.plan_params.operation, slot: KemInputSlot::ParameterSet, expected_form: ParameterSetFormDescriptor::from_credential_form(credential_form), actual_form: parameter_set_form })`.
//! - `BRANCH-ACCEPT-ISSUANCE-SECRET-SLOT-MISMATCH`:
//!   Condition: `payload.input_forms` is `KemInputSlotForms::Issue` with matching `parameter_set_form`, and `issuance_secret_form != IssuanceSecretFormDescriptor::from_credential_form(credential_form)`.
//!   Decision: refuses `KemInputSlot::IssuanceSecret` descriptor disagreement against the member's resolved `CredentialForm` (`IC-05`, `CD-08`).
//!   Dependency: `IssuanceSecretFormDescriptor::from_credential_form` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(KemCompositionRefusal::IssuanceSecretSlotFormMismatch { identifier: params.declaration.identifier(), operation: KemOperation::Issue, slot: KemInputSlot::IssuanceSecret, expected_form: IssuanceSecretFormDescriptor::from_credential_form(credential_form), actual_form: issuance_secret_form })`.
//! - `BRANCH-ACCEPT-CREDENTIAL-SLOT-MISMATCH`:
//!   Condition: `payload.input_forms` is `KemInputSlotForms::Reissue` (`KemInputSlot::SourceCredential`) or `KemInputSlotForms::Decapsulate` (`KemInputSlot::Credential`) with matching `parameter_set_form`, and the credential slot descriptor disagrees with `CredentialProductFormDescriptor::from_credential_form(credential_form)`.
//!   Decision: refuses credential product descriptor disagreement across `Reissue` and `Decapsulate` before receipt decode (`IC-05`, `CD-08`).
//!   Dependency: `CredentialProductFormDescriptor::from_credential_form` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(KemCompositionRefusal::CredentialSlotFormMismatch { identifier: params.declaration.identifier(), operation: params.plan_params.operation, slot, expected_form: CredentialProductFormDescriptor::from_credential_form(credential_form), actual_form })`.
//! - `BRANCH-ACCEPT-CAPSULE-SLOT-MISMATCH`:
//!   Condition: `payload.input_forms` is `KemInputSlotForms::Decapsulate` with matching `parameter_set_form` and `credential_form`, and `capsule_form != CapsuleFormDescriptor::from_credential_form(credential_form)`.
//!   Decision: refuses `KemInputSlot::Capsule` descriptor disagreement against the member's resolved `CredentialForm` (`IC-05`).
//!   Dependency: `CapsuleFormDescriptor::from_credential_form` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(KemCompositionRefusal::CapsuleSlotFormMismatch { identifier: params.declaration.identifier(), operation: KemOperation::Decapsulate, slot: KemInputSlot::Capsule, expected_form: CapsuleFormDescriptor::from_credential_form(credential_form), actual_form: capsule_form })`.
//! - `BRANCH-ACCEPT-SOURCE-SINGLE-USE-SCOPE-MISMATCH`:
//!   Condition: `payload.input_forms` is `KemInputSlotForms::Reissue` with matching `parameter_set_form` and `source_credential_form`, and `source_single_use_scope != params.plan_params.identity_scope.to_single_use_scope()` (including `SingleUseScope::Unscoped` and cross-scope `AssetScope` vs `EntitlementScope` mismatches).
//!   Decision: refuses `Reissue` source single-use scope disagreement against `params.plan_params.identity_scope` (`CD-08`, `IC-05`).
//!   Dependency: `IdentityScope::to_single_use_scope` from [`protocol_products::credential_forms`] over `SingleUseScope` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(KemCompositionRefusal::SourceSingleUseScopeMismatch { identifier: params.declaration.identifier(), operation: KemOperation::Reissue, slot: KemInputSlot::SourceCredential, expected_scope: params.plan_params.identity_scope.to_single_use_scope(), actual_scope: source_single_use_scope })`.
//! - `BRANCH-ACCEPT-IDENTITY-BINDING-SCOPE-MISMATCH`:
//!   Condition: `payload.input_forms` is `Issue`, `Reissue`, or `Decapsulate` with matching preceding product-slot descriptors, and `identity_binding.identity_scope() != params.plan_params.identity_scope`.
//!   Decision: refuses `AssetDeployment` bindings under `IdentityScope::Entitlement` and `EntitlementToken` bindings under `IdentityScope::Asset` (`CD-08`, `IC-05`).
//!   Dependency: `KemIdentityBindingForm::identity_scope` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::IdentityBindingScopeMismatch { identifier: params.declaration.identifier(), operation: params.plan_params.operation, slot: KemInputSlot::IdentityBinding, expected_scope: params.plan_params.identity_scope, actual_scope: identity_binding.identity_scope() })`.
//! - `BRANCH-ACCEPT-IDENTITY-BINDING-CAPABILITY-MISMATCH`:
//!   Condition: `payload.input_forms` is `Issue`, `Reissue`, or `Decapsulate` with `identity_binding.identity_scope() == params.plan_params.identity_scope`, and `!identity_binding.admits_capability_choice(params.declaration.capability_choice())` (such as `EntitlementIdFormDescriptor::ProtocolBytes64` on purely classical `Bls12_381` or `Bn254` pairing members).
//!   Decision: refuses capability-incompatible entitlement identifier widths on `KemInputSlot::IdentityBinding` (`IC-05`, `CD-08`).
//!   Dependency: `KemIdentityBindingForm::admits_capability_choice` from [`crate::declaration`] over `EntitlementIdFormDescriptor` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(KemCompositionRefusal::IdentityBindingCapabilityMismatch { identifier: params.declaration.identifier(), operation: params.plan_params.operation, slot: KemInputSlot::IdentityBinding, capability_choice: params.declaration.capability_choice(), identity_binding })`.
//! - `BRANCH-ACCEPT-ENTITLEMENT-ID-CHAIN-FORMS-MISMATCH`:
//!   Condition: `payload.input_forms` is `Issue`, `Reissue`, or `Decapsulate` with capability-admitted `KemIdentityBindingForm::EntitlementToken { entitlement_id_form, .. }`, `params.suite_expectations` is `Some(expectations)`, and `entitlement_id_form != expectations.chain_forms.entitlement_form()` (such as `DualC12Bls12_381` paired with `ProtocolBytes64` under `SuiteChainFormsIdentifier::Evm` or `EvmUint256` under `SuiteChainFormsIdentifier::ChainPq`).
//!   Decision: enforces exact `EntitlementIdFormDescriptor` width agreement (`EvmUint256` vs `ProtocolBytes64`) against the suite's `SuiteChainFormsIdentifier` (`IC-05`).
//!   Dependency: `SuiteChainFormsIdentifier::entitlement_form` from [`protocol_products::compatibility_suite`] and `KemIdentityBindingForm::deployment_id_form` from [`crate::declaration`] over [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(KemCompositionRefusal::EntitlementIdChainFormsMismatch { identifier: params.declaration.identifier(), operation: params.plan_params.operation, slot: KemInputSlot::IdentityBinding, chain_forms: expectations.chain_forms, expected_form: expectations.chain_forms.entitlement_form(), actual_form: entitlement_id_form })`.
//! - `BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-INPUT`:
//!   Condition: all input-slot checks pass, `payload.single_use_input_form` is `Some(actual_form)`, and `!params.plan_params.operation.consumes_single_use_input()` (`Setup`, `Encapsulate`, or `Decapsulate`).
//!   Decision: refuses outer single-use wrapper metadata supplied to an operation that consumes zero single-use inputs (`IC-05`).
//!   Dependency: `KemOperation::consumes_single_use_input` from [`crate::declaration`].
//!   Outcome: returns `Err(KemCompositionRefusal::UnexpectedSingleUseInputForOperation { identifier: params.declaration.identifier(), operation: params.plan_params.operation, actual_form })`.
//! - `BRANCH-ACCEPT-SINGLE-USE-PAYLOAD-KIND-MISMATCH`:
//!   Condition: `params.plan_params.operation` is `Issue` (`KemInputSlot::IssuanceSecret`) or `Reissue` (`KemInputSlot::SourceCredential`), `payload.single_use_input_form` is `Some(single_use_form)`, and `single_use_form.payload_kind() != SingleUsePayloadKind::Secret` (such as `SingleUseFormDescriptor::PublicUnscoped`).
//!   Decision: refuses non-secret public single-use wrapper descriptors on secret-consuming credential-KEM operations (`IC-05`).
//!   Dependency: `SingleUseFormDescriptor::payload_kind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(KemCompositionRefusal::SingleUseInputPayloadKindMismatch { identifier: params.declaration.identifier(), operation: params.plan_params.operation, slot, expected_kind: SingleUsePayloadKind::Secret, actual_kind: single_use_form.payload_kind() })`.
//! - `BRANCH-ACCEPT-SINGLE-USE-SCOPE-MISMATCH`:
//!   Condition: `params.plan_params.operation` is `Issue` or `Reissue`, `payload.single_use_input_form` is `Some(single_use_form)` with `SingleUsePayloadKind::Secret`, and `single_use_form.scope() != params.plan_params.identity_scope.to_single_use_scope()`.
//!   Decision: refuses `Unscoped` or cross-scope `SingleUseFormDescriptor` wrappers before receipt inspection or single-use commit (`CD-08`, `IC-05`).
//!   Dependency: `SingleUseFormDescriptor::scope` from [`boundary_wrappers::single_use_wrapper`] and `IdentityScope::to_single_use_scope` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(KemCompositionRefusal::SingleUseInputScopeMismatch { identifier: params.declaration.identifier(), operation: params.plan_params.operation, slot, expected_scope: params.plan_params.identity_scope.to_single_use_scope(), actual_scope: single_use_form.scope() })`.
//! - `BRANCH-ACCEPT-SINGLE-USE-SECRET-MATERIAL-MISMATCH`:
//!   Condition: `params.plan_params.operation` is `Issue` (requiring `SecretMaterialKind::IssuanceSecret` and `SecretCustodyClass::CustodyProtected`) or `Reissue` (requiring `SecretMaterialKind::DecryptedCredential` and `SecretCustodyClass::MemoryOnly`), and the secret-backed `SingleUseFormDescriptor` carries a `SecretFormDescriptor` whose `material_kind()` or `custody_class()` disagrees with the consuming slot's classification.
//!   Decision: prevents conflation between custody-protected issuance secrets, memory-only decrypted credentials, and foreign secret kinds before receipt decode (`IC-05`).
//!   Dependency: `SingleUseFormDescriptor::secret_form` from [`boundary_wrappers::single_use_wrapper`] and `SecretFormDescriptor::material_kind` / `SecretFormDescriptor::custody_class` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(KemCompositionRefusal::SingleUseInputSecretMaterialMismatch { identifier: params.declaration.identifier(), operation: params.plan_params.operation, slot, expected_material, expected_custody, actual_material, actual_custody })`.
//! - `BRANCH-ACCEPT-SINGLE-USE-BYTE-LENGTH-OUT-OF-BOUNDS`:
//!   Condition: `params.plan_params.operation` is `Issue` or `Reissue`, `payload.single_use_input_form` carries the expected scoped `SecretMaterialKind` and `SecretCustodyClass`, and `secret_form.declared_byte_length()` lies outside `MIN_SECRET_BYTE_LENGTH..=max_encoded_bytes` (`MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES`, `BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES`, or `MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES` on `Issue`; `MAX_C12_MP_CREDENTIAL_ENCODED_BYTES`, `BLS12_381_CREDENTIAL_ENCODED_BYTES`, `BN254_CREDENTIAL_ENCODED_BYTES`, or `MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES` on `Reissue`).
//!   Decision: refuses zero-length or ceiling-exceeding secret wrapper descriptors ahead of receipt decode (`IC-05`).
//!   Dependency: `SecretFormDescriptor::declared_byte_length` and `MIN_SECRET_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`], and versioned encoded ceiling constants from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds { identifier: params.declaration.identifier(), operation: params.plan_params.operation, slot, min_bytes: MIN_SECRET_BYTE_LENGTH, max_bytes: max_encoded_bytes, actual_bytes: secret_form.declared_byte_length() })`.
//! - `BRANCH-ACCEPT-ASSET-SCOPE-OUTPUT-FORMS`:
//!   Condition: all plan-parameter, member-scope, optional suite-expectation, input-slot descriptor, identity-binding, and optional single-use wrapper checks succeed with `params.plan_params.identity_scope == IdentityScope::Asset` (across `Setup`, `Issue` for `Mint` or `Replacement`, `Reissue` for `Resale` or holder-assisted `Grant` under `SingleUseCommitMode::HolderAssistedGrantEmission`, `Encapsulate`, and `Decapsulate` on `C12MpCat5`, `C12MpCat3`, and `Bb1*` asset-scope members).
//!   Decision: computes `KemOutputSlotForms::resolve_for_operation(params.plan_params.operation, credential_form)` with `SingleUseScope::AssetScope` and asset-scoped `KemSlotInheritanceRule` provenance (`CD-08`, `IC-05`).
//!   Dependency: `KemOutputSlotForms::resolve_for_operation` from [`crate::declaration`].
//!   Outcome: returns `Ok(KemOutputSlotForms)` carrying the resolved asset-scope output slot descriptors directly.
//! - `BRANCH-ACCEPT-ENTITLEMENT-SCOPE-OUTPUT-FORMS`:
//!   Condition: all plan-parameter, member-scope, optional suite-expectation, input-slot descriptor, identity-binding, and optional single-use wrapper checks succeed with `params.plan_params.identity_scope == IdentityScope::Entitlement` (across `Setup`, `Issue` for `Mint` or `Replacement`, `Reissue` for `Resale`, `Encapsulate`, and `Decapsulate` on classical `C11a` `Bb1*` and hybrid `Alternative D` `DualC12Bls12_381` members, with holder-assisted `Grant` refused earlier).
//!   Decision: computes `KemOutputSlotForms::resolve_for_operation(params.plan_params.operation, credential_form)` with `SingleUseScope::EntitlementScope` and `EntitlementBinding` inheritance provenance (`CD-08`, `IC-05`).
//!   Dependency: `KemOutputSlotForms::resolve_for_operation` from [`crate::declaration`].
//!   Outcome: returns `Ok(KemOutputSlotForms)` carrying the resolved entitlement-scope output slot descriptors directly.
//!
//! Branches (`KemCompositionRefusal::fmt` for `std::fmt::Display` and `KemCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE`:
//!   Condition: any closed variant of `KemCompositionRefusal` is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` formats the diagnostic message from canonical identifier spellings (`name()`), non-secret byte bounds, and upstream `KemDeclarationError` text without using `Debug` output as an identifier name and with zero raw secret material (`IC-05`, `CD-08`).
//!   Dependency: `<Identifier>::name` across [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`], `KemDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a deterministic secret-free human-readable composition-refusal message and returns `std::fmt::Result`.
//! - `BRANCH-COMPOSITION-REFUSAL-SOURCE-DECLARATION`:
//!   Condition: `KemCompositionRefusal::Declaration(error)` is inspected via `std::error::Error::source`.
//!   Decision: surfaces the underlying `KemDeclarationError` reference intact for standard error-chain inspection.
//!   Dependency: none.
//!   Outcome: returns `Some(error)`.
//! - `BRANCH-COMPOSITION-REFUSAL-SOURCE-NONE`:
//!   Condition: any self-originated `KemCompositionRefusal` variant other than `Declaration` is inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` over all twenty-four non-wrapping refusal variants identifies no lower-level `std::error::Error` source.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_identity_bindings;
#[cfg(test)]
mod test_output_slot_forms;
#[cfg(test)]
mod test_refusal_diagnostics;
#[cfg(test)]
mod test_refusal_source;
#[cfg(test)]
mod test_slots_and_bindings;
#[cfg(test)]
mod test_suite_expectations;
#[cfg(test)]
mod test_suite_primitives;
#[cfg(test)]
mod test_wrapper_secret_bounds;
#[cfg(test)]
mod test_wrappers_and_outputs;
mod validation;

use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::declaration::KemOutputSlotForms;

pub use self::interface::{
    KemAcceptanceDeps, KemAcceptanceFn, KemAcceptanceParams, KemAcceptancePayload,
    KemAcceptanceReturn, KemCompositionRefusal, KemSuiteExpectations,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    KemAcceptanceDepsOverrides, KemAcceptanceParamsOverrides, KemAcceptancePayloadOverrides,
    KemSuiteExpectationsOverrides, build_kem_acceptance_deps, build_kem_acceptance_params,
    build_kem_acceptance_payload, build_kem_suite_expectations, mock_accept_kem_forms,
};

use self::validation::{
    check_input_slot_forms, check_single_use_wrapper, check_suite_expectations,
};

/// Evaluates credential-KEM plan parameters, member identity-scope capability, `CD-08` holder-assisted grant posture, optional `IC-05` compatibility-suite expectations, input slot form descriptors, and optional outer single-use wrapper metadata ahead of DAG fold admission and pre-decode receipt checks.
///
/// # Examples
///
/// ```
/// // Covers: CD-08, IC-05, BRANCH-ACCEPT-ASSET-SCOPE-OUTPUT-FORMS, BRANCH-ACCEPT-ENTITLEMENT-SCOPE-OUTPUT-FORMS
/// // Contract: accept_kem_forms admits Asset-scoped holder-assisted Reissue Grant on C12MpCat5 and Entitlement-scoped Reissue Resale on DualC12Bls12_381, returning their computed KemOutputSlotForms.
/// // Arrange: canonical C12MpCat5 Asset Reissue Grant and DualC12Bls12_381 Entitlement Reissue Resale params and payloads.
/// // Act: invoke accept_kem_forms on both pre-decode receipt check payloads.
/// // Assert: C12MpCat5 returns Asset-scoped C12MpCat5Asset Reissue outputs and DualC12Bls12_381 returns Entitlement-scoped AlternativeDDualEntitlement Reissue outputs.
/// use boundary_wrappers::single_use_wrapper::SingleUseScope;
/// use kem_port::acceptance::{
///     KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, accept_kem_forms,
/// };
/// use kem_port::declaration::{
///     KemIdentifier, KemIdentityBindingForm, KemInputSlotForms, KemOperation,
///     KemOutputSlotForms, KemStagePlanParams,
/// };
/// use protocol_products::credential_forms::{
///     CredentialProductFormDescriptor, IdentityScope, ParameterSetFormDescriptor,
///     ReissueWitnessFormDescriptor,
/// };
/// use protocol_products::delivery_statements::DeliveryPurpose;
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
/// };
///
/// // Arrange
/// let deps = KemAcceptanceDeps {};
/// let asset_params = KemAcceptanceParams {
///     declaration: KemIdentifier::C12MpCat5.canonical_declaration()?,
///     plan_params: KemStagePlanParams {
///         operation: KemOperation::Reissue,
///         identity_scope: IdentityScope::Asset,
///         delivery_purpose: Some(DeliveryPurpose::Grant),
///     },
///     suite_expectations: None,
/// };
/// let asset_payload = KemAcceptancePayload {
///     input_forms: KemInputSlotForms::Reissue {
///         parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
///         source_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
///         source_single_use_scope: SingleUseScope::AssetScope,
///         identity_binding: KemIdentityBindingForm::AssetDeployment {
///             deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         },
///     },
///     single_use_input_form: None,
/// };
/// let entitlement_params = KemAcceptanceParams {
///     declaration: KemIdentifier::DualC12Bls12_381.canonical_declaration()?,
///     plan_params: KemStagePlanParams {
///         operation: KemOperation::Reissue,
///         identity_scope: IdentityScope::Entitlement,
///         delivery_purpose: Some(DeliveryPurpose::Resale),
///     },
///     suite_expectations: None,
/// };
/// let entitlement_payload = KemAcceptancePayload {
///     input_forms: KemInputSlotForms::Reissue {
///         parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
///         source_credential_form: CredentialProductFormDescriptor::AlternativeDDualEntitlement,
///         source_single_use_scope: SingleUseScope::EntitlementScope,
///         identity_binding: KemIdentityBindingForm::EntitlementToken {
///             deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///             entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
///         },
///     },
///     single_use_input_form: None,
/// };
///
/// // Act
/// let asset_outputs = accept_kem_forms(&deps, asset_params, asset_payload)?;
/// let entitlement_outputs = accept_kem_forms(&deps, entitlement_params, entitlement_payload)?;
///
/// // Assert
/// assert_eq!(
///     asset_outputs,
///     KemOutputSlotForms::Reissue {
///         reissued_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
///         reissue_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
///     }
/// );
/// assert_eq!(
///     entitlement_outputs,
///     KemOutputSlotForms::Reissue {
///         reissued_credential_form:
///             CredentialProductFormDescriptor::AlternativeDDualEntitlement,
///         reissue_witness_form:
///             ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer,
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: CD-08, IC-05, BRANCH-ACCEPT-REFUSE-HOLDER-GRANT-ENTITLEMENT-SCOPE
/// // Contract: accept_kem_forms refuses holder-assisted DeliveryPurpose::Grant authorship under IdentityScope::Entitlement across classical C11a and hybrid Alternative D suites.
/// // Arrange: DualC12Bls12_381 Reissue Grant under IdentityScope::Entitlement.
/// // Act: evaluate accept_kem_forms on the entitlement grant request.
/// // Assert: returns Err(KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope) requiring IdentityScope::Asset.
/// use boundary_wrappers::single_use_wrapper::SingleUseScope;
/// use kem_port::acceptance::{
///     KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, KemCompositionRefusal,
///     accept_kem_forms,
/// };
/// use kem_port::declaration::{
///     KemIdentifier, KemIdentityBindingForm, KemInputSlotForms, KemOperation,
///     KemStagePlanParams,
/// };
/// use protocol_products::credential_forms::{
///     CredentialForm, CredentialProductFormDescriptor, IdentityScope,
///     ParameterSetFormDescriptor,
/// };
/// use protocol_products::delivery_statements::DeliveryPurpose;
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
/// };
///
/// // Arrange
/// let deps = KemAcceptanceDeps {};
/// let params = KemAcceptanceParams {
///     declaration: KemIdentifier::DualC12Bls12_381.canonical_declaration()?,
///     plan_params: KemStagePlanParams {
///         operation: KemOperation::Reissue,
///         identity_scope: IdentityScope::Entitlement,
///         delivery_purpose: Some(DeliveryPurpose::Grant),
///     },
///     suite_expectations: None,
/// };
/// let payload = KemAcceptancePayload {
///     input_forms: KemInputSlotForms::Reissue {
///         parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
///         source_credential_form: CredentialProductFormDescriptor::AlternativeDDualEntitlement,
///         source_single_use_scope: SingleUseScope::EntitlementScope,
///         identity_binding: KemIdentityBindingForm::EntitlementToken {
///             deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///             entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
///         },
///     },
///     single_use_input_form: None,
/// };
///
/// // Act
/// let refusal = accept_kem_forms(&deps, params, payload);
///
/// // Assert
/// assert_eq!(
///     refusal,
///     Err(KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope {
///         identifier: KemIdentifier::DualC12Bls12_381,
///         operation: KemOperation::Reissue,
///         identity_scope: IdentityScope::Entitlement,
///         credential_form: CredentialForm::AlternativeDDualEntitlement,
///         attempted_purpose: DeliveryPurpose::Grant,
///         required_grant_scope: IdentityScope::Asset,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_kem_forms(
    _deps: &KemAcceptanceDeps,
    params: KemAcceptanceParams,
    payload: KemAcceptancePayload,
) -> KemAcceptanceReturn {
    let identifier = params.declaration.identifier();
    let operation = params.plan_params.operation;
    let identity_scope = params.plan_params.identity_scope;

    if !params.plan_params.admits_operation_purpose() {
        return Err(KemCompositionRefusal::InvalidOperationDeliveryPurpose {
            identifier,
            operation,
            attempted_purpose: params.plan_params.delivery_purpose,
        });
    }

    let provided_slots_operation = payload.input_forms.operation();
    if provided_slots_operation != operation {
        return Err(KemCompositionRefusal::OperationInputSlotsDisagreement {
            identifier,
            planned_operation: operation,
            provided_slots_operation,
        });
    }

    let credential_form = params
        .declaration
        .resolve_credential_form(identity_scope)
        .map_err(KemCompositionRefusal::Declaration)?;

    if params
        .plan_params
        .is_holder_assisted_grant_under_entitlement_scope()
        && !params
            .declaration
            .supported_scopes()
            .admits_holder_assisted_grant_for_scope(identity_scope)
        && !credential_form.admits_holder_assisted_grant()
    {
        return Err(
            KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope {
                identifier,
                operation,
                identity_scope,
                credential_form,
                attempted_purpose: DeliveryPurpose::Grant,
                required_grant_scope: IdentityScope::Asset,
            },
        );
    }

    if let Some(expectations) = params.suite_expectations {
        check_suite_expectations(&params.declaration, credential_form, expectations)?;
    }

    check_input_slot_forms(
        &params.declaration,
        credential_form,
        identity_scope,
        params.suite_expectations,
        payload.input_forms,
    )?;

    if let Some(single_use_form) = payload.single_use_input_form {
        check_single_use_wrapper(
            identifier,
            operation,
            identity_scope,
            credential_form,
            single_use_form,
        )?;
    }

    match identity_scope {
        IdentityScope::Asset => Ok(KemOutputSlotForms::resolve_for_operation(
            operation,
            credential_form,
        )),
        IdentityScope::Entitlement => Ok(KemOutputSlotForms::resolve_for_operation(
            operation,
            credential_form,
        )),
    }
}
