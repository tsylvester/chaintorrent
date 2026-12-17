//! Signature scheme, `RFC 10073` component-key non-reuse, layer-authority (`secp256k1` carrying zero rotation or migration authority), and domain-context bound pre-run fold and receipt acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-acceptance folder owns the single deterministic form-acceptance entrypoint for `signature-port` with zero concrete, algebraic-capability, process-boundary, or vendor cryptographic dependencies.
//! Both the pre-run DAG fold and each concrete's pre-decode receipt check invoke `accept_signature_forms` over a member's `SignatureMemberDeclaration`, the stage's `SignatureStagePlanParams` and wired `SignatureCollaboratorSet`, and closed input form descriptors carrying zero runtime payload values, computing the emitted `DigitalSignatureFormDescriptor` or `SignatureVerificationFormDescriptor` and its `SignatureOutputFormInheritance` from declarations and plan parameters alone.
//! `SignatureCompositionRefusal` is a distinct pre-run composition-refusal type separate from `SignatureError` so the DAG fold rejects incompatible plans prior to collaborator construction or side effects, while concretes and the family call invoke `accept_signature_forms` on receipt ahead of `decode_receipt` and map any receipt-time descriptor refusal into `ValueRefusal` (`ReceiptFormRefusal`) without decoding wire bytes or consuming move-only `SingleUseSigningMaterial` from [`crate::declaration`].
//! Address derivation and subset-only public-key recovery remain excluded across all eight declared members (`Verify` always requires an explicit `VerifyingKeyFormDescriptor` input slot even on `SignatureSchemeId::Secp256k1`, keeping `ISignaturePort` cohesive while `PrincipalId` width belongs to [`protocol_products::deployment_identity`], `CR-03`), `SignatureLayerRole::PqAnchorRotationAndMigration` admits `SignatureSchemeId::MlDsa87` exclusively so `SignatureSchemeId::Secp256k1` and all other schemes carry zero rotation or cross-chain migration authority (`X33`), replay binding is checked strictly through `ReplayKeyingModeIdentifier` explicit-nonce regimes rather than signature bytes (`X33`), and `RFC 10073` `.49`/`.46` `P-384` composite component keys are isolated from standalone and cross-composite key reuse (`S40`).
//!
//! Requirements:
//! - `CR-03`
//! - `S40`
//! - `X33`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Four-slot trusted dependency and input-form types (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` on every closed-set enum and `Copy` form bundle, carrying zero runtime payload values and zero production `Default` implementations):
//!   - `SignatureAcceptanceDeps` (`pub struct SignatureAcceptanceDeps {}`), fieldless because pre-run fold and pre-decode receipt acceptance is a pure deterministic check over static member declarations, stage plan parameters, and closed form descriptors with zero process-boundary or inner family calls.
//!   - `SignatureSigningCustodyForm` (`Persistent { secret_form: SecretFormDescriptor }` over [`boundary_wrappers::secret_wrapper`], `SingleUse { single_use_form: SingleUseFormDescriptor }` over [`boundary_wrappers::single_use_wrapper`]):
//!     Models whether a `Sign` stage's `SignatureInputSlot::SigningKey` arrives inside persistent `SigningKeyProduct` `SecretWrapper` custody or move-only `SingleUseSigningMaterial` `SingleUseWrapper` custody so wrapper custody class (`SecretCustodyClass::CustodyProtected`), single-use scope (`SingleUseScope::Unscoped`), single-use payload confidentiality (`SingleUsePayloadKind::Secret`), and exact secret descriptor length and `SecretMaterialKind` are verified ahead of receipt decoding or single-use consumption; exposes `const fn for_persistent_key(form: SigningKeyFormDescriptor) -> Self`, `const fn for_single_use_key(form: SigningKeyFormDescriptor) -> Self`, `const fn secret_form(self) -> Option<SecretFormDescriptor>`, and `const fn single_use_form(self) -> Option<SingleUseFormDescriptor>`.
//!   - `SignatureSignInputForms { pub signing_key_form: SigningKeyFormDescriptor, pub signing_custody_form: SignatureSigningCustodyForm, pub message_form: SignatureMessageFormDescriptor }` and `SignatureVerifyInputForms { pub verifying_key_form: VerifyingKeyFormDescriptor, pub message_form: SignatureMessageFormDescriptor, pub signature_form: DigitalSignatureFormDescriptor }` over [`crate::declaration`], requiring an explicit `VerifyingKeyFormDescriptor` slot across all eight schemes (`SignatureSchemeId::Secp256k1` included) so no subset-only public-key recovery path exists (`CR-03`).
//!   - `SignatureInputForms` (`Sign(SignatureSignInputForms)`, `Verify(SignatureVerifyInputForms)`), exposing `const fn operation(self) -> SignatureOperationKind`.
//!   - `SignatureProtocolFormBinding` (`HandshakeCommitment(HandshakeKeyCommitmentFormDescriptor)`, `PqAnchorCommitment(PqKeyCommitmentFormDescriptor)`, `DidAnchor(DidDocumentAnchorFormDescriptor)` over [`protocol_products::key_commitment`], `SignedIntent(SignedIntentFormDescriptor)`, `ClaimVoucher(ClaimVoucherFormDescriptor)` over [`protocol_products::intent_and_voucher_forms`], and `PrincipalWidth(PrincipalIdFormDescriptor)` over [`protocol_products::deployment_identity`]), typing optional cross-family companion product form bindings checked during the pre-run DAG fold without inline unions.
//! - Optional DAG key-commitment provenance bundle `SignatureKeyProvenance` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `None` on pre-decode receipt checks where decoded commitment comparisons run after `decode_receipt` as runtime `ValueRefusal`):
//!   - Carries `pub active_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES]`, `pub signature_signer_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>`, `pub composite_components: Option<CompositeComponentKeyCommitments>`, `pub peer_standalone_key_commitments: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>`, and `pub peer_composite_component_commitments: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>` over `BYTES64_IDENTIFIER_BYTES` from [`protocol_products::deployment_identity`] and `CompositeComponentKeyCommitments` plus `MAX_DECLARED_COMPONENT_EXCLUSIONS` (`64`) from [`crate::declaration`], enforcing bidirectional `RFC 10073` `.49`/`.46` `P-384` composite component-key non-reuse (`S40`) and `Verify` signer-commitment provenance in the DAG fold.
//! - Acceptance parameter, payload, computed-output, refusal, and entrypoint types:
//!   - `SignatureAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub declaration: SignatureMemberDeclaration`, `pub plan_params: SignatureStagePlanParams`, `pub collaborator_set: SignatureCollaboratorSet` over [`crate::declaration`], checking that the wired collaborator bundle matches `declaration.collaborator_set()` — `SignatureCollaboratorSet::RandomSource` for hedged `ML-DSA` and `P-384` composite schemes, `SignatureCollaboratorSet::None` for deterministic `Ed25519`, `Secp256k1`, `EcdsaP256`, and `EcdsaP384` schemes, `CR-03`, `S40`).
//!   - `SignatureAcceptancePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `pub input_forms: SignatureInputForms`, `pub protocol_binding: Option<SignatureProtocolFormBinding>`, `pub provenance: Option<SignatureKeyProvenance>`).
//!   - `SignatureEmittedOutputForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `DigitalSignature(DigitalSignatureFormDescriptor)`, `VerificationReceipt(SignatureVerificationFormDescriptor)` over [`crate::declaration`]), exposing `const fn operation(self) -> SignatureOperationKind`, `const fn scheme_id(self) -> SignatureSchemeId` over [`protocol_products::key_commitment`], and `const fn output_inheritance(self) -> SignatureOutputFormInheritance`.
//!   - `SignatureAcceptedForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub member_identifier: SignatureIdentifier`, `pub scheme_id: SignatureSchemeId`, `pub collaborator_set: SignatureCollaboratorSet`, `pub key_usage_isolation: SignatureKeyUsageIsolation`, `pub layer_role: SignatureLayerRole`, `pub context_policy: SignatureContextPolicy`, `pub declared_context_bounds: SignatureByteWidthBounds`, `pub required_replay_mode: Option<ReplayKeyingModeIdentifier>`, `pub emitted_form: SignatureEmittedOutputForm`, `pub output_inheritance: SignatureOutputFormInheritance`), returned directly without any per-function return wrapper.
//!   - Uniquely owned thread-safe pre-run composition refusal `SignatureCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret or commitment bytes, and `std::error::Error::source` returning `None`):
//!     - Collaborator, operation, layer-authority (`X33`), and domain-context (`CR-03`) variants:
//!       `CollaboratorSetMismatch { member_identifier: SignatureIdentifier, scheme_id: SignatureSchemeId, expected_set: SignatureCollaboratorSet, actual_set: SignatureCollaboratorSet }`, `OperationMismatch { planned_operation: SignatureOperationKind, actual_operation: SignatureOperationKind }`, `PqRotationAndMigrationAuthorityDenied { member_identifier: SignatureIdentifier, scheme_id: SignatureSchemeId, layer_role: SignatureLayerRole }`, `SchemeDisallowedForLayer { member_identifier: SignatureIdentifier, scheme_id: SignatureSchemeId, layer_role: SignatureLayerRole }`, and `ContextPolicyDisallowedForLayerAndScheme { scheme_id: SignatureSchemeId, layer_role: SignatureLayerRole, context_policy: SignatureContextPolicy }`.
//!     - `Sign` input-slot and secret/single-use custody variants:
//!       `SigningKeySchemeOrIsolationMismatch { expected_scheme: SignatureSchemeId, actual_scheme: SignatureSchemeId, expected_isolation: SignatureKeyUsageIsolation, actual_isolation: SignatureKeyUsageIsolation }`, `SigningKeyMaterialKindMismatch { layer_role: SignatureLayerRole, expected_kind: SecretMaterialKind, actual_kind: SecretMaterialKind }`, `UnacceptedSigningKeyForm { member_identifier: SignatureIdentifier, form_descriptor: SigningKeyFormDescriptor }`, `MemoryOnlySigningCustodyForbidden { custody_class: SecretCustodyClass }`, `InvalidSingleUseSigningScope { actual_scope: SingleUseScope }`, `InvalidSingleUseSigningPayloadKind { actual_kind: SingleUsePayloadKind }`, and `SigningCustodyDescriptorMismatch { signing_key_form: SigningKeyFormDescriptor, actual_custody_form: SignatureSigningCustodyForm }`.
//!     - `Verify` input-slot, shared `MessageTranscript`, and companion protocol-binding variants:
//!       `UnacceptedVerifyingKeyForm { member_identifier: SignatureIdentifier, expected_scheme: SignatureSchemeId, form_descriptor: VerifyingKeyFormDescriptor }`, `UnacceptedDigitalSignatureForm { member_identifier: SignatureIdentifier, expected_scheme: SignatureSchemeId, expected_isolation: SignatureKeyUsageIsolation, form_descriptor: DigitalSignatureFormDescriptor }`, `MessageLayerOrContextMismatch { planned_layer_role: SignatureLayerRole, message_layer_role: SignatureLayerRole, planned_context_policy: SignatureContextPolicy, message_context_policy: SignatureContextPolicy, planned_replay_mode: Option<ReplayKeyingModeIdentifier>, message_replay_mode: Option<ReplayKeyingModeIdentifier> }`, `UnacceptedMessageForm { member_identifier: SignatureIdentifier, form_descriptor: SignatureMessageFormDescriptor }`, and `IncompatibleProtocolFormBinding { layer_role: SignatureLayerRole, scheme_id: SignatureSchemeId, binding: SignatureProtocolFormBinding }`.
//!     - DAG key-commitment provenance and `S40` `RFC 10073` component-key non-reuse variants:
//!       `ZeroProvenanceCommitment`, `TooManyProvenanceCommitments { actual_count: usize, max_count: usize }`, `ProvenanceSignerCommitmentMismatch { operation: SignatureOperationKind }`, `MissingCompositeComponentProvenance { scheme_id: SignatureSchemeId }`, `UnexpectedCompositeComponentProvenance { scheme_id: SignatureSchemeId }`, `DuplicateCompositeComponentProvenance { scheme_id: SignatureSchemeId }`, and `CompositeComponentKeyReuseForbidden { scheme_id: SignatureSchemeId, isolation: SignatureKeyUsageIsolation }`.
//!   - Direct return alias `SignatureAcceptanceReturn` (`Result<SignatureAcceptedForms, SignatureCompositionRefusal>`), function-pointer alias `AcceptSignatureFormsFn` (`fn(&SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload) -> SignatureAcceptanceReturn`), and primary acceptance function `accept_signature_forms(deps: &SignatureAcceptanceDeps, params: SignatureAcceptanceParams, payload: SignatureAcceptancePayload) -> SignatureAcceptanceReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Default`-derived `<Type>Overrides` structs and `build_<type>` builders producing valid accepted production defaults for `SignatureAcceptanceDeps`, `SignatureSignInputForms`, `SignatureVerifyInputForms`, `SignatureKeyProvenance`, `SignatureAcceptanceParams`, `SignatureAcceptancePayload`, and `SignatureAcceptedForms` (composing upstream builders from [`crate::declaration`] over closed form descriptors from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`]), plus standalone function mock `mock_accept_signature_forms` implementing `AcceptSignatureFormsFn` with zero extra parameters.
//!
//! Branches (`SignatureSigningCustodyForm::for_persistent_key`, `SignatureSigningCustodyForm::for_single_use_key`, `SignatureSigningCustodyForm::secret_form`, `SignatureSigningCustodyForm::single_use_form`):
//! - `BRANCH-CUSTODY-FORM-PERSISTENT`: Condition: `SignatureSigningCustodyForm::for_persistent_key(form)` constructs a persistent custody descriptor, or `secret_form(self)` / `single_use_form(self)` inspects `SignatureSigningCustodyForm::Persistent { secret_form }`.
//!   Decision: projects `form.secret_form_descriptor()` into `Persistent { secret_form }`, and exhaustive `match` returns `Some(secret_form)` on `secret_form` and `None` on `single_use_form`.
//!   Dependency: `SigningKeyFormDescriptor::secret_form_descriptor` from [`crate::declaration`].
//!   Outcome: returns `SignatureSigningCustodyForm::Persistent { secret_form }`, `Some(secret_form)`, or `None`.
//! - `BRANCH-CUSTODY-FORM-SINGLE-USE`: Condition: `SignatureSigningCustodyForm::for_single_use_key(form)` constructs a single-use custody descriptor, or `secret_form(self)` / `single_use_form(self)` inspects `SignatureSigningCustodyForm::SingleUse { single_use_form }`.
//!   Decision: projects `form.single_use_form_descriptor()` into `SingleUse { single_use_form }`, and exhaustive `match` delegates `secret_form` to `single_use_form.secret_form()` and returns `Some(single_use_form)` on `single_use_form`.
//!   Dependency: `SigningKeyFormDescriptor::single_use_form_descriptor` from [`crate::declaration`] and `SingleUseFormDescriptor::secret_form` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `SignatureSigningCustodyForm::SingleUse { single_use_form }`, `Option<SecretFormDescriptor>`, or `Some(single_use_form)`.
//!
//! Branches (`SignatureInputForms::operation`, `SignatureEmittedOutputForm::operation`, `SignatureEmittedOutputForm::scheme_id`, `SignatureEmittedOutputForm::output_inheritance`):
//! - `BRANCH-INPUT-AND-OUTPUT-FORM-PROJECTIONS`: Condition: `SignatureInputForms::operation(self)` or `SignatureEmittedOutputForm::{operation, scheme_id, output_inheritance}(self)` is evaluated on any closed `Sign` / `DigitalSignature` or `Verify` / `VerificationReceipt` variant.
//!   Decision: exhaustive `match` maps `Sign` and `DigitalSignature` to `SignatureOperationKind::Sign` and `Verify` and `VerificationReceipt` to `SignatureOperationKind::Verify`, and delegates `scheme_id` and `output_inheritance` to the carried `DigitalSignatureFormDescriptor` or `SignatureVerificationFormDescriptor`.
//!   Dependency: `DigitalSignatureFormDescriptor::scheme_id`, `DigitalSignatureFormDescriptor::output_inheritance`, `SignatureVerificationFormDescriptor::scheme_id`, and `SignatureVerificationFormDescriptor::output_inheritance` from [`crate::declaration`].
//!   Outcome: returns the exact `SignatureOperationKind`, `SignatureSchemeId`, or `SignatureOutputFormInheritance`.
//!
//! Branches (`SignatureCompositionRefusal::fmt` for `std::fmt::Display` and `SignatureCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any of the twenty-four `SignatureCompositionRefusal` variants is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free refusal diagnostics from canonical identifier and form-descriptor `.name()` spellings, `SecretFormDescriptor` and `SingleUseFormDescriptor` `Display` summaries, and integer bounds alone without raw secret or commitment bytes, and `source` returns `None`.
//!   Dependency: identifier and form-descriptor `name` and `Display` methods from [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: `fmt` writes a secret-free diagnostic message and returns `std::fmt::Result`, and `source` returns `None`.
//!
//! Branches (canonical closed-set and ordered-bundle `Ord` ordering across `SignatureAcceptanceDeps`, `SignatureSigningCustodyForm`, `SignatureSignInputForms`, `SignatureVerifyInputForms`, `SignatureInputForms`, `SignatureProtocolFormBinding`, `SignatureAcceptanceParams`, `SignatureEmittedOutputForm`, and `SignatureAcceptedForms`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set variants and ordered form bundles in `acceptance` are compared via `PartialOrd` / `Ord` across distinct variants and single-field variations or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks one sample of each variant in strictly ascending declared variant order and orders two values of the same variant deterministically by their carried closed-set fields in declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering` with strictly ascending variant order and reproducible `BTreeSet` iteration order.
//!
//! Branches (`accept_signature_forms`):
//! - `BRANCH-ACCEPT-COLLABORATOR-SET-MISMATCH`: Condition: `params.collaborator_set != params.declaration.collaborator_set()` (such as `SignatureCollaboratorSet::None` wired for hedged `MlDsa87`, `MlDsa65`, `CompositeMlDsa87EcdsaP384Sha512`, or `CompositeMlDsa65EcdsaP384Sha512`, or `SignatureCollaboratorSet::RandomSource` wired for deterministic `Ed25519`, `Secp256k1`, `EcdsaP256`, or `EcdsaP384`).
//!   Decision: refuses collaborator-bundle mismatch so hedged schemes always receive injected `entropy-port` randomness and deterministic schemes hold zero uncalled handles in narrow `deps` (`CR-03`, `S40`).
//!   Dependency: `SignatureMemberDeclaration::member_identifier`, `SignatureMemberDeclaration::scheme_id`, and `SignatureMemberDeclaration::collaborator_set` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::CollaboratorSetMismatch { member_identifier, scheme_id, expected_set: params.declaration.collaborator_set(), actual_set: params.collaborator_set })`.
//! - `BRANCH-ACCEPT-OPERATION-MISMATCH`: Condition: `params.collaborator_set == params.declaration.collaborator_set()` and `payload.input_forms.operation() != params.plan_params.operation()`.
//!   Decision: refuses operation disagreement between `SignatureStagePlanParams::operation` and `SignatureInputForms` ahead of slot-descriptor checks (`CR-03`).
//!   Dependency: `SignatureStagePlanParams::operation` from [`crate::declaration`] and `SignatureInputForms::operation`.
//!   Outcome: returns `Err(SignatureCompositionRefusal::OperationMismatch { planned_operation: params.plan_params.operation(), actual_operation: payload.input_forms.operation() })`.
//! - `BRANCH-ACCEPT-PQ-ROTATION-AUTHORITY-DENIED`: Condition: collaborator set and operation match, `params.plan_params.layer_role() == SignatureLayerRole::PqAnchorRotationAndMigration`, and `!params.declaration.has_pq_rotation_and_migration_authority()` (`!params.declaration.scheme_id().has_pq_rotation_and_migration_authority()`, including `SignatureSchemeId::Secp256k1` and every scheme other than `SignatureSchemeId::MlDsa87`).
//!   Decision: enforces `X33` post-quantum anchor rotation and cross-chain `B_freeze` migration authority strictly under `SignatureSchemeId::MlDsa87`, granting zero rotation or migration authority to `SignatureSchemeId::Secp256k1`, classical schemes, or composite schemes (`X33`).
//!   Dependency: `SignatureStagePlanParams::layer_role` and `SignatureMemberDeclaration::has_pq_rotation_and_migration_authority` from [`crate::declaration`], and `SignatureSchemeId::has_pq_rotation_and_migration_authority` from [`protocol_products::key_commitment`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied { member_identifier, scheme_id, layer_role: SignatureLayerRole::PqAnchorRotationAndMigration })`.
//! - `BRANCH-ACCEPT-SCHEME-DISALLOWED-FOR-LAYER`: Condition: collaborator set and operation match, `params.plan_params.layer_role() != SignatureLayerRole::PqAnchorRotationAndMigration`, and `!params.plan_params.layer_role().admits_scheme(params.declaration.scheme_id())`.
//!   Decision: refuses layer-inadmissible schemes (`Secp256k1` outside `BaseChainAccountAndIntent` and `ClaimVoucherAttestation`; non-`MlDsa87` on `ChainPqNativeIntent`; classical schemes on `ChainPqContractSigner`; non-`ML-DSA` on `DidRfc9964Profile`; `Secp256k1`, `EcdsaP256`, and `EcdsaP384` on `HandshakeAndContent`; non-`EcdsaP256`/`EcdsaP384` on `UpstreamIngestAttestation`; and `MlDsa65` and composite schemes on `ClaimVoucherAttestation`) (`CR-03`, `S40`, `X33`).
//!   Dependency: `SignatureLayerRole::admits_scheme` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::SchemeDisallowedForLayer { member_identifier, scheme_id, layer_role: params.plan_params.layer_role() })`.
//! - `BRANCH-ACCEPT-CONTEXT-POLICY-DISALLOWED`: Condition: layer-authority and scheme admission pass, and `!params.plan_params.layer_role().admits_context_policy(params.declaration.scheme_id(), params.plan_params.context_policy())`.
//!   Decision: refuses empty domain `ctx` (`EmptyExternalStandard`) on mandatory-context `(layer_role, scheme_id)` pairs (including non-`Secp256k1` schemes under `BaseChainAccountAndIntent`) and refuses non-empty `ctx` (`RequiredNonEmpty`) on `DidRfc9964Profile` (`CR-03`).
//!   Dependency: `SignatureLayerRole::admits_context_policy` and `SignatureStagePlanParams::context_policy` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme { scheme_id, layer_role: params.plan_params.layer_role(), context_policy: params.plan_params.context_policy() })`.
//! - `BRANCH-ACCEPT-SIGN-KEY-SCHEME-OR-ISOLATION-MISMATCH`: Condition: `payload.input_forms` is `SignatureInputForms::Sign(sign_forms)` after stage layer/context checks pass, and `sign_forms.signing_key_form.scheme_id() != params.declaration.scheme_id()` or `sign_forms.signing_key_form.usage_isolation() != params.declaration.key_usage_isolation()`.
//!   Decision: refuses foreign-scheme or mismatched-isolation signing-key descriptors so standalone `SingleSchemeIsolated` keys never enter `CompositeExclusiveNoComponentReuse` `.49`/`.46` composite stages and composite keys never enter standalone stages (`CR-03`, `S40`).
//!   Dependency: `SigningKeyFormDescriptor::scheme_id`, `SigningKeyFormDescriptor::usage_isolation`, and `SignatureMemberDeclaration::key_usage_isolation` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch { expected_scheme: params.declaration.scheme_id(), actual_scheme: sign_forms.signing_key_form.scheme_id(), expected_isolation: params.declaration.key_usage_isolation(), actual_isolation: sign_forms.signing_key_form.usage_isolation() })`.
//! - `BRANCH-ACCEPT-SIGN-KEY-MATERIAL-KIND-MISMATCH`: Condition: `sign_forms.signing_key_form` matches `params.declaration` on scheme and isolation, and `sign_forms.signing_key_form.material_kind() != params.plan_params.layer_role().required_secret_material_kind()`.
//!   Decision: isolates `SecretMaterialKind::PostQuantumAnchorKey` (`MlDsa87PqAnchorSeed`, `MlDsa87PqAnchorExpanded`) strictly to `SignatureLayerRole::PqAnchorRotationAndMigration` and `SecretMaterialKind::IdentitySigningKey` strictly to all other layers (`CR-03`, `X33`).
//!   Dependency: `SigningKeyFormDescriptor::material_kind` and `SignatureLayerRole::required_secret_material_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::SigningKeyMaterialKindMismatch { layer_role: params.plan_params.layer_role(), expected_kind: params.plan_params.layer_role().required_secret_material_kind(), actual_kind: sign_forms.signing_key_form.material_kind() })`.
//! - `BRANCH-ACCEPT-SIGN-UNACCEPTED-KEY-FORM`: Condition: `sign_forms.signing_key_form` matches scheme, isolation, and layer `SecretMaterialKind`, and `!params.declaration.accepted_signing_key_forms().contains(&sign_forms.signing_key_form)`.
//!   Decision: refuses signing-key representations excluded from the selected member's `accepted_signing_key_forms` (`CR-03`).
//!   Dependency: `SignatureMemberDeclaration::accepted_signing_key_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::UnacceptedSigningKeyForm { member_identifier: params.declaration.member_identifier(), form_descriptor: sign_forms.signing_key_form })`.
//! - `BRANCH-ACCEPT-SIGN-SINGLE-USE-SCOPE-REFUSED`: Condition: `sign_forms.signing_key_form` is accepted by `params.declaration`, and `sign_forms.signing_custody_form` is `SignatureSigningCustodyForm::SingleUse { single_use_form }` with `single_use_form.scope() != SingleUseScope::Unscoped`.
//!   Decision: refuses `AssetScope` and `EntitlementScope` credential-KEM single-use wrappers on the `SigningKey` slot ahead of receipt decoding so unconsumed move-only wrappers remain intact (`CR-03`).
//!   Dependency: `SingleUseFormDescriptor::scope` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::InvalidSingleUseSigningScope { actual_scope: single_use_form.scope() })`.
//! - `BRANCH-ACCEPT-SIGN-SINGLE-USE-PAYLOAD-KIND-REFUSED`: Condition: `sign_forms.signing_custody_form` is `SignatureSigningCustodyForm::SingleUse { single_use_form }` with `single_use_form.scope() == SingleUseScope::Unscoped` and `single_use_form.payload_kind() != SingleUsePayloadKind::Secret`.
//!   Decision: refuses non-secret `PublicUnscoped` single-use wrappers (`DeploymentId`, `SignedIntent`, `ClaimVoucher`) on the secret `SigningKey` slot ahead of receipt decoding (`CR-03`).
//!   Dependency: `SingleUseFormDescriptor::payload_kind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind { actual_kind: single_use_form.payload_kind() })`.
//! - `BRANCH-ACCEPT-SIGN-MEMORY-ONLY-CUSTODY-REFUSED`: Condition: `sign_forms.signing_custody_form` carries a `SecretFormDescriptor` (either `Persistent { secret_form }` or `Unscoped` secret `SingleUse { single_use_form }`) whose `custody_class()` is `SecretCustodyClass::MemoryOnly`.
//!   Decision: refuses memory-only runtime secrets (such as decrypted credentials, piece-group keys, and derived transient keys) as signing-key custody (`CR-03`).
//!   Dependency: `SignatureSigningCustodyForm::secret_form` and `SecretFormDescriptor::custody_class` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden { custody_class: SecretCustodyClass::MemoryOnly })`.
//! - `BRANCH-ACCEPT-SIGN-CUSTODY-DESCRIPTOR-MISMATCH`: Condition: `sign_forms.signing_custody_form` carries `SecretCustodyClass::CustodyProtected` (and `SingleUseScope::Unscoped` plus `SingleUsePayloadKind::Secret` when `SingleUse`), and disagrees with `SignatureSigningCustodyForm::for_persistent_key(sign_forms.signing_key_form)` or `SignatureSigningCustodyForm::for_single_use_key(sign_forms.signing_key_form)`.
//!   Decision: refuses mismatched `SecretMaterialKind` or `declared_byte_length` between the wrapper descriptor and `sign_forms.signing_key_form` before receipt decoding (`CR-03`).
//!   Dependency: `SignatureSigningCustodyForm::for_persistent_key` and `SignatureSigningCustodyForm::for_single_use_key`.
//!   Outcome: returns `Err(SignatureCompositionRefusal::SigningCustodyDescriptorMismatch { signing_key_form: sign_forms.signing_key_form, actual_custody_form: sign_forms.signing_custody_form })`.
//! - `BRANCH-ACCEPT-VERIFY-UNACCEPTED-VERIFYING-KEY-FORM`: Condition: `payload.input_forms` is `SignatureInputForms::Verify(verify_forms)` after stage layer/context checks pass, and `!params.declaration.accepted_verifying_key_forms().contains(&verify_forms.verifying_key_form)` (including any foreign-scheme or mismatched-isolation `VerifyingKeyFormDescriptor`).
//!   Decision: requires an explicit scheme-matched `VerifyingKeyFormDescriptor` across all eight schemes (`SignatureSchemeId::Secp256k1` included, admitting zero subset-only public-key recovery, `CR-03`, `S40`).
//!   Dependency: `SignatureMemberDeclaration::accepted_verifying_key_forms`, `VerifyingKeyFormDescriptor::scheme_id`, and `VerifyingKeyFormDescriptor::usage_isolation` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::UnacceptedVerifyingKeyForm { member_identifier: params.declaration.member_identifier(), expected_scheme: params.declaration.scheme_id(), form_descriptor: verify_forms.verifying_key_form })`.
//! - `BRANCH-ACCEPT-VERIFY-UNACCEPTED-SIGNATURE-FORM`: Condition: `verify_forms.verifying_key_form` is accepted, and `!params.declaration.accepted_signature_forms().contains(&verify_forms.signature_form)`, `verify_forms.signature_form.scheme_id() != verify_forms.verifying_key_form.scheme_id()`, `verify_forms.signature_form.usage_isolation() != verify_forms.verifying_key_form.usage_isolation()`, or `verify_forms.signature_form.signature_byte_bounds()` disagrees with `signature_byte_bounds_for_scheme(params.declaration.scheme_id())`.
//!   Decision: enforces cross-slot scheme, `S40` key-usage isolation, and per-scheme signature byte-width agreement between `VerifyingKey` and `DigitalSignature` (`CR-03`, `S40`).
//!   Dependency: `SignatureMemberDeclaration::accepted_signature_forms`, `DigitalSignatureFormDescriptor::scheme_id`, `DigitalSignatureFormDescriptor::usage_isolation`, and `DigitalSignatureFormDescriptor::signature_byte_bounds` from [`crate::declaration`], and `signature_byte_bounds_for_scheme` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::UnacceptedDigitalSignatureForm { member_identifier: params.declaration.member_identifier(), expected_scheme: params.declaration.scheme_id(), expected_isolation: params.declaration.key_usage_isolation(), form_descriptor: verify_forms.signature_form })`.
//! - `BRANCH-ACCEPT-MESSAGE-LAYER-OR-CONTEXT-MISMATCH`: Condition: key and signature input slots validate on `Sign` or `Verify`, and `message_form.layer_role() != params.plan_params.layer_role()`, `message_form.context_policy() != params.plan_params.context_policy()`, or `message_form.required_replay_keying_mode() != params.plan_params.required_replay_mode()`.
//!   Decision: refuses cross-slot disagreement between `SignatureMessageFormDescriptor` and `params.plan_params` on layer role, `ctx` policy (`CR-03`), or explicit-nonce `ReplayKeyingModeIdentifier` (`X33`).
//!   Dependency: `SignatureMessageFormDescriptor::layer_role`, `SignatureMessageFormDescriptor::context_policy`, `SignatureMessageFormDescriptor::required_replay_keying_mode`, and `SignatureStagePlanParams::required_replay_mode` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::MessageLayerOrContextMismatch { planned_layer_role: params.plan_params.layer_role(), message_layer_role: message_form.layer_role(), planned_context_policy: params.plan_params.context_policy(), message_context_policy: message_form.context_policy(), planned_replay_mode: params.plan_params.required_replay_mode(), message_replay_mode: message_form.required_replay_keying_mode() })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-MESSAGE-FORM`: Condition: `message_form` matches `params.plan_params` on `layer_role`, `context_policy`, and `required_replay_keying_mode`, and `!params.declaration.accepted_message_forms().contains(&message_form)` or `!message_form.admits_scheme(params.declaration.scheme_id())`.
//!   Decision: refuses `SignatureMessageFormDescriptor` variants excluded from the selected member's `accepted_message_forms` (`CR-03`, `X33`).
//!   Dependency: `SignatureMemberDeclaration::accepted_message_forms` and `SignatureMessageFormDescriptor::admits_scheme` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::UnacceptedMessageForm { member_identifier: params.declaration.member_identifier(), form_descriptor: message_form })`.
//! - `BRANCH-ACCEPT-PROTOCOL-BINDING-INCOMPATIBLE`: Condition: single-family slot forms validate and `payload.protocol_binding` is `Some(binding)` whose closed variant conflicts with `(params.plan_params.layer_role(), params.declaration.scheme_id())`:
//!   `HandshakeCommitment(PostQuantumOrHybridHandshake | LaunchStageHandshake)` outside `HandshakeAndContent` or failing `form.admits_scheme(scheme_id)` (refusing classical `Ed25519` under `PostQuantumOrHybridHandshake`), or `HandshakeCommitment(AnySchemeSigner)` outside `{ClaimVoucherAttestation, BaseChainAccountAndIntent, ChainPqContractSigner, UpstreamIngestAttestation}` or failing `form.admits_scheme(scheme_id)`;
//!   `PqAnchorCommitment(_)` outside `PqAnchorRotationAndMigration` or with `!scheme_id.has_pq_rotation_and_migration_authority()` (`0` `Secp256k1` authority, `X33`);
//!   `DidAnchor(form)` outside `DidRfc9964Profile`, with `form.verification_method_encoding().is_none()` (`OnChainJcsDigest`), or outside `{MlDsa87, MlDsa65}`;
//!   `SignedIntent(form)` where `EvmEip712` (`Caip2ChainNamespace::Eip155`, `PrincipalIdFormDescriptor::EvmBytes20`) pairs outside `BaseChainAccountAndIntent`, or `PqNativeMlDsa87` (`Caip2ChainNamespace::ChainPq`, `PrincipalIdFormDescriptor::ProtocolBytes64`) pairs outside `ChainPqNativeIntent` or with `!scheme_id.has_pq_rotation_and_migration_authority()` (`X33`);
//!   `ClaimVoucher(form)` outside `ClaimVoucherAttestation`, or `ClaimVoucherFormDescriptor::PqPureMlDsa87` (`PrincipalIdFormDescriptor::ProtocolBytes64`) with `!scheme_id.has_pq_rotation_and_migration_authority()`;
//!   or `PrincipalWidth(PrincipalIdFormDescriptor::EvmBytes20)` outside `{BaseChainAccountAndIntent, ClaimVoucherAttestation}`, or `PrincipalWidth(PrincipalIdFormDescriptor::ProtocolBytes64)` on `BaseChainAccountAndIntent`.
//!   Decision: exhaustive `match` over `SignatureProtocolFormBinding` refuses cross-layer, cross-namespace, cross-principal-width, and non-`ML-DSA-87` post-quantum authority mismatches before execution (`CR-03`, `X33`).
//!   Dependency: `HandshakeKeyCommitmentFormDescriptor::admits_scheme`, `DidDocumentAnchorFormDescriptor::verification_method_encoding`, and `SignatureSchemeId::has_pq_rotation_and_migration_authority` from [`protocol_products::key_commitment`], and `SignedIntentFormDescriptor::caip2_namespace`, `SignedIntentFormDescriptor::principal_form`, and `ClaimVoucherFormDescriptor::principal_form` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::IncompatibleProtocolFormBinding { layer_role: params.plan_params.layer_role(), scheme_id: params.declaration.scheme_id(), binding })`.
//! - `BRANCH-ACCEPT-PROVENANCE-ZERO-COMMITMENT`: Condition: `payload.provenance` is `Some(provenance)` after form checks pass, and `provenance.active_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES]`, `provenance.signature_signer_commitment == Some([0_u8; BYTES64_IDENTIFIER_BYTES])`, either commitment in `provenance.composite_components` equals `[0_u8; BYTES64_IDENTIFIER_BYTES]`, or any entry in `provenance.peer_standalone_key_commitments` or `provenance.peer_composite_component_commitments` equals `[0_u8; BYTES64_IDENTIFIER_BYTES]`.
//!   Decision: refuses all-zero `bytes64` key-commitment provenance entries ahead of `S40` disjointness checks.
//!   Dependency: none.
//!   Outcome: returns `Err(SignatureCompositionRefusal::ZeroProvenanceCommitment)`.
//! - `BRANCH-ACCEPT-PROVENANCE-TOO-MANY-COMMITMENTS`: Condition: provenance commitments are non-zero, and `provenance.peer_standalone_key_commitments.len() > MAX_DECLARED_COMPONENT_EXCLUSIONS` (`64`) or `provenance.peer_composite_component_commitments.len() > MAX_DECLARED_COMPONENT_EXCLUSIONS` (`64`).
//!   Decision: bounds per-stage DAG provenance commitment sets to `MAX_DECLARED_COMPONENT_EXCLUSIONS` (`S40`).
//!   Dependency: none.
//!   Outcome: returns `Err(SignatureCompositionRefusal::TooManyProvenanceCommitments { actual_count, max_count: MAX_DECLARED_COMPONENT_EXCLUSIONS })`.
//! - `BRANCH-ACCEPT-PROVENANCE-SIGNER-MISMATCH`: Condition: provenance bounds and non-zero checks pass, and either `provenance.signature_signer_commitment.is_some()` under `SignatureOperationKind::Sign`, or `provenance.signature_signer_commitment == Some(signer_commitment)` under `SignatureOperationKind::Verify` with `signer_commitment != provenance.active_key_commitment`.
//!   Decision: refuses `DigitalSignature` signer provenance on `Sign` and refuses `VerifyingKey` versus `DigitalSignature` signer-commitment disagreement in the `Verify` DAG fold (`CR-03`).
//!   Dependency: `SignatureStagePlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch { operation: params.plan_params.operation() })`.
//! - `BRANCH-ACCEPT-PROVENANCE-MISSING-COMPOSITE-COMPONENTS`: Condition: `params.declaration.key_usage_isolation() == SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse` and `provenance.composite_components.is_none()`.
//!   Decision: requires explicit `(mldsa_component_commitment, p384_component_commitment)` provenance whenever provenance is declared on an `RFC 10073` `.49`/`.46` `P-384` composite stage (`S40`).
//!   Dependency: `SignatureMemberDeclaration::key_usage_isolation` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::MissingCompositeComponentProvenance { scheme_id: params.declaration.scheme_id() })`.
//! - `BRANCH-ACCEPT-PROVENANCE-UNEXPECTED-COMPOSITE-COMPONENTS`: Condition: `params.declaration.key_usage_isolation() == SignatureKeyUsageIsolation::SingleSchemeIsolated` and `provenance.composite_components.is_some()`.
//!   Decision: forbids composite component commitment pairs on standalone single-scheme stages (`S40`).
//!   Dependency: `SignatureMemberDeclaration::key_usage_isolation` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance { scheme_id: params.declaration.scheme_id() })`.
//! - `BRANCH-ACCEPT-PROVENANCE-DUPLICATE-COMPOSITE-COMPONENTS`: Condition: `params.declaration.key_usage_isolation() == SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse`, `provenance.composite_components` is `Some(components)`, and `components.mldsa_component_commitment == components.p384_component_commitment`, `components.mldsa_component_commitment == provenance.active_key_commitment`, or `components.p384_component_commitment == provenance.active_key_commitment`.
//!   Decision: refuses internal commitment collision among the outer composite key and its `ML-DSA` and `P-384` component keys (`S40`).
//!   Dependency: none.
//!   Outcome: returns `Err(SignatureCompositionRefusal::DuplicateCompositeComponentProvenance { scheme_id: params.declaration.scheme_id() })`.
//! - `BRANCH-ACCEPT-COMPOSITE-COMPONENT-REUSE-REFUSED`: Condition: provenance shape is valid, and either under `SingleSchemeIsolated` `params.plan_params.contains_disallowed_component_commitment(&provenance.active_key_commitment)` or `provenance.peer_composite_component_commitments.contains(&provenance.active_key_commitment)`, or under `CompositeExclusiveNoComponentReuse` (`Some(components)`) any of `provenance.active_key_commitment`, `components.mldsa_component_commitment`, or `components.p384_component_commitment` appears in `params.plan_params.disallowed_component_commitments()`, `provenance.peer_standalone_key_commitments`, or `provenance.peer_composite_component_commitments`.
//!   Decision: enforces bidirectional `RFC 10073` `.49`/`.46` `P-384` composite component-key non-reuse so no composite component key is reused standalone and no standalone or peer-composite key is reused inside a composite key (`S40`).
//!   Dependency: `SignatureStagePlanParams::contains_disallowed_component_commitment` and `SignatureStagePlanParams::disallowed_component_commitments` from [`crate::declaration`].
//!   Outcome: returns `Err(SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden { scheme_id: params.declaration.scheme_id(), isolation: params.declaration.key_usage_isolation() })`.
//! - `BRANCH-ACCEPT-SIGN-SUCCESS`: Condition: `params.plan_params.operation() == SignatureOperationKind::Sign`, `payload.input_forms` is `SignatureInputForms::Sign(sign_forms)`, and collaborator-set, layer-authority (`X33`), domain-context (`CR-03`), signing-key form, `SecretMaterialKind`, persistent `SecretFormDescriptor` or `Unscoped` secret `SingleUseFormDescriptor` custody, message-form, optional `SignatureProtocolFormBinding`, and optional `S40` `SignatureKeyProvenance` checks all succeed.
//!   Decision: computes `emitted = params.declaration.emitted_signature_form()` (`DigitalSignatureFormDescriptor::for_scheme(params.declaration.scheme_id())`, matching `signature_byte_bounds_for_scheme`) and `output_inheritance = emitted.output_inheritance()` (inheriting `SchemeId`, `UsageIsolation`, and `SignerKeyCommitment` from `SigningKey` and `LayerRole` and `ContextPolicy` from `MessageTranscript`) from declarations and plan parameters alone.
//!   Dependency: `SignatureMemberDeclaration::emitted_signature_form`, `DigitalSignatureFormDescriptor::output_inheritance`, and `SignatureStagePlanParams` accessors from [`crate::declaration`], and `signature_byte_bounds_for_scheme` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Ok(SignatureAcceptedForms)` carrying `emitted_form: SignatureEmittedOutputForm::DigitalSignature(emitted)` and `output_inheritance`.
//! - `BRANCH-ACCEPT-VERIFY-SUCCESS`: Condition: `params.plan_params.operation() == SignatureOperationKind::Verify`, `payload.input_forms` is `SignatureInputForms::Verify(verify_forms)` with explicit `VerifyingKeyFormDescriptor`, `SignatureMessageFormDescriptor`, and `DigitalSignatureFormDescriptor` (zero subset-only public-key recovery), and collaborator-set, layer-authority (`X33`), domain-context (`CR-03`), verifying-key, digital-signature, message-form, optional `SignatureProtocolFormBinding`, and optional `S40` `SignatureKeyProvenance` checks all succeed.
//!   Decision: computes `emitted = params.declaration.emitted_verification_form()` (`SignatureVerificationFormDescriptor::for_scheme(params.declaration.scheme_id())`) and `output_inheritance = emitted.output_inheritance()` (inheriting `SchemeId` and `VerifiedKeyCommitment` from `VerifyingKey` and `LayerRole`, `ContextPolicy`, and `ReplayBinding` from `MessageTranscript` with zero signature bytes per `X33`) from declarations and plan parameters alone.
//!   Dependency: `SignatureMemberDeclaration::emitted_verification_form`, `SignatureVerificationFormDescriptor::output_inheritance`, and `SignatureStagePlanParams` accessors from [`crate::declaration`].
//!   Outcome: returns `Ok(SignatureAcceptedForms)` carrying `emitted_form: SignatureEmittedOutputForm::VerificationReceipt(emitted)` and `output_inheritance`.

mod checks;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_fmt;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_bindings_and_provenance;
#[cfg(test)]
mod test_custody_verify_and_message_refusals;
#[cfg(test)]
mod test_ordering_and_success;
#[cfg(test)]
mod test_stage_and_slot_refusals;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    SignatureLayerRole, SignatureOperationKind, SignatureOutputFormInheritance,
    SigningKeyFormDescriptor,
};

use self::checks::{
    is_protocol_binding_compatible, validate_key_provenance, validate_sign_slot_forms,
    validate_verify_slot_forms,
};

pub use self::interface::{
    AcceptSignatureFormsFn, SignatureAcceptanceDeps, SignatureAcceptanceParams,
    SignatureAcceptancePayload, SignatureAcceptanceReturn, SignatureAcceptedForms,
    SignatureCompositionRefusal, SignatureEmittedOutputForm, SignatureInputForms,
    SignatureKeyProvenance, SignatureProtocolFormBinding, SignatureSignInputForms,
    SignatureSigningCustodyForm, SignatureVerifyInputForms,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    SignatureAcceptanceDepsOverrides, SignatureAcceptanceParamsOverrides,
    SignatureAcceptancePayloadOverrides, SignatureAcceptedFormsOverrides,
    SignatureKeyProvenanceOverrides, SignatureSignInputFormsOverrides,
    SignatureVerifyInputFormsOverrides, build_signature_acceptance_deps,
    build_signature_acceptance_params, build_signature_acceptance_payload,
    build_signature_accepted_forms, build_signature_key_provenance,
    build_signature_sign_input_forms, build_signature_verify_input_forms,
    mock_accept_signature_forms,
};

impl SignatureSigningCustodyForm {
    /// Projects `form.secret_form_descriptor()` into [`Self::Persistent`] custody (`CR-03`).
    #[must_use]
    pub const fn for_persistent_key(form: SigningKeyFormDescriptor) -> Self {
        Self::Persistent {
            secret_form: form.secret_form_descriptor(),
        }
    }

    /// Projects `form.single_use_form_descriptor()` into [`Self::SingleUse`] custody (`CR-03`).
    #[must_use]
    pub const fn for_single_use_key(form: SigningKeyFormDescriptor) -> Self {
        Self::SingleUse {
            single_use_form: form.single_use_form_descriptor(),
        }
    }

    /// Extracts the underlying [`SecretFormDescriptor`], or `None` when wrapping non-secret public single-use material.
    #[must_use]
    pub const fn secret_form(self) -> Option<SecretFormDescriptor> {
        match self {
            Self::Persistent { secret_form } => Some(secret_form),
            Self::SingleUse { single_use_form } => single_use_form.secret_form(),
        }
    }

    /// Extracts the [`SingleUseFormDescriptor`] on [`Self::SingleUse`], or `None` on [`Self::Persistent`].
    #[must_use]
    pub const fn single_use_form(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::Persistent { .. } => None,
            Self::SingleUse { single_use_form } => Some(single_use_form),
        }
    }
}

impl SignatureInputForms {
    /// Returns [`SignatureOperationKind::Sign`] for [`Self::Sign`] and [`SignatureOperationKind::Verify`] for [`Self::Verify`].
    #[must_use]
    pub const fn operation(self) -> SignatureOperationKind {
        match self {
            Self::Sign(_) => SignatureOperationKind::Sign,
            Self::Verify(_) => SignatureOperationKind::Verify,
        }
    }
}

impl SignatureEmittedOutputForm {
    /// Returns the [`SignatureOperationKind`] (`Sign` or `Verify`) that emits this output form.
    #[must_use]
    pub const fn operation(self) -> SignatureOperationKind {
        match self {
            Self::DigitalSignature(_) => SignatureOperationKind::Sign,
            Self::VerificationReceipt(_) => SignatureOperationKind::Verify,
        }
    }

    /// Returns the cryptographic [`SignatureSchemeId`] of the carried output form descriptor.
    #[must_use]
    pub const fn scheme_id(self) -> SignatureSchemeId {
        match self {
            Self::DigitalSignature(form) => form.scheme_id(),
            Self::VerificationReceipt(form) => form.scheme_id(),
        }
    }

    /// Returns the static strictly ascending [`SignatureOutputFormInheritance`] table of the carried output form descriptor.
    #[must_use]
    pub const fn output_inheritance(self) -> SignatureOutputFormInheritance {
        match self {
            Self::DigitalSignature(form) => form.output_inheritance(),
            Self::VerificationReceipt(form) => form.output_inheritance(),
        }
    }
}

/// Validates collaborator wiring, operation agreement, `X33` layer authority, `CR-03` domain-context policy, input-slot forms, optional cross-family protocol bindings, and optional `S40` DAG key provenance, computing the emitted output form from declarations and plan parameters alone.
///
/// # Examples
///
/// ```
/// // Covers: CR-03, S40, X33, BRANCH-ACCEPT-SIGN-SUCCESS, BRANCH-ACCEPT-PQ-ROTATION-AUTHORITY-DENIED
/// // Contract: accept_signature_forms admits MlDsa87 on PqAnchorRotationAndMigration under PostQuantumAnchorKey custody and denies Secp256k1 zero rotation authority.
/// // Arrange: MlDsa87 and Secp256k1 declarations paired with PqAnchorRotationAndMigration Sign stage plan parameters.
/// // Act: invoke accept_signature_forms for MlDsa87 and for Secp256k1.
/// // Assert: MlDsa87 succeeds with SingleSchemeIsolated isolation, RotationCounter replay mode, and DigitalSignature(MlDsa87), while Secp256k1 returns Err(PqRotationAndMigrationAuthorityDenied).
/// use std::collections::BTreeSet;
/// use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
/// use signature_port::acceptance::{
///     SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
///     SignatureCompositionRefusal, SignatureEmittedOutputForm, SignatureInputForms,
///     SignatureSignInputForms, SignatureSigningCustodyForm, accept_signature_forms,
/// };
/// use signature_port::declaration::{
///     DigitalSignatureFormDescriptor, SignatureByteWidthBounds,
///     SignatureByteWidthBoundsConstructorParams, SignatureCollaboratorSet,
///     SignatureContextPolicy, SignatureEffectProfile, SignatureIdentifier,
///     SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMemberDeclaration,
///     SignatureMemberDeclarationParams, SignatureMessageFormDescriptor, SignatureOperationKind,
///     SignatureStagePlanParams, SignatureStagePlanParamsInput,
///     SignatureVerificationFormDescriptor, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
/// };
///
/// // Arrange
/// let deps = SignatureAcceptanceDeps {};
/// let bounds = SignatureByteWidthBounds::try_new(SignatureByteWidthBoundsConstructorParams {
///     min_bytes: 1,
///     max_bytes: 255,
/// })?;
/// let plan_params = SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
///     operation: SignatureOperationKind::Sign,
///     layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
///     context_policy: SignatureContextPolicy::RequiredNonEmpty,
///     declared_context_bounds: bounds,
///     required_replay_mode: Some(ReplayKeyingModeIdentifier::RotationCounter),
///     disallowed_component_commitments: BTreeSet::new(),
/// })?;
/// let mldsa_decl = SignatureMemberDeclaration::try_new(SignatureMemberDeclarationParams {
///     member_identifier: SignatureIdentifier::MlDsa87,
///     scheme_id: SignatureSchemeId::MlDsa87,
///     collaborator_set: SignatureCollaboratorSet::RandomSource,
///     key_usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///     has_pq_rotation_and_migration_authority: true,
///     exposes_address_derivation: false,
///     exposes_public_key_recovery: false,
///     effect_profile: SignatureEffectProfile::PureInProcessTransform,
///     accepted_signing_key_forms: BTreeSet::from([SigningKeyFormDescriptor::MlDsa87PqAnchorSeed]),
///     accepted_verifying_key_forms: BTreeSet::from([VerifyingKeyFormDescriptor::MlDsa87]),
///     accepted_message_forms: BTreeSet::from([
///         SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
///     ]),
///     accepted_signature_forms: BTreeSet::from([DigitalSignatureFormDescriptor::MlDsa87]),
///     emitted_signature_form: DigitalSignatureFormDescriptor::MlDsa87,
///     emitted_verification_form: SignatureVerificationFormDescriptor::MlDsa87,
/// })?;
/// let secp_decl = SignatureMemberDeclaration::try_new(SignatureMemberDeclarationParams {
///     member_identifier: SignatureIdentifier::Secp256k1,
///     scheme_id: SignatureSchemeId::Secp256k1,
///     collaborator_set: SignatureCollaboratorSet::None,
///     key_usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///     has_pq_rotation_and_migration_authority: false,
///     exposes_address_derivation: false,
///     exposes_public_key_recovery: false,
///     effect_profile: SignatureEffectProfile::PureInProcessTransform,
///     accepted_signing_key_forms: BTreeSet::from([
///         SigningKeyFormDescriptor::Secp256k1IdentityScalar,
///     ]),
///     accepted_verifying_key_forms: BTreeSet::from([VerifyingKeyFormDescriptor::Secp256k1]),
///     accepted_message_forms: BTreeSet::from([
///         SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
///     ]),
///     accepted_signature_forms: BTreeSet::from([DigitalSignatureFormDescriptor::Secp256k1]),
///     emitted_signature_form: DigitalSignatureFormDescriptor::Secp256k1,
///     emitted_verification_form: SignatureVerificationFormDescriptor::Secp256k1,
/// })?;
/// let mldsa_payload = SignatureAcceptancePayload {
///     input_forms: SignatureInputForms::Sign(SignatureSignInputForms {
///         signing_key_form: SigningKeyFormDescriptor::MlDsa87PqAnchorSeed,
///         signing_custody_form: SignatureSigningCustodyForm::for_persistent_key(
///             SigningKeyFormDescriptor::MlDsa87PqAnchorSeed,
///         ),
///         message_form: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
///     }),
///     protocol_binding: None,
///     provenance: None,
/// };
///
/// // Act
/// let accepted = accept_signature_forms(
///     &deps,
///     SignatureAcceptanceParams {
///         declaration: mldsa_decl,
///         plan_params: plan_params.clone(),
///         collaborator_set: SignatureCollaboratorSet::RandomSource,
///     },
///     mldsa_payload.clone(),
/// )?;
/// let secp_refusal = accept_signature_forms(
///     &deps,
///     SignatureAcceptanceParams {
///         declaration: secp_decl,
///         plan_params,
///         collaborator_set: SignatureCollaboratorSet::None,
///     },
///     mldsa_payload,
/// );
///
/// // Assert
/// assert_eq!(
///     accepted.key_usage_isolation,
///     SignatureKeyUsageIsolation::SingleSchemeIsolated
/// );
/// assert_eq!(
///     accepted.required_replay_mode,
///     Some(ReplayKeyingModeIdentifier::RotationCounter)
/// );
/// assert_eq!(
///     accepted.emitted_form,
///     SignatureEmittedOutputForm::DigitalSignature(DigitalSignatureFormDescriptor::MlDsa87)
/// );
/// assert_eq!(
///     secp_refusal,
///     Err(
///         SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied {
///             member_identifier: SignatureIdentifier::Secp256k1,
///             scheme_id: SignatureSchemeId::Secp256k1,
///             layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
///         }
///     )
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_signature_forms(
    _deps: &SignatureAcceptanceDeps,
    params: SignatureAcceptanceParams,
    payload: SignatureAcceptancePayload,
) -> SignatureAcceptanceReturn {
    let member_identifier = params.declaration.member_identifier();
    let scheme_id = params.declaration.scheme_id();
    let expected_set = params.declaration.collaborator_set();
    if params.collaborator_set != expected_set {
        return Err(SignatureCompositionRefusal::CollaboratorSetMismatch {
            member_identifier,
            scheme_id,
            expected_set,
            actual_set: params.collaborator_set,
        });
    }

    let planned_operation = params.plan_params.operation();
    let actual_operation = payload.input_forms.operation();
    if actual_operation != planned_operation {
        return Err(SignatureCompositionRefusal::OperationMismatch {
            planned_operation,
            actual_operation,
        });
    }

    let layer_role = params.plan_params.layer_role();
    if layer_role == SignatureLayerRole::PqAnchorRotationAndMigration
        && (!params.declaration.has_pq_rotation_and_migration_authority()
            || !scheme_id.has_pq_rotation_and_migration_authority())
    {
        return Err(
            SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied {
                member_identifier,
                scheme_id,
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            },
        );
    }

    if layer_role != SignatureLayerRole::PqAnchorRotationAndMigration
        && !layer_role.admits_scheme(scheme_id)
    {
        return Err(SignatureCompositionRefusal::SchemeDisallowedForLayer {
            member_identifier,
            scheme_id,
            layer_role,
        });
    }

    let context_policy = params.plan_params.context_policy();
    if !layer_role.admits_context_policy(scheme_id, context_policy) {
        return Err(
            SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme {
                scheme_id,
                layer_role,
                context_policy,
            },
        );
    }

    let message_form = match payload.input_forms {
        SignatureInputForms::Sign(sign_forms) => {
            validate_sign_slot_forms(&params.declaration, layer_role, sign_forms)?
        }
        SignatureInputForms::Verify(verify_forms) => {
            validate_verify_slot_forms(&params.declaration, verify_forms)?
        }
    };

    let planned_replay_mode = params.plan_params.required_replay_mode();
    let message_layer_role = message_form.layer_role();
    let message_context_policy = message_form.context_policy();
    let message_replay_mode = message_form.required_replay_keying_mode();
    if message_layer_role != layer_role
        || message_context_policy != context_policy
        || message_replay_mode != planned_replay_mode
    {
        return Err(SignatureCompositionRefusal::MessageLayerOrContextMismatch {
            planned_layer_role: layer_role,
            message_layer_role,
            planned_context_policy: context_policy,
            message_context_policy,
            planned_replay_mode,
            message_replay_mode,
        });
    }

    if !params
        .declaration
        .accepted_message_forms()
        .contains(&message_form)
        || !message_form.admits_scheme(scheme_id)
    {
        return Err(SignatureCompositionRefusal::UnacceptedMessageForm {
            member_identifier,
            form_descriptor: message_form,
        });
    }

    if let Some(binding) = payload.protocol_binding
        && !is_protocol_binding_compatible(layer_role, scheme_id, binding)
    {
        return Err(
            SignatureCompositionRefusal::IncompatibleProtocolFormBinding {
                layer_role,
                scheme_id,
                binding,
            },
        );
    }

    if let Some(provenance) = payload.provenance.as_ref() {
        validate_key_provenance(&params.declaration, &params.plan_params, provenance)?;
    }

    let emitted_form = match planned_operation {
        SignatureOperationKind::Sign => SignatureEmittedOutputForm::DigitalSignature(
            params.declaration.emitted_signature_form(),
        ),
        SignatureOperationKind::Verify => SignatureEmittedOutputForm::VerificationReceipt(
            params.declaration.emitted_verification_form(),
        ),
    };
    let output_inheritance = emitted_form.output_inheritance();

    Ok(SignatureAcceptedForms {
        member_identifier,
        scheme_id,
        collaborator_set: params.collaborator_set,
        key_usage_isolation: params.declaration.key_usage_isolation(),
        layer_role,
        context_policy,
        declared_context_bounds: params.plan_params.declared_context_bounds(),
        required_replay_mode: planned_replay_mode,
        emitted_form,
        output_inheritance,
    })
}
