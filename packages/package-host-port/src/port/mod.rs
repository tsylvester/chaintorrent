//! Dynamically dispatchable `Send`-future package-host port (`IPackageHostPort`) serving loopback npm registry requests, fail-closed `PR-02` client-evidence alias lookup, and portable zero-metadata-store `PR-09` packument synthesis over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This family-port folder sits immediately above [`crate::declaration`] and [`crate::error`] with zero process-boundary and zero concrete or adapter dependencies, defining the cohesive `dyn`-compatible `IPackageHostPort` abstraction and boundary call objects shared across `package-host-port` (`call` and `port_substitute`), `adapter-package-host-npm`, `concrete-resolution-stage`, and `plan-orchestrator`.
//! Because every `package-host-port` operation has `PackageHostEffectPosture::ReadOnlyNonIrreversible` (`performs_irreversible_effect() == false`), owns zero durable `reconcile` surface, and forbids single-use slot custody under `XA-02` (`PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe`), the port payload carries a fresh `PackageHostInput` directly with no key-only resume arm so illegal resume states on a read-only host are unrepresentable, while carrying an explicit `BTreeMap<PackageHostInputSlot, SingleUseWrapper>` intake map solely so any misrouted single-use wrapper is refused fail-closed before dispatch and returned intact by move inside `PackageHostError`.
//!
//! Requirements:
//! - `XA-01`
//! - `XA-02`
//! - `PR-01`
//! - `PR-02`
//! - `PR-09`
//!
//! Architectural surface and owned types:
//! - Port stage parameters, commitment/deployment posture record, and secret-safe fingerprint parameters:
//!   - `PackageHostPortParams { pub plan_params: PackageHostStagePlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` over `PackageHostStagePlanParams` from [`crate::declaration`]), exposing:
//!     - `const fn operation_kind(self) -> PackageHostOperationKind`, `const fn expected_input_slot(self) -> PackageHostInputSlot`, `const fn expected_output_slot(self) -> PackageHostOutputSlot`, `const fn expected_input_forms(self) -> PackageHostInputFormBundle`, and `const fn expected_output_forms(self) -> PackageHostOutputFormBundle`;
//!     - `fn validate_commitment_and_deployment_posture(self) -> PackageHostPostureCheckReturn` (`PackageHostPostureCheckReturn = Result<ValidatedPackageHostCommitmentPosture, PackageHostError>`) enforcing Option C1 `CommitmentSchemeId::CtMerkle512_4kV1` from [`protocol_products::merkle_commitment`] and `DeploymentIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`]; and
//!     - `fn refuse_secret_material_exposure(self, secret_form: SecretFormDescriptor) -> PackageHostError` constructing an `XA-02` `ValueRefusal` `LeastAuthorityViolation` (`PackageHostAuthorityViolation::SecretMaterialExposure { secret_form }`) over `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] without reading or retaining secret bytes.
//!   - `ValidatedPackageHostCommitmentPosture { pub namespace: PackageNamespaceIdentifier, pub commitment_scheme: CommitmentSchemeId, pub deployment_id_form: DeploymentIdFormDescriptor }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `PackageHostPortFingerprintParams<'a> { pub secret: Option<&'a SecretWrapper>, pub digest_key: &'a [u8], pub context: &'a [u8] }` (`Clone`, `Copy`, `Debug`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` over `SecretWrapper` from [`boundary_wrappers::secret_wrapper`], gated to test configurations because `SecretWrapper` implements constant-time equality solely under test configurations) and `PackageHostPortFingerprintReturn = Result<InputFingerprint, PackageHostError>` over `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`].
//! - Boundary input and output sums, verified output views, and Option C1 asset-binding projection (using distinct non-overlapping variant prefixes and suffixes across every sum enum):
//!   - `PackageHostInput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `ServeLoopbackRequest { loopback_request: LoopbackRegistryProduct }`, `ResolveClientEvidenceAlias { alias_lookup: ClientEvidenceAliasProduct }`, `SynthesizePortablePackument { packument_input: PortablePackumentProduct }` over [`crate::declaration`]), exposing `const fn operation_kind(&self) -> PackageHostOperationKind`, `const fn input_slot(&self) -> PackageHostInputSlot`, `fn namespace(&self) -> PackageNamespaceIdentifier`, `fn project_input_form_bundle(&self, params: PackageHostPortParams) -> PackageHostInputFormProjectionReturn` (`PackageHostInputFormProjectionReturn = Result<PackageHostInputFormBundle, PackageHostError>`, verifying active slot agreement and inbound descriptor polarity ahead of receipt decoding, `XA-01`), and `fn fingerprint(&self, params: PackageHostPortFingerprintParams<'_>) -> PackageHostPortFingerprintReturn`.
//!   - `PackageHostOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `LoopbackRequestServed { loopback_response: LoopbackRegistryProduct }`, `ClientEvidenceAliasResolved { alias_resolution: ClientEvidenceAliasProduct }`, `PortablePackumentSynthesized { assembled_packument: PortablePackumentProduct }` over [`crate::declaration`]), exposing `const fn operation_kind(&self) -> PackageHostOperationKind`, `const fn output_slot(&self) -> PackageHostOutputSlot`, `fn namespace(&self) -> PackageNamespaceIdentifier`, `fn fingerprint(&self, params: PackageHostPortFingerprintParams<'_>) -> PackageHostPortFingerprintReturn`, and `fn decode_verified_output(&self, params: PackageHostPortParams) -> VerifiedPackageHostOutputReturn` (`VerifiedPackageHostOutputReturn = Result<VerifiedPackageHostOutputView, PackageHostError>`).
//!   - `VerifiedPackageHostAssetBinding { pub asset_root: CtMerkle512Root, pub deployment_id: DeploymentId }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash` over `CtMerkle512Root` from [`protocol_products::merkle_commitment`] and `DeploymentId` from [`protocol_products::deployment_identity`]) and `VerifiedPackageHostOutputView` (`Clone`, `Debug`, `PartialEq`, `Eq`; `LoopbackResponse(LoopbackOutboundResponseView)`, `AliasResolution(AliasResolutionRecordView)`, `AssembledPackument(AssembledPackumentView)` over [`crate::declaration`], exposing `fn verified_asset_binding(&self) -> Option<VerifiedPackageHostAssetBinding>`).
//! - Move-only invocation payload, pre-dispatch admission record, and dynamically dispatchable `Send`-future `IPackageHostPort`:
//!   - `PackageHostPortPayload { pub idempotency_key: StageIdempotencyKey, pub input: PackageHostInput, pub single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper> }` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`]), exposing consuming `fn admit_for_invocation(self, params: PackageHostPortParams) -> AdmittedPackageHostInvocationReturn` (`AdmittedPackageHostInvocationReturn = Result<AdmittedPackageHostInvocation, PackageHostError>`) over `AdmittedPackageHostInvocation { pub execution_key: ExecutionStageIdempotencyKey, pub input_forms: PackageHostInputFormBundle, pub expected_output_forms: PackageHostOutputFormBundle, pub input: PackageHostInput }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!   - Direct port return and `Send`-future aliases `PackageHostPortReturn = Result<PackageHostOutput, PackageHostError>` (carrying zero per-function return wrapper) and `PackageHostCallFuture<'a> = Pin<Box<dyn Future<Output = PackageHostPortReturn> + Send + 'a>>`.
//!   - Cohesive `dyn`-compatible `IPackageHostPort: Send + Sync` declaring fixed 3-arity `fn invoke<'a>(&'a self, params: PackageHostPortParams, payload: PackageHostPortPayload) -> PackageHostCallFuture<'a>` (requiring zero `Sized` bound, zero associated types or constants, zero generic methods, zero `async fn` or `impl Trait` return, and zero concrete or vendor types) for read-only loopback npm `GET`/`HEAD` `/-/ping`, packument, and tarball serving under pre-parse request ceilings (`XA-01`, `XA-02`, `PR-01`), client-evidence alias resolution failing closed with `PackageHostRefusalDetail::CompetingAliasRoots` in canonical `CtMerkle512Root` order independent of registration order (`PR-02`), and zero-metadata-store canonical-host portable packument synthesis across `Available` and `Outage` (`PR-09`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (builders for every owned struct, with zero enum builders on sum enums):
//!   - `PackageHostPortParamsOverrides` and `build_package_host_port_params`,
//!   - `ValidatedPackageHostCommitmentPostureOverrides` and `build_validated_package_host_commitment_posture`,
//!   - `PackageHostPortFingerprintParamsOverrides<'a>` and `build_package_host_port_fingerprint_params` (taking handed `secret: Option<&'a SecretWrapper>` ahead of `overrides`),
//!   - `VerifiedPackageHostAssetBindingOverrides` and `build_verified_package_host_asset_binding`,
//!   - `PackageHostPortPayloadOverrides` and `build_package_host_port_payload` (defaulting `idempotency_key` to a valid execution-scoped key, `input` to `PackageHostInput::ServeLoopbackRequest`, and `single_use_inputs` to an empty `BTreeMap`), and
//!   - `AdmittedPackageHostInvocationOverrides` and `build_admitted_package_host_invocation`.
//!
//! Branches (`PackageHostPortParams` and `ValidatedPackageHostCommitmentPosture` canonical `Ord` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: values of `PackageHostPortParams` and `ValidatedPackageHostCommitmentPosture` are compared via `PartialOrd`/`Ord` or inserted into `BTreeSet` across distinct `PackageHostStagePlanParams`, `PackageNamespaceIdentifier`, `CommitmentSchemeId`, and `DeploymentIdFormDescriptor` field values.
//!   Decision: derived `Ord` orders `PackageHostPortParams` deterministically by `plan_params` and orders `ValidatedPackageHostCommitmentPosture` deterministically by `(namespace, commitment_scheme, deployment_id_form)` in declared field order without hand-written `Ord` implementations.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `Ord::cmp` and `BTreeSet` iteration orders match declared field precedence identically.
//!
//! Branches (`PackageHostPortParams::operation_kind`, `expected_input_slot`, `expected_output_slot`, `expected_input_forms`, and `expected_output_forms`):
//! - `BRANCH-PARAMS-OPERATION-LOOPBACK-SLOTS-AND-FORMS`:
//!   Condition: `operation_kind`, `expected_input_slot`, `expected_output_slot`, `expected_input_forms`, or `expected_output_forms` is called on `PackageHostPortParams` whose `plan_params.operation_kind` is `PackageHostOperationKind::ServeLoopbackRequest`.
//!   Decision: exhaustive `match` maps `ServeLoopbackRequest` to `PackageHostInputSlot::LoopbackInboundRequest` and `PackageHostOutputSlot::LoopbackOutboundResponse`, and constructs `PackageHostInputFormBundle` and `PackageHostOutputFormBundle` binding `namespace`, `authority_scope`, `pre_parse_ceiling` (`XA-01`, `XA-02`, `PR-01`), `evidence_policy`, `metadata_store_policy`, `dist_tags_trust`, `upstream_availability`, `commitment_scheme`, and `deployment_id_form` from `self.plan_params`.
//!   Dependency: none.
//!   Outcome: returns `PackageHostOperationKind::ServeLoopbackRequest`, `PackageHostInputSlot::LoopbackInboundRequest`, `PackageHostOutputSlot::LoopbackOutboundResponse`, or the deterministic `PackageHostInputFormBundle` / `PackageHostOutputFormBundle`.
//! - `BRANCH-PARAMS-OPERATION-ALIAS-SLOTS-AND-FORMS`:
//!   Condition: `operation_kind`, `expected_input_slot`, `expected_output_slot`, `expected_input_forms`, or `expected_output_forms` is called on `PackageHostPortParams` whose `plan_params.operation_kind` is `PackageHostOperationKind::ResolveClientEvidenceAlias`.
//!   Decision: exhaustive `match` maps `ResolveClientEvidenceAlias` to `PackageHostInputSlot::AliasLookupQuery` and `PackageHostOutputSlot::AliasResolutionRecord`, and constructs `PackageHostInputFormBundle` and `PackageHostOutputFormBundle` carrying `evidence_policy`, `commitment_scheme`, and `deployment_id_form` from `self.plan_params` (`PR-02`).
//!   Dependency: none.
//!   Outcome: returns `PackageHostOperationKind::ResolveClientEvidenceAlias`, `PackageHostInputSlot::AliasLookupQuery`, `PackageHostOutputSlot::AliasResolutionRecord`, or the deterministic `PackageHostInputFormBundle` / `PackageHostOutputFormBundle`.
//! - `BRANCH-PARAMS-OPERATION-PACKUMENT-SLOTS-AND-FORMS`:
//!   Condition: `operation_kind`, `expected_input_slot`, `expected_output_slot`, `expected_input_forms`, or `expected_output_forms` is called on `PackageHostPortParams` whose `plan_params.operation_kind` is `PackageHostOperationKind::SynthesizePortablePackument`.
//!   Decision: exhaustive `match` maps `SynthesizePortablePackument` to `PackageHostInputSlot::PackumentSynthesisInput` and `PackageHostOutputSlot::AssembledPortablePackument`, and constructs `PackageHostInputFormBundle` and `PackageHostOutputFormBundle` carrying `metadata_store_policy`, `dist_tags_trust`, `upstream_availability`, `commitment_scheme`, and `deployment_id_form` from `self.plan_params` (`PR-09`).
//!   Dependency: none.
//!   Outcome: returns `PackageHostOperationKind::SynthesizePortablePackument`, `PackageHostInputSlot::PackumentSynthesisInput`, `PackageHostOutputSlot::AssembledPortablePackument`, or the deterministic `PackageHostInputFormBundle` / `PackageHostOutputFormBundle`.
//!
//! Branches (`PackageHostPortParams::validate_commitment_and_deployment_posture` and `PackageHostPortParams::refuse_secret_material_exposure`):
//! - `BRANCH-POSTURE-ADMIT-CT-MERKLE-512-AND-BYTES64`:
//!   Condition: `validate_commitment_and_deployment_posture(self)` is called when `self.plan_params.commitment_scheme == CommitmentSchemeId::CtMerkle512_4kV1` and `self.plan_params.deployment_id_form == DeploymentIdFormDescriptor::CanonicalBytes64`.
//!   Decision: exhaustive `match` over `CommitmentSchemeId` and `DeploymentIdFormDescriptor` admits Option C1 public plaintext `CtMerkle512_4kV1` commitment and `CanonicalBytes64` deployment identity posture (`PR-02`, `PR-09`).
//!   Dependency: none.
//!   Outcome: returns `Ok(ValidatedPackageHostCommitmentPosture { namespace: self.plan_params.namespace, commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1, deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64 })`.
//! - `BRANCH-POSTURE-REFUSE-UNSUPPORTED-COMMITMENT-SCHEME`:
//!   Condition: `validate_commitment_and_deployment_posture(self)` is called when `self.plan_params.commitment_scheme == CommitmentSchemeId::Blake3Bao1k`.
//!   Decision: exhaustive `match` refuses non-`CtMerkle512_4kV1` public plaintext commitment posture fail-closed ahead of slot projection or payload decoding (`PR-02`, `PR-09`).
//!   Dependency: `PackageHostError::from_pre_effect_refusal`.
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal`, `PackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm { namespace: self.plan_params.namespace, commitment_scheme: self.plan_params.commitment_scheme, deployment_id_form: self.plan_params.deployment_id_form }`, and empty unconsumed single-use inputs.
//! - `BRANCH-REFUSE-SECRET-MATERIAL-EXPOSURE`:
//!   Condition: `refuse_secret_material_exposure(self, secret_form)` is called with any `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`].
//!   Decision: constructs an `XA-02` `LeastAuthorityViolation` under `self.plan_params.authority_scope` recording `PackageHostAuthorityViolation::SecretMaterialExposure { secret_form }` without reading or retaining secret bytes.
//!   Dependency: `PackageHostError::from_pre_effect_refusal`.
//!   Outcome: returns `PackageHostError` holding `PackageHostDisposition::ValueRefusal`, `PackageHostRefusalDetail::LeastAuthorityViolation { scope: self.plan_params.authority_scope, violation: PackageHostAuthorityViolation::SecretMaterialExposure { secret_form } }`, and empty unconsumed single-use inputs.
//!
//! Branches (`PackageHostInput::operation_kind`, `input_slot`, `namespace`, `project_input_form_bundle`, and `fingerprint`):
//! - `BRANCH-INPUT-METADATA-AND-NAMESPACE`:
//!   Condition: `operation_kind(&self)`, `input_slot(&self)`, or `namespace(&self)` is called on `PackageHostInput::ServeLoopbackRequest`, `ResolveClientEvidenceAlias`, or `SynthesizePortablePackument`.
//!   Decision: exhaustive `match` maps `ServeLoopbackRequest` to `(PackageHostOperationKind::ServeLoopbackRequest, PackageHostInputSlot::LoopbackInboundRequest, loopback_request.form_descriptor().namespace())`, `ResolveClientEvidenceAlias` to `(ResolveClientEvidenceAlias, AliasLookupQuery, alias_lookup.form_descriptor().namespace())`, and `SynthesizePortablePackument` to `(SynthesizePortablePackument, PackumentSynthesisInput, packument_input.form_descriptor().namespace())`.
//!   Dependency: `LoopbackRegistryProduct::form_descriptor`, `ClientEvidenceAliasProduct::form_descriptor`, `PortablePackumentProduct::form_descriptor`, `LoopbackRegistryFormDescriptor::namespace`, `ClientEvidenceAliasFormDescriptor::namespace`, and `PortablePackumentFormDescriptor::namespace`.
//!   Outcome: returns the variant's matching `PackageHostOperationKind`, `PackageHostInputSlot`, or `PackageNamespaceIdentifier`.
//! - `BRANCH-INPUT-PROJECT-FORMS-MATCHING-INBOUND`:
//!   Condition: `project_input_form_bundle(&self, params)` is called when `self.input_slot() == params.expected_input_slot()` and the carried product holds the inbound descriptor variant for that slot (`LoopbackRegistryFormDescriptor::InboundRequest { .. }`, `ClientEvidenceAliasFormDescriptor::LookupQuery { .. }`, or `PortablePackumentFormDescriptor::SynthesisInput { .. }`).
//!   Decision: constructs `params.expected_input_forms()` and overlays the received product's actual inbound form descriptor onto the active slot without decoding untrusted payload bytes ahead of family acceptance (`XA-01`).
//!   Dependency: `PackageHostPortParams::expected_input_slot`, `PackageHostPortParams::expected_input_forms`, and the carried product's `form_descriptor`.
//!   Outcome: returns `Ok(PackageHostInputFormBundle)` carrying the received product's exact inbound form descriptor in the active slot.
//! - `BRANCH-INPUT-PROJECT-FORMS-SLOT-OR-POLARITY-REFUSAL`:
//!   Condition: `project_input_form_bundle(&self, params)` is called when `self.input_slot() != params.expected_input_slot()` or when the carried product holds an outbound descriptor variant (`OutboundResponse`, `ResolutionRecord`, or `AssembledPackument`) in place of an inbound descriptor.
//!   Decision: refuses the mismatched input slot or inverted outbound-for-inbound descriptor polarity fail-closed before receipt decoding (`XA-01`).
//!   Dependency: `PackageHostPortParams::expected_input_slot` and `PackageHostError::from_pre_effect_refusal`.
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal`, `PackageHostRefusalDetail::ReceiptFormRefusal { expected_slot: PackageHostSlot::Input(params.expected_input_slot()) }`, and empty unconsumed single-use inputs.
//! - `BRANCH-INPUT-FINGERPRINT-SUCCESS`:
//!   Condition: `PackageHostInput::fingerprint(&self, params)` is called with valid `PackageHostPortFingerprintParams` (`digest_key` within `1..=MAX_DIGEST_KEY_BYTE_LENGTH` and `context` within `0..=MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES`, with `secret: None` or `Some(&SecretWrapper)`).
//!   Decision: forwards `ProductFingerprintParams { secret: params.secret, digest_key: params.digest_key, context: params.context }` to the active `LoopbackRegistryProduct::fingerprint`, `ClientEvidenceAliasProduct::fingerprint`, or `PortablePackumentProduct::fingerprint` without exposing raw secret bytes (`XA-02`).
//!   Dependency: `LoopbackRegistryProduct::fingerprint`, `ClientEvidenceAliasProduct::fingerprint`, or `PortablePackumentProduct::fingerprint`.
//!   Outcome: returns `Ok(InputFingerprint)` from [`boundary_wrappers::idempotency_primitives`].
//! - `BRANCH-INPUT-FINGERPRINT-DECLARATION-REFUSAL`:
//!   Condition: `PackageHostInput::fingerprint(&self, params)` is called with invalid `PackageHostPortFingerprintParams` (empty or oversized `digest_key` or `context` exceeding `MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES`).
//!   Decision: captures the intact `PackageHostDeclarationError` inside `PreEffectPackageHostRefusalDetail::Declaration` (`XA-01`).
//!   Dependency: the active product's `fingerprint` and `PackageHostError::from_pre_effect_refusal`.
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal` and `PackageHostRefusalDetail::Declaration(declaration_error)`.
//!
//! Branches (`PackageHostOutput::operation_kind`, `output_slot`, `namespace`, `fingerprint`, `decode_verified_output`, and `VerifiedPackageHostOutputView::verified_asset_binding`):
//! - `BRANCH-OUTPUT-METADATA-AND-NAMESPACE`:
//!   Condition: `operation_kind(&self)`, `output_slot(&self)`, or `namespace(&self)` is called on `PackageHostOutput::LoopbackRequestServed`, `ClientEvidenceAliasResolved`, or `PortablePackumentSynthesized`.
//!   Decision: exhaustive `match` maps `LoopbackRequestServed` to `(ServeLoopbackRequest, LoopbackOutboundResponse, loopback_response.form_descriptor().namespace())`, `ClientEvidenceAliasResolved` to `(ResolveClientEvidenceAlias, AliasResolutionRecord, alias_resolution.form_descriptor().namespace())`, and `PortablePackumentSynthesized` to `(SynthesizePortablePackument, AssembledPortablePackument, assembled_packument.form_descriptor().namespace())`.
//!   Dependency: `LoopbackRegistryProduct::form_descriptor`, `ClientEvidenceAliasProduct::form_descriptor`, `PortablePackumentProduct::form_descriptor`, `LoopbackRegistryFormDescriptor::namespace`, `ClientEvidenceAliasFormDescriptor::namespace`, and `PortablePackumentFormDescriptor::namespace`.
//!   Outcome: returns the variant's matching `PackageHostOperationKind`, `PackageHostOutputSlot`, or `PackageNamespaceIdentifier`.
//! - `BRANCH-OUTPUT-FINGERPRINT-SUCCESS`:
//!   Condition: `PackageHostOutput::fingerprint(&self, params)` is called with valid `PackageHostPortFingerprintParams`.
//!   Decision: delegates to the carried output product's `fingerprint` with `ProductFingerprintParams` without exposing raw secret bytes (`XA-02`).
//!   Dependency: `LoopbackRegistryProduct::fingerprint`, `ClientEvidenceAliasProduct::fingerprint`, or `PortablePackumentProduct::fingerprint`.
//!   Outcome: returns `Ok(InputFingerprint)`.
//! - `BRANCH-OUTPUT-FINGERPRINT-DECLARATION-REFUSAL`:
//!   Condition: `PackageHostOutput::fingerprint(&self, params)` is called with invalid `PackageHostPortFingerprintParams`.
//!   Decision: wraps the intact `PackageHostDeclarationError` inside `PreEffectPackageHostRefusalDetail::Declaration` (`XA-01`).
//!   Dependency: the carried product's `fingerprint` and `PackageHostError::from_pre_effect_refusal`.
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal` and `PackageHostRefusalDetail::Declaration(declaration_error)`.
//! - `BRANCH-OUTPUT-DECODE-POSTURE-REFUSAL`:
//!   Condition: `decode_verified_output(&self, params)` is called when `params.validate_commitment_and_deployment_posture()` fails (`params.plan_params.commitment_scheme == CommitmentSchemeId::Blake3Bao1k`).
//!   Decision: refuses non-`CtMerkle512_4kV1` commitment posture before output-slot comparison or receipt decoding (`PR-02`, `PR-09`).
//!   Dependency: `PackageHostPortParams::validate_commitment_and_deployment_posture`.
//!   Outcome: propagates `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal` and `PackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm`.
//! - `BRANCH-OUTPUT-DECODE-SLOT-OR-FORM-REFUSAL`:
//!   Condition: `decode_verified_output(&self, params)` is called under valid commitment/deployment posture when `self.output_slot() != params.expected_output_slot()` or when the carried product's `decode_receipt` returns `PackageHostDeclarationError::FormDescriptorMismatch` or `PackageHostDeclarationError::ViewDoesNotMatchForm` against `params.expected_output_forms()`.
//!   Decision: refuses the mismatched output slot or mismatched output form descriptor against `PackageHostSlot::Output(params.expected_output_slot())` (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `PackageHostPortParams::expected_output_slot`, `PackageHostPortParams::expected_output_forms`, the carried product's `decode_receipt`, and `PackageHostError::from_pre_effect_refusal`.
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal` and `PackageHostRefusalDetail::ReceiptFormRefusal { expected_slot: PackageHostSlot::Output(params.expected_output_slot()) }`.
//! - `BRANCH-OUTPUT-DECODE-DECLARATION-REFUSAL`:
//!   Condition: `decode_verified_output(&self, params)` is called under valid commitment/deployment posture when `self.output_slot() == params.expected_output_slot()` and `decode_receipt` fails with any `PackageHostDeclarationError` variant other than `FormDescriptorMismatch` or `ViewDoesNotMatchForm`.
//!   Decision: preserves the intact `PackageHostDeclarationError` inside `PreEffectPackageHostRefusalDetail::Declaration` (`XA-01`).
//!   Dependency: the carried product's `decode_receipt` and `PackageHostError::from_pre_effect_refusal`.
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal` and `PackageHostRefusalDetail::Declaration(declaration_error)`.
//! - `BRANCH-OUTPUT-DECODE-VERIFIED-VIEW`:
//!   Condition: `decode_verified_output(&self, params)` is called under valid commitment/deployment posture when `self.output_slot() == params.expected_output_slot()` and the carried product passes `decode_receipt` against `params.expected_output_forms()`.
//!   Decision: maps decoded `LoopbackRegistryView::OutboundResponse`, `ClientEvidenceAliasView::ResolutionRecord`, or `PortablePackumentView::AssembledPackument` into `VerifiedPackageHostOutputView::LoopbackResponse`, `AliasResolution`, or `AssembledPackument` (`PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `LoopbackRegistryProduct::decode_receipt`, `ClientEvidenceAliasProduct::decode_receipt`, or `PortablePackumentProduct::decode_receipt`.
//!   Outcome: returns `Ok(VerifiedPackageHostOutputView)`.
//! - `BRANCH-VERIFIED-OUTPUT-ASSET-BINDING-PRESENT`:
//!   Condition: `VerifiedPackageHostOutputView::verified_asset_binding(&self)` is called on `LoopbackResponse(LoopbackOutboundResponseView::TarballServed { asset_root, deployment_id, .. })` or `AliasResolution(AliasResolutionRecordView::SelectedByClientEvidence { asset_root, deployment_id, .. })`.
//!   Decision: projects the verified Option C1 `CtMerkle512Root` and `DeploymentId` pair (`PR-01`, `PR-02`).
//!   Dependency: `DeploymentId::clone`.
//!   Outcome: returns `Some(VerifiedPackageHostAssetBinding { asset_root, deployment_id })`.
//! - `BRANCH-VERIFIED-OUTPUT-ASSET-BINDING-ABSENT`:
//!   Condition: `VerifiedPackageHostOutputView::verified_asset_binding(&self)` is called on `LoopbackResponse(ReadinessAck { .. })`, `LoopbackResponse(PackumentServed { .. })`, `AliasResolution(AbsentFromLedger { .. })`, or `AssembledPackument(..)`.
//!   Decision: exhaustive `match` identifies outputs carrying readiness state, unregistered-alias absence, or multi-version packument records rather than a single selected asset binding (`PR-01`, `PR-02`, `PR-09`).
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`PackageHostPortPayload::admit_for_invocation`):
//! - `BRANCH-ADMIT-REFUSE-SINGLE-USE-INPUT-ON-READ-ONLY-SLOT`:
//!   Condition: `self.single_use_inputs` is non-empty (`!self.single_use_inputs.is_empty()`).
//!   Decision: inspects the lowest-ordered `(&slot, wrapper)` entry in ascending `BTreeMap<PackageHostInputSlot, SingleUseWrapper>` slot order to read `single_use_form = wrapper.form_descriptor()` without consuming or exposing payload bytes, refuses single-use custody on the read-only package-host boundary (`XA-02`), and moves all entries of `self.single_use_inputs` unchanged into `PackageHostError` for caller pre-effect recovery.
//!   Dependency: `SingleUseWrapper::form_descriptor` and `PackageHostError::from_pre_effect_refusal`.
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal`, `PackageHostRefusalDetail::LeastAuthorityViolation { scope: params.plan_params.authority_scope, violation: PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot { slot, single_use_form } }`, and all moved `SingleUseWrapper` inputs recoverable via `PackageHostError::into_unconsumed_single_use_inputs`.
//! - `BRANCH-ADMIT-REFUSE-NON-EXECUTION-IDEMPOTENCY-SCOPE`:
//!   Condition: `self.single_use_inputs` is empty and `self.idempotency_key.into_narrowing()` yields `StageIdempotencyKeyNarrowing::SagaRun(saga_key)`.
//!   Decision: refuses top-level `SagaRun` idempotency keys on a family port invocation under `XA-02` least authority.
//!   Dependency: `StageIdempotencyKey::into_narrowing`, `StageIdempotencyKey::scope_kind`, and `PackageHostError::from_pre_effect_refusal`.
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal`, `PackageHostRefusalDetail::LeastAuthorityViolation { scope: params.plan_params.authority_scope, violation: PackageHostAuthorityViolation::NonExecutionIdempotencyScope { scope_kind: saga_key.scope_kind() } }`, and empty unconsumed single-use inputs.
//! - `BRANCH-ADMIT-REFUSE-UNSUPPORTED-COMMITMENT-SCHEME`:
//!   Condition: `self.single_use_inputs` is empty, `self.idempotency_key` narrows to `StageIdempotencyKeyNarrowing::Execution(_)`, and `params.validate_commitment_and_deployment_posture()` fails (`params.plan_params.commitment_scheme == CommitmentSchemeId::Blake3Bao1k`).
//!   Decision: refuses non-`CtMerkle512_4kV1` commitment posture before input-slot projection or member dispatch (`PR-02`, `PR-09`).
//!   Dependency: `StageIdempotencyKey::into_narrowing` and `PackageHostPortParams::validate_commitment_and_deployment_posture`.
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal` and `PackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm`.
//! - `BRANCH-ADMIT-REFUSE-INPUT-SLOT-OR-FORM-MISMATCH`:
//!   Condition: `self.single_use_inputs` is empty, `self.idempotency_key` narrows to `StageIdempotencyKeyNarrowing::Execution(_)`, commitment/deployment posture is valid, and `self.input.project_input_form_bundle(params)` fails because `self.input` targets a different slot than `params.expected_input_slot()` or carries an outbound descriptor variant.
//!   Decision: refuses the mismatched input slot or outbound descriptor polarity before member dispatch (`XA-01`).
//!   Dependency: `StageIdempotencyKey::into_narrowing`, `PackageHostPortParams::validate_commitment_and_deployment_posture`, and `PackageHostInput::project_input_form_bundle`.
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal` and `PackageHostRefusalDetail::ReceiptFormRefusal { expected_slot: PackageHostSlot::Input(params.expected_input_slot()) }`.
//! - `BRANCH-ADMIT-INVOCATION-SUCCESS`:
//!   Condition: `self.single_use_inputs` is empty, `self.idempotency_key` narrows to `StageIdempotencyKeyNarrowing::Execution(execution_key)`, `params.validate_commitment_and_deployment_posture()` succeeds, and `self.input.project_input_form_bundle(params)` returns `Ok(input_forms)`.
//!   Decision: pairs the narrowed `ExecutionStageIdempotencyKey`, projected `PackageHostInputFormBundle`, `params.expected_output_forms()`, and moved `self.input` inside `AdmittedPackageHostInvocation` (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `StageIdempotencyKey::into_narrowing`, `PackageHostPortParams::validate_commitment_and_deployment_posture`, `PackageHostInput::project_input_form_bundle`, and `PackageHostPortParams::expected_output_forms`.
//!   Outcome: returns `Ok(AdmittedPackageHostInvocation { execution_key, input_forms, expected_output_forms, input: self.input })`.

mod admission;
mod input_output;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod params;
#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_input_projection_and_fingerprint;
#[cfg(test)]
mod test_output_and_admission;
#[cfg(test)]
mod test_output_decode;
#[cfg(test)]
mod test_params_and_input;

pub use interface::{
    AdmittedPackageHostInvocation, AdmittedPackageHostInvocationReturn, IPackageHostPort,
    PackageHostCallFuture, PackageHostInput, PackageHostInputFormProjectionReturn,
    PackageHostOutput, PackageHostPortFingerprintParams, PackageHostPortFingerprintReturn,
    PackageHostPortParams, PackageHostPortPayload, PackageHostPortReturn,
    PackageHostPostureCheckReturn, ValidatedPackageHostCommitmentPosture,
    VerifiedPackageHostAssetBinding, VerifiedPackageHostOutputReturn,
    VerifiedPackageHostOutputView,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AdmittedPackageHostInvocationOverrides, PackageHostPortFingerprintParamsOverrides,
    PackageHostPortParamsOverrides, PackageHostPortPayloadOverrides,
    ValidatedPackageHostCommitmentPostureOverrides, VerifiedPackageHostAssetBindingOverrides,
    build_admitted_package_host_invocation, build_package_host_port_fingerprint_params,
    build_package_host_port_params, build_package_host_port_payload,
    build_validated_package_host_commitment_posture, build_verified_package_host_asset_binding,
};
