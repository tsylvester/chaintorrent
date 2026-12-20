//! Plaintext CAS member identifier (`CasIdentifier`: `filesystem`), `bytes64` `CT-MERKLE-512-4K-V1` root, live-project pin, quota, eviction, and zero-symlink form descriptors, and `compensable` and `resumable` finality member declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This foundational family-declaration folder sits at the root of `cas-port` with zero process-boundary dependencies and owns the member identifier, closed form descriptors, bounded value primitives, named input and output slot form bundles with explicit slot-inheritance rules, stage plan parameters with domain-separated `NIST SP 800-185` `KMAC256` idempotency fingerprinting, and cohesive operation and member declarations consumed across sibling `cas-port` folders (`error`, `port`, `acceptance`, `call`, `reconcile`, and `port_substitute`), `adapter-cas-filesystem`, stage concretes, and composition roots.
//! Plaintext CAS entries are keyed universally under Option C1 by unkeyed `64`-byte (`512`-bit) `CT-MERKLE-512-4K-V1` `PlaintextPublic` roots (`PR-04`, `PR-06`), forbid symlinks, secrets, and ciphertext (`PR-04`), isolate plaintext quota and unpinned eviction from `seed-host-port` ciphertext obligations while tracking live-project pinning and non-re-authorizable eviction warnings (`PR-05`), and serve local CAS hits with zero swarm access, zero chain access, zero entitlement acquisition, and zero decryption authorization (`PR-06`).
//!
//! Requirements:
//! - `PR-04`
//! - `PR-05`
//! - `PR-06`
//!
//! Architectural surface and owned types:
//! - Bounds and transcript-framing constants:
//!   - `MIN_CAS_QUOTA_BYTES` (`1_u64`, refusing `0`-byte bounded quota ceilings that cannot retain any non-empty tarball and would conflate bounded retention with disabled storage, while admitting small deterministic quota-pressure test ceilings alongside multi-gigabyte production quotas).
//!   - `MIN_CAS_TARBALL_BYTE_LENGTH` (`1_u64`) and `MAX_CAS_TARBALL_BYTE_LENGTH` (`1_073_741_824_u64`, `1 GiB`, bounding per-artifact temp-staging and disk intake on developer hosts while accommodating large SDK tarballs streamed in `1 MiB` `MAX_VERIFIED_SLICE_BYTES` chunks from [`protocol_products::merkle_commitment`]; `0`-byte empty tarballs remain valid runtime artifacts below any positive ceiling).
//!   - `CAS_FINGERPRINT_FRAME_VERSION_V1` (`1_u8`, nonzero leading transcript version tag reserving `0_u8` so zero-initialized memory never aliases a valid plan-fingerprint frame).
//!   - `MAX_CAS_FINGERPRINT_CONTEXT_BYTES` (`32_768`, `32 KiB`, bounding caller context bytes so the fixed-tag plan-parameter and slot-descriptor header plus caller context fits strictly inside `MAX_DIGEST_CONTEXT_BYTE_LENGTH` (`65_536`) from [`boundary_wrappers::secret_wrapper`]).
//!   - `CAS_DECLARATION_DIGEST_CUSTOMIZATION` (`b"chaintorrent.cas-port.declaration.v1"`, non-empty `36`-byte `NIST SP 800-185` `KMAC256` customization string within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` (`256`) isolating `cas-port` stage fingerprints).
//! - Unit closed-set identifiers and closed policy/slot descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so cleared or uninitialized bytes never alias a valid variant), boundary text admission `try_from_name(name: &str) -> <Type>AdmissionReturn` (`Result<<Type>, CasDeclarationError>`, delegated by `TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Type>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `CasDeclarationDomain` (`CasDeclarationDomainAdmissionReturn`; `Domain`, `Identifier`, `OperationKind`, `FinalityMode`, `AdmittedFinalityMode`, `CrashRepetitionBehavior`, `PinForm`, `QuotaMode`, `EvictionForm`, `EvictionWarningKind`, `SymlinkPolicy`, `CiphertextIsolation`, `HitAccessBoundary`, `CommitProvenanceKind`, `InputSlotName`, `OutputSlotName`, `InheritedProperty`, `CrossSlotRelation`, `InnerSelectionPolicy`, `TarballLimitPreset`, spellings `"domain"` and each domain's canonical snake-case name, wire codes `1_u8..=20_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `CasIdentifier` (`CasIdentifierAdmissionReturn`; `Filesystem`, spelling `"filesystem"`, wire code `1_u8` under `CasDeclarationDomain::Identifier`) naming the local atomic temp-then-rename filesystem CAS member.
//!   - `CasOperationKind` (`CasOperationKindAdmissionReturn`; `CommitArtifact`, `FinalizeCommit`, `CompensateCommit`, `ServeHit`, `PinProject`, `UnpinProject`, `EnforceQuotaEviction`, `InspectCachePolicy`, spellings `"commit_artifact"`, `"finalize_commit"`, `"compensate_commit"`, `"serve_hit"`, `"pin_project"`, `"unpin_project"`, `"enforce_quota_eviction"`, `"inspect_cache_policy"`, wire codes `1_u8..=8_u8`, plus `const fn performs_irreversible_effect(self) -> bool` returning `false` on `ServeHit` and `InspectCachePolicy` and `true` on all six mutating operations).
//!   - `CasFinalityMode` (`CasFinalityModeAdmissionReturn`; `Compensable`, `Resumable`, `Terminal`, spellings `"compensable"`, `"resumable"`, `"terminal"`, wire codes `1_u8..=3_u8`, plus consuming narrowing `const fn into_narrowing(self) -> CasFinalityModeNarrowing`):
//!     - Narrowed CAS-admitted subset `CasAdmittedFinalityMode` (`CasAdmittedFinalityModeAdmissionReturn`; `Compensable`, `Resumable`, spellings `"compensable"`, `"resumable"`, wire codes `1_u8..=2_u8`, plus total infallible widening `const fn into_finality_mode(self) -> CasFinalityMode`).
//!     - Closed narrowing sum `CasFinalityModeNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Admitted(CasAdmittedFinalityMode)` and `Terminal(CasFinalityMode)`), modeling all architectural finality modes so `cas-port/acceptance` refuses `Terminal` while member declarations admit only `Compensable` and `Resumable`.
//!   - `CasCrashRepetitionBehavior` (`CasCrashRepetitionBehaviorAdmissionReturn`; `DeduplicatedByContentRootAndKey`, `MayRepeatAfterCrash`, spellings `"deduplicated_by_content_root_and_key"`, `"may_repeat_after_crash"`, wire codes `1_u8`, `2_u8`).
//!   - `CasPinFormDescriptor` (`CasPinFormDescriptorAdmissionReturn`; `Unpinned`, `LiveProjectPinned`, `LiveProjectUnpin`, spellings `"unpinned"`, `"live_project_pinned"`, `"live_project_unpin"`, wire codes `1_u8..=3_u8`) governing live-project eviction protection and cross-project reuse accounting (`PR-05`).
//!   - `CasQuotaMode` (`CasQuotaModeAdmissionReturn`; `UnboundedRetention`, `BoundedBytes`, spellings `"unbounded_retention"`, `"bounded_bytes"`, wire codes `1_u8`, `2_u8`).
//!   - `CasEvictionFormDescriptor` (`CasEvictionFormDescriptorAdmissionReturn`; `RefuseOnQuotaExceeded`, `EvictUnpinnedLeastRecentlyUsedWithWarning`, `EvictReauthorizableUnpinnedOnly`, spellings `"refuse_on_quota_exceeded"`, `"evict_unpinned_least_recently_used_with_warning"`, `"evict_reauthorizable_unpinned_only"`, wire codes `1_u8..=3_u8`) and `CasEvictionWarningKind` (`CasEvictionWarningKindAdmissionReturn`; `NonReauthorizablePlaintextEvicted`, spelling `"non_reauthorizable_plaintext_evicted"`, wire code `1_u8`).
//!   - Closed two-state policy descriptors allowing stage plan parameters and intake descriptors to carry non-compliant policy requests that `CasMemberDeclaration::try_new` and `cas-port/acceptance` fail closed on (`PR-04`, `PR-05`, `PR-06`):
//!     - `CasSymlinkPolicyForm` (`CasSymlinkPolicyFormAdmissionReturn`; `ZeroSymlinks`, `SymlinksPermitted`, spellings `"zero_symlinks"`, `"symlinks_permitted"`, wire codes `1_u8`, `2_u8`).
//!     - `CasCiphertextIsolationForm` (`CasCiphertextIsolationFormAdmissionReturn`; `IndependentFromSeedHostObligations`, `SharedWithCiphertextStore`, spellings `"independent_from_seed_host_obligations"`, `"shared_with_ciphertext_store"`, wire codes `1_u8`, `2_u8`).
//!     - `CasHitAccessBoundaryForm` (`CasHitAccessBoundaryFormAdmissionReturn`; `LocalRetainedZeroRemoteZeroAuth`, `RequiresRemoteOrAuthorization`, spellings `"local_retained_zero_remote_zero_auth"`, `"requires_remote_or_authorization"`, wire codes `1_u8`, `2_u8`).
//!   - `CasCommitProvenanceKind` (`CasCommitProvenanceKindAdmissionReturn`; `PublicUpstreamIngest`, `AuthorizedCiphertextDecryption`, spellings `"public_upstream_ingest"`, `"authorized_ciphertext_decryption"`, wire codes `1_u8`, `2_u8`).
//!   - Named slot, inheritance, cross-slot relation, inner-selection, and preset identifiers:
//!     - `CasInputSlotName` (`CasInputSlotNameAdmissionReturn`; `TargetRoot`, `TarballOutboard`, `TarballVerifiedSlice`, `CommitProvenance`, `ProjectPin`, `SingleUseTicket`, wire codes `1_u8..=6_u8`) and `CasOutputSlotName` (`CasOutputSlotNameAdmissionReturn`; `CommittedRoot`, `ServedTarball`, `PinState`, `CachePolicyReport`, wire codes `1_u8..=4_u8`).
//!     - `CasInheritedProperty` (`CasInheritedPropertyAdmissionReturn`; `CommitmentSchemeAndCodec`, `PlaintextPublicDisclosure`, `PinDisposition`, `ReauthorizationClass`, wire codes `1_u8..=4_u8`) and `CasCrossSlotRelation` (`CasCrossSlotRelationAdmissionReturn`; `RootOutboardAndSliceShareCtMerkle512PublicCodec`, `AuthorizedDecryptionCarriesAcceptedDeploymentIdForm`, `LiveProjectPinCarriesNonZeroProjectId`, `BoundedQuotaAdmitsDeclaredTarballCeiling`, `SingleUseSlotRestrictsToPublicUnscoped`, wire codes `1_u8..=5_u8`).
//!     - `CasInnerSelectionPolicy` (`CasInnerSelectionPolicyAdmissionReturn`; `ProcessBoundaryLeafAdapter`, spelling `"process_boundary_leaf_adapter"`, wire code `1_u8`) and `CasTarballLimitPreset` (`CasTarballLimitPresetAdmissionReturn`; `StandardPackage64MiB`, `LargeSdk256MiB`, `Maximum1GiB`, spellings `"standard_package_64_mib"`, `"large_sdk_256_mib"`, `"maximum_1_gib"`, wire codes `1_u8..=3_u8`).
//! - Parameterized closed form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `CasRootFormDescriptor` (`CtMerkle512PlaintextPublic { codec_kind: MerkleCodecKind }` over [`protocol_products::merkle_commitment`], `ALL: [Self; 2]` ordered `FieldFrame` then `EvmAbi`):
//!     - Projections: `const fn codec_kind(self) -> MerkleCodecKind`, `const fn scheme_id(self) -> CommitmentSchemeId` (`CommitmentSchemeId::CtMerkle512_4kV1`), `const fn object_role(self) -> MerkleObjectRole` (`MerkleObjectRole::Plaintext`), `const fn disclosure_mode(self) -> PlaintextRootDisclosureMode` (`PlaintextRootDisclosureMode::Public`), `const fn into_merkle_root_form(self) -> MerkleRootForm`, `const fn into_merkle_outboard_form(self) -> MerkleOutboardForm`, and `const fn into_merkle_verified_slice_form(self) -> MerkleVerifiedSliceForm`.
//!     - Boundary admission and multi-slot alignment: `try_from_merkle_root_form(form: MerkleRootForm) -> CasRootFormAdmissionReturn` (`Result<CasRootFormDescriptor, CasDeclarationError>`) and `const fn matches_commit_artifact_forms(self, params: CasCommitArtifactFormsCheckParams) -> bool` (`CasCommitArtifactFormsCheckParams { pub outboard_form: MerkleOutboardForm, pub verified_slice_form: MerkleVerifiedSliceForm }`).
//!   - `CasQuotaFormDescriptor` (`UnboundedRetention`, `BoundedBytes { max_retained_bytes: CasQuotaBytes }`): exposes `const fn mode(self) -> CasQuotaMode` and `const fn max_retained_bytes(self) -> Option<CasQuotaBytes>`.
//!   - `CasCommitProvenanceForm` (`PublicUpstreamIngest`, `AuthorizedCiphertextDecryption { deployment_id_form: DeploymentIdFormDescriptor, reauthorizable_after_eviction: bool }` over `DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`]): exposes `const fn kind(self) -> CasCommitProvenanceKind`, `const fn deployment_id_form(self) -> Option<DeploymentIdFormDescriptor>`, and `const fn requires_non_reauthorizable_eviction_warning(self) -> bool` (returning `true` exclusively on `AuthorizedCiphertextDecryption { reauthorizable_after_eviction: false, .. }`).
//! - Validated bounded value objects (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields, pairing boundary `try_new` validation with typed infallible constructors):
//!   - `CasProjectPinId` holding private `bytes: [u8; BYTES64_IDENTIFIER_BYTES]` (`BYTES64_IDENTIFIER_BYTES` (`64`) from [`protocol_products::deployment_identity`], matching `MERKLE_ROOT_BYTE_LENGTH` (`64`) from [`protocol_products::merkle_commitment`]): constructed via `CasProjectPinId::try_new(params: CasProjectPinIdConstructorParams) -> CasProjectPinIdTryNewReturn` (`Result<CasProjectPinId, CasDeclarationError>`, refusing `[0_u8; BYTES64_IDENTIFIER_BYTES]`) or infallibly via `CasProjectPinId::from_input_fingerprint(params: CasProjectPinFromFingerprintParams) -> Self` (`CasProjectPinFromFingerprintParams { pub fingerprint: InputFingerprint }` over non-zero `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`]), exposing `const fn as_bytes(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES]` and `const fn to_bytes(self) -> [u8; BYTES64_IDENTIFIER_BYTES]`.
//!   - `CasQuotaBytes` holding private `bytes: std::num::NonZeroU64` (`>= MIN_CAS_QUOTA_BYTES`): constructed via `CasQuotaBytes::try_new(params: CasQuotaBytesConstructorParams) -> CasQuotaBytesTryNewReturn` (`Result<CasQuotaBytes, CasDeclarationError>`, refusing `0`) or infallibly via `const fn from_non_zero(params: CasNonZeroQuotaBytesParams) -> Self` (`CasNonZeroQuotaBytesParams { pub max_retained_bytes: std::num::NonZeroU64 }`), exposing `const fn get(self) -> u64` and `const fn as_non_zero(self) -> std::num::NonZeroU64`.
//!   - `CasTarballByteLimit` holding private `bytes: u64` in `[MIN_CAS_TARBALL_BYTE_LENGTH, MAX_CAS_TARBALL_BYTE_LENGTH]`: constructed via `CasTarballByteLimit::try_new(params: CasTarballByteLimitConstructorParams) -> CasTarballByteLimitTryNewReturn` (`Result<CasTarballByteLimit, CasDeclarationError>`) or infallibly via `const fn from_preset(params: CasTarballLimitPresetParams) -> Self` (`CasTarballLimitPresetParams { pub preset: CasTarballLimitPreset }`, mapping `StandardPackage64MiB` to `67_108_864_u64`, `LargeSdk256MiB` to `268_435_456_u64`, and `Maximum1GiB` to `MAX_CAS_TARBALL_BYTE_LENGTH`), exposing `const fn get(self) -> u64`.
//! - Named slot form bundles, explicit output-inheritance rules, and stage plan parameters:
//!   - `CasInputSlotForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub target_root_form: Option<MerkleRootForm>`, `pub tarball_outboard_form: Option<MerkleOutboardForm>`, `pub tarball_verified_slice_form: Option<MerkleVerifiedSliceForm>`, `pub commit_provenance_form: Option<CasCommitProvenanceForm>`, `pub project_pin_form: Option<CasPinFormDescriptor>`, and `pub single_use_ticket_form: Option<SingleUseFormDescriptor>` (from [`boundary_wrappers::single_use_wrapper`]), exposing `validate_single_use_slot(&self) -> CasSingleUseSlotCheckReturn` (`Result<Option<SingleUseFormDescriptor>, CasDeclarationError>`) refusing `SingleUsePayloadKind::Secret` forms (`Unscoped`, `AssetScoped`, `EntitlementScoped`) so secrets never enter plaintext CAS and checking `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]` on `PublicUnscoped`.
//!   - Output slot descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `CasServedArtifactFormDescriptor { pub root_form: CasRootFormDescriptor, pub hit_access_boundary: CasHitAccessBoundaryForm, pub symlink_policy: CasSymlinkPolicyForm }`, `CasPinOutcomeFormDescriptor { pub root_form: CasRootFormDescriptor, pub pin_form: CasPinFormDescriptor }`, `CasCachePolicyReportFormDescriptor { pub quota_mode: CasQuotaMode, pub eviction_form: CasEvictionFormDescriptor, pub symlink_policy: CasSymlinkPolicyForm, pub ciphertext_isolation: CasCiphertextIsolationForm, pub exposes_eviction_warnings: bool }`, and `CasSlotInheritanceRule { pub output_slot: CasOutputSlotName, pub source_input_slot: CasInputSlotName, pub inherited_property: CasInheritedProperty }`.
//!   - `CasOutputSlotForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields `operation: CasOperationKind`, `committed_root_form: Option<CasRootFormDescriptor>`, `served_tarball_form: Option<CasServedArtifactFormDescriptor>`, `pin_state_form: Option<CasPinOutcomeFormDescriptor>`, `cache_policy_report_form: Option<CasCachePolicyReportFormDescriptor>`, and `inheritance_rules: BTreeSet<CasSlotInheritanceRule>`):
//!     - Narrowed operation-subset closed sets (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, total `const fn name(self) -> &'static str`, and total infallible `const fn into_operation_kind(self) -> CasOperationKind`): `CasPinOperationKind` (`PinProject`, `UnpinProject`; spellings `"pin_project"`, `"unpin_project"`) and `CasPolicyOperationKind` (`EnforceQuotaEviction`, `InspectCachePolicy`; spellings `"enforce_quota_eviction"`, `"inspect_cache_policy"`).
//!     - Constructed infallibly in production acceptance via `CasOutputSlotForms::from_admitted(params: CasAdmittedOutputFormsParams) -> Self` over closed `CasAdmittedOutputFormsParams` (`Commit(CasCommitOutputFormsParams)`, `Finalize(CasFinalizeOutputFormsParams)`, `Compensate`, `ServeHit(CasServeHitOutputFormsParams)`, `PinOrUnpin(CasPinOutputFormsParams { pub operation: CasPinOperationKind, pub root_form: CasRootFormDescriptor })` fixing `LiveProjectPinned` on `PinProject` and `LiveProjectUnpin` on `UnpinProject`, and `EvictOrInspectPolicy(CasPolicyOutputFormsParams)`).
//!     - Exact per-operation output slots and canonical `BTreeSet<CasSlotInheritanceRule>`:
//!       - `CommitArtifact` populates `committed_root_form` + `cache_policy_report_form` (`CommittedRoot` inheriting `CommitmentSchemeAndCodec` and `PlaintextPublicDisclosure` from `TargetRoot`, `CachePolicyReport` inheriting `ReauthorizationClass` from `CommitProvenance`); `FinalizeCommit` populates `committed_root_form` (`CommittedRoot` inheriting `CommitmentSchemeAndCodec` and `PlaintextPublicDisclosure` from `TargetRoot`); `CompensateCommit` leaves all four slots `None` with empty `inheritance_rules`.
//!       - `ServeHit` populates `served_tarball_form` (`ServedTarball` inheriting `CommitmentSchemeAndCodec` and `PlaintextPublicDisclosure` from `TargetRoot`); `PinProject` (`LiveProjectPinned`) and `UnpinProject` (`LiveProjectUnpin`) populate `pin_state_form` (`PinState` inheriting `CommitmentSchemeAndCodec` from `TargetRoot` and `PinDisposition` from `ProjectPin`); `EnforceQuotaEviction` and `InspectCachePolicy` populate `cache_policy_report_form` with empty `inheritance_rules`.
//!     - Constructed from unvalidated boundary records via `CasOutputSlotForms::try_new(params: CasOutputSlotFormsConstructorParams) -> CasOutputSlotFormsTryNewReturn` (`Result<CasOutputSlotForms, CasDeclarationError>`), enforcing the exact per-operation slot presence, pin-form alignment, policy guarantees, and canonical `inheritance_rules`, and exposing `operation`, `committed_root_form`, `served_tarball_form`, `pin_state_form`, `cache_policy_report_form`, and `inheritance_rules`.
//!   - `CasStagePlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub operation: CasOperationKind`, `pub requested_finality: Option<CasFinalityMode>`, `pub finalizer_wired: bool`, `pub compensation_wired: bool`, `pub admit_crash_repetition: bool`, `pub quota_form: CasQuotaFormDescriptor`, `pub eviction_form: CasEvictionFormDescriptor`, `pub symlink_policy: CasSymlinkPolicyForm`, `pub ciphertext_isolation: CasCiphertextIsolationForm`, `pub hit_access_boundary: CasHitAccessBoundaryForm`, and `pub declared_tarball_byte_ceiling: Option<u64>`:
//!     Exposes `CasStagePlanParams::input_fingerprint(&self, params: CasPlanFingerprintParams<'_>) -> CasPlanFingerprintReturn` (`Result<InputFingerprint, CasDeclarationError>` over `CasPlanFingerprintParams<'a> { pub secret_key: &'a SecretWrapper, pub digest_key: &'a [u8], pub input_forms: &'a CasInputSlotForms, pub caller_context: &'a [u8] }`) producing a deterministic `64`-byte `InputFingerprint` via `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`] under `CAS_DECLARATION_DIGEST_CUSTOMIZATION` without copying or exposing raw secret bytes.
//! - Cohesive operation and member declarations (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields):
//!   - `CasOperationDeclaration` holding `operation: CasOperationKind`, `performs_irreversible_effect: bool`, `admitted_finality_modes: BTreeSet<CasAdmittedFinalityMode>`, `admitted_execution_scopes: BTreeSet<ExecutionIdempotencyScopeKind>` (from [`boundary_wrappers::idempotency_primitives`]), `crash_repetition: CasCrashRepetitionBehavior`, `can_raise_post_admission_refusal: bool`, and `can_refuse_after_own_effect: bool`:
//!     - `CasOperationDeclaration::try_new(params: CasOperationDeclarationConstructorParams) -> CasOperationDeclarationTryNewReturn` (`Result<CasOperationDeclaration, CasDeclarationError>`) enforces read-only invariants on `ServeHit` and `InspectCachePolicy`, requires `{Resumable}` + `{SagaFinalizer}` on `FinalizeCommit`, `{Resumable}` + `{SagaCompensation}` on `CompensateCommit`, `{Resumable}` + non-empty subset of `{StageExecution, InnerFamilyCall}` on `EnforceQuotaEviction`, non-empty subsets of `{Compensable, Resumable}` and `{StageExecution, InnerFamilyCall}` on `CommitArtifact`, `PinProject`, and `UnpinProject`, and forbids `can_refuse_after_own_effect` unless `can_raise_post_admission_refusal` is `true` and `Compensable` is admitted.
//!     - `CasOperationDeclaration::from_valid(params: CasValidOperationDeclarationParams) -> Self` constructs any valid operation declaration infallibly over closed `CasValidOperationDeclarationParams`, with accessors for every field (every helper unit closed set below deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` with `ALL` and total `const fn name(self) -> &'static str`, and both operation-subset enums exposing total infallible `const fn into_operation_kind(self) -> CasOperationKind`):
//!       - `ReadOnly { operation: CasReadOnlyOperationKind, params: CasValidReadOnlyOperationParams }` over two-variant `CasReadOnlyOperationKind` (`ServeHit`, `InspectCachePolicy`; spellings `"serve_hit"`, `"inspect_cache_policy"`) and `CasValidReadOnlyOperationParams { pub can_raise_post_admission_refusal: bool }`.
//!       - `PrimaryIrreversible { operation: CasPrimaryIrreversibleOperationKind, params: CasValidPrimaryIrreversibleParams }` over three-variant `CasPrimaryIrreversibleOperationKind` (`CommitArtifact`, `PinProject`, `UnpinProject`; spellings `"commit_artifact"`, `"pin_project"`, `"unpin_project"`) and three-variant execution-scope profile `CasPrimaryExecutionScopeProfile` (`StageExecutionOnly`, `InnerFamilyCallOnly`, `StageAndInnerFamilyCall`; spellings `"stage_execution_only"`, `"inner_family_call_only"`, `"stage_and_inner_family_call"`).
//!       - `CasValidPrimaryIrreversibleParams` pairs `execution_scope_profile`, `crash_repetition`, and parameterized closed finality profile `CasPrimaryFinalityProfile` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ResumableOnly { can_raise_post_admission_refusal: bool }`, `CompensableOnly { refusal_profile: CasCompensableRefusalProfile }`, `CompensableAndResumable { refusal_profile: CasCompensableRefusalProfile }`), where three-variant unit closed set `CasCompensableRefusalProfile` (`NoPostAdmissionRefusal`, `PreEffectRefusalOnly`, `MayRefuseAfterOwnEffect`; spellings `"no_post_admission_refusal"`, `"pre_effect_refusal_only"`, `"may_refuse_after_own_effect"`) makes post-effect refusal without post-admission refusal unrepresentable by construction.
//!       - `Finalizer(CasValidFinalizerOperationParams)`, `Compensation(CasValidCompensationOperationParams)`, and `Eviction(CasValidEvictionOperationParams)` (carrying `crash_repetition` and `can_raise_post_admission_refusal`, plus `execution_scope_profile: CasPrimaryExecutionScopeProfile` on `Eviction`, with `can_refuse_after_own_effect: false` fixed by construction).
//!   - `CasMemberDeclaration` holding `identifier: CasIdentifier`, non-empty `accepted_root_forms: BTreeSet<CasRootFormDescriptor>`, non-empty `accepted_pin_forms: BTreeSet<CasPinFormDescriptor>`, non-empty `accepted_quota_modes: BTreeSet<CasQuotaMode>`, non-empty `accepted_eviction_forms: BTreeSet<CasEvictionFormDescriptor>`, non-empty `accepted_commit_provenance_kinds: BTreeSet<CasCommitProvenanceKind>`, `accepted_deployment_id_forms: BTreeSet<DeploymentIdFormDescriptor>`, `accepted_symlink_policy: CasSymlinkPolicyForm` (`ZeroSymlinks`), `ciphertext_isolation: CasCiphertextIsolationForm` (`IndependentFromSeedHostObligations`), and `hit_access_boundary: CasHitAccessBoundaryForm` (`LocalRetainedZeroRemoteZeroAuth`):
//!     - Also holds `admits_public_single_use_input: bool`, `max_tarball_byte_length: CasTarballByteLimit`, `required_slot_relations: BTreeSet<CasCrossSlotRelation>`, `inner_selection_policy: CasInnerSelectionPolicy`, `outcome_record_version: SettlementOutcomeRecordVersion`, `output_slot_custody_mode: OutputSlotCustodyMode` (`PublicMultiUse`), and cohesive `supported_operations: BTreeMap<CasOperationKind, CasOperationDeclaration>` covering every `CasOperationKind::ALL` entry.
//!     - `CasMemberDeclaration::try_new(params: CasMemberDeclarationConstructorParams) -> CasMemberDeclarationTryNewReturn` (`Result<CasMemberDeclaration, CasDeclarationError>`) validates every non-empty set, deployment-id provenance requirement, `ZeroSymlinks` (`PR-04`), `IndependentFromSeedHostObligations` (`PR-05`), `LocalRetainedZeroRemoteZeroAuth` (`PR-06`), `OutputSlotCustodyMode::PublicMultiUse`, and full `CasOperationKind::ALL` coverage.
//!     - `CasMemberDeclaration::from_cohesive(params: CasCohesiveMemberDeclarationParams) -> Self` constructs a cohesive member declaration infallibly from non-empty `(primary, additional)` set pairs, `CasTarballByteLimit`, parameterized closed provenance profile `CasProvenanceAcceptanceProfile` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Copy` alone for `BTreeSet`; `UpstreamOnly`, `AuthorizedDecryptionOnly { primary_deployment_id_form: DeploymentIdFormDescriptor, additional_deployment_id_forms: BTreeSet<DeploymentIdFormDescriptor> }`, `UpstreamAndAuthorizedDecryption { primary_deployment_id_form: DeploymentIdFormDescriptor, additional_deployment_id_forms: BTreeSet<DeploymentIdFormDescriptor> }`), and the policy-guarantee closed sets and eight-field operation table below:
//!       - Four single-variant unit closed-set policy guarantees (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, total `const fn name(self) -> &'static str`): `CasZeroSymlinkGuarantee::ZeroSymlinks` (`"zero_symlinks"`), `CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations` (`"independent_from_seed_host_obligations"`), `CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth` (`"local_retained_zero_remote_zero_auth"`), and `CasPublicOutputCustodyGuarantee::PublicMultiUse` (`"public_multi_use"`).
//!       - Eight-field `CasCohesiveOperationTable` (`commit_artifact`, `pin_project`, `unpin_project: CasValidPrimaryIrreversibleParams`; `finalize_commit: CasValidFinalizerOperationParams`; `compensate_commit: CasValidCompensationOperationParams`; `serve_hit`, `inspect_cache_policy: CasValidReadOnlyOperationParams`; `enforce_quota_eviction: CasValidEvictionOperationParams`).
//!     - Exposes `operation_declaration(&self, operation: CasOperationKind) -> &CasOperationDeclaration` via exhaustive eight-arm `match` alongside accessors for every field.
//! - Secret-free uniquely owned validation error `CasDeclarationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and zero closed-set names as text):
//!   - Dependency and boundary variants: `SecretWrapper(SecretWrapperError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `UnknownBoundarySpelling { domain: CasDeclarationDomain }`, `UnknownWireCode { domain: CasDeclarationDomain, wire_code: u8 }`, `NonPlaintextPublicCtMerkle512RootForm { actual_form: MerkleRootForm }`, `AllZeroProjectPinId`, `ZeroQuotaByteCeiling`, `ZeroMaxTarballByteLength`, `MaxTarballByteLengthExceedsCeiling { declared_bytes: u64, max_bytes: u64 }`, `SecretSingleUseFormForbiddenInCas { actual_form: SingleUseFormDescriptor }`, `SingleUseByteLengthOutOfBounds { declared_byte_length: usize, min_byte_length: usize, max_byte_length: usize }`, `FingerprintContextExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, and `TranscriptLengthOverflow`.
//!   - Operation and output-form variants: `ReadOnlyOperationDeclaresIrreversibleMetadata { operation: CasOperationKind }`, `IrreversibleOperationMissingFinalityModes { operation: CasOperationKind }`, `IrreversibleOperationMissingExecutionScopes { operation: CasOperationKind }`, `InvalidOperationFinalityModes { operation: CasOperationKind }`, `InvalidOperationExecutionScopes { operation: CasOperationKind }`, `PostEffectRefusalRequiresCompensableFinality { operation: CasOperationKind }`, `InvalidOutputSlotCombination { operation: CasOperationKind }`, and `InvalidOutputInheritanceSet { operation: CasOperationKind }`.
//!   - Member-declaration variants: `EmptyAcceptedRootForms`, `EmptyAcceptedPinForms`, `EmptyAcceptedQuotaModes`, `EmptyAcceptedEvictionForms`, `EmptyAcceptedCommitProvenanceKinds`, `MissingAcceptedDeploymentIdForms`, `SymlinksNotPermittedOnCasMember`, `CiphertextStoreCouplingRefused`, `RemoteOrAuthOnCasHitRefused`, `NonPublicOutputSlotCustodyRefused { actual_mode: OutputSlotCustodyMode }`, `MissingCohesiveOperation { missing_operation: CasOperationKind }`, and `MismatchedOperationDeclarationKind { key_operation: CasOperationKind, declared_operation: CasOperationKind }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: `<Type>Overrides` and `build_<type>` builders for every owned struct and constructor-params struct, with zero builders on closed-set or sum enums:
//!   - Value, slot-form, and plan-parameter builders: `CasCommitArtifactFormsCheckParams`, `CasProjectPinIdConstructorParams` + `build_cas_project_pin_id`, `CasProjectPinFromFingerprintParams`, `CasQuotaBytesConstructorParams` + `build_cas_quota_bytes`, `CasNonZeroQuotaBytesParams`, `CasTarballByteLimitConstructorParams` + `build_cas_tarball_byte_limit`, `CasTarballLimitPresetParams`, `CasInputSlotForms`, `CasServedArtifactFormDescriptor`, `CasPinOutcomeFormDescriptor`, `CasCachePolicyReportFormDescriptor`, `CasSlotInheritanceRule`, `CasCommitOutputFormsParams`, `CasFinalizeOutputFormsParams`, `CasServeHitOutputFormsParams`, `CasPinOutputFormsParams`, `CasPolicyOutputFormsParams`, `CasOutputSlotFormsConstructorParams` + `build_cas_output_slot_forms`, `CasStagePlanParams`, and `CasPlanFingerprintParams` (taking handed `&'a SecretWrapper` and `&'a CasInputSlotForms` ahead of `CasPlanFingerprintParamsOverrides<'a>`).
//!   - Operation- and member-declaration builders: `CasValidReadOnlyOperationParams`, `CasValidPrimaryIrreversibleParams`, `CasValidFinalizerOperationParams`, `CasValidCompensationOperationParams`, `CasValidEvictionOperationParams`, `CasOperationDeclarationConstructorParams` + `build_cas_operation_declaration`, `CasCohesiveOperationTable`, `CasCohesiveMemberDeclarationParams`, and `CasMemberDeclarationConstructorParams` + `build_cas_member_declaration`.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, and `wire_code` ordering across all unit and parameterized CAS closed sets):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every boundary-admitted unit closed-set identifier (`CasDeclarationDomain`, `CasIdentifier`, `CasOperationKind`, `CasFinalityMode`, `CasAdmittedFinalityMode`, `CasCrashRepetitionBehavior`, `CasPinFormDescriptor`, `CasQuotaMode`, `CasEvictionFormDescriptor`, `CasEvictionWarningKind`, `CasSymlinkPolicyForm`, `CasCiphertextIsolationForm`, `CasHitAccessBoundaryForm`, `CasCommitProvenanceKind`, `CasInputSlotName`, `CasOutputSlotName`, `CasInheritedProperty`, `CasCrossSlotRelation`, `CasInnerSelectionPolicy`, `CasTarballLimitPreset`) and `CasRootFormDescriptor` is compared across adjacent pairs and `BTreeSet` insertion;
//!   likewise `ALL` on every helper unit closed set (`CasPinOperationKind`, `CasPolicyOperationKind`, `CasReadOnlyOperationKind`, `CasPrimaryIrreversibleOperationKind`, `CasCompensableRefusalProfile`, `CasPrimaryExecutionScopeProfile`, `CasZeroSymlinkGuarantee`, `CasIndependentCiphertextGuarantee`, `CasLocalHitBoundaryGuarantee`, `CasPublicOutputCustodyGuarantee`), and every parameterized closed set (`CasFinalityModeNarrowing`, `CasQuotaFormDescriptor`, `CasCommitProvenanceForm`, `CasPrimaryFinalityProfile`, `CasProvenanceAcceptanceProfile`).
//!   Decision: derived `Ord` ranks every `ALL` slice in strictly ascending order (matching ascending `wire_code` `1_u8..=N_u8` on boundary-admitted unit closed sets) and orders parameterized variants deterministically by variant discriminant then carried fields.
//!   Dependency: `Ord::cmp` and each boundary-admitted unit closed set's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//!
//! Branches (unit closed-set `name`, operation-subset widening `into_operation_kind`, and boundary-admitted `wire_code`, `try_from_name` / `TryFrom<&str>`, and `try_from_wire_code` / `TryFrom<u8>`):
//! - `BRANCH-CLOSED-IDENTIFIER-SPELLING`: Condition: any variant of a boundary-admitted unit closed-set identifier (`CasDeclarationDomain`, `CasIdentifier`, `CasOperationKind`, `CasFinalityMode`, `CasAdmittedFinalityMode`, `CasCrashRepetitionBehavior`, `CasPinFormDescriptor`, `CasQuotaMode`, `CasEvictionFormDescriptor`, `CasEvictionWarningKind`, `CasSymlinkPolicyForm`, `CasCiphertextIsolationForm`, `CasHitAccessBoundaryForm`, `CasCommitProvenanceKind`, `CasInputSlotName`, `CasOutputSlotName`, `CasInheritedProperty`, `CasCrossSlotRelation`, `CasInnerSelectionPolicy`, or `CasTarballLimitPreset`)
//!   or helper unit closed set (`CasPinOperationKind`, `CasPolicyOperationKind`, `CasReadOnlyOperationKind`, `CasPrimaryIrreversibleOperationKind`, `CasCompensableRefusalProfile`, `CasPrimaryExecutionScopeProfile`, `CasZeroSymlinkGuarantee`, `CasIndependentCiphertextGuarantee`, `CasLocalHitBoundaryGuarantee`, or `CasPublicOutputCustodyGuarantee`) is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling (including `"domain"` on `CasDeclarationDomain::Domain` and `"filesystem"` on `CasIdentifier::Filesystem`).
//! - `BRANCH-OPERATION-SUBSET-WIDEN`: Condition: any variant of `CasPinOperationKind`, `CasPolicyOperationKind`, `CasReadOnlyOperationKind`, or `CasPrimaryIrreversibleOperationKind` is widened via `into_operation_kind(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each subset variant onto its exact `CasOperationKind` member.
//!   Dependency: none.
//!   Outcome: returns the matching `CasOperationKind` variant.
//! - `BRANCH-CLOSED-IDENTIFIER-WIRE-CODE`: Condition: any variant of a boundary-admitted unit closed-set identifier is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct nonzero `u8` wire code in `1_u8..=N_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//! - `BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one variant's `name()` spelling in the target unit closed set's `ALL` slice.
//!   Decision: compares `name` against `<Type>::name` across `<Type>::ALL`.
//!   Dependency: `<Type>::name`.
//!   Outcome: returns `Ok(variant)` for the unique matched member.
//! - `BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target unit closed set's `ALL` slice.
//!   Decision: exhausts `<Type>::ALL` without a match and identifies the rejecting set via its typed `CasDeclarationDomain` variant rather than storing text.
//!   Dependency: `<Type>::name`.
//!   Outcome: returns `Err(CasDeclarationError::UnknownBoundarySpelling { domain })`.
//! - `BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target unit closed set's `ALL` slice.
//!   Decision: compares `wire_code` against `<Type>::wire_code` across `<Type>::ALL`.
//!   Dependency: `<Type>::wire_code`.
//!   Outcome: returns `Ok(variant)` for the unique matched member.
//! - `BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or exceeds the target unit closed set's declared maximum wire code.
//!   Decision: exhausts `<Type>::ALL` without a match.
//!   Dependency: `<Type>::wire_code`.
//!   Outcome: returns `Err(CasDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`CasOperationKind::performs_irreversible_effect`):
//! - `BRANCH-OPERATION-KIND-IRREVERSIBLE`: Condition: `self` is `CommitArtifact`, `FinalizeCommit`, `CompensateCommit`, `PinProject`, `UnpinProject`, or `EnforceQuotaEviction`.
//!   Decision: exhaustive `match` classifies mutating CAS commit, saga finalization/compensation, live-project pin/unpin, and quota-eviction operations as performing durable filesystem or index effects.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-OPERATION-KIND-READ-ONLY`: Condition: `self` is `ServeHit` or `InspectCachePolicy`.
//!   Decision: exhaustive `match` classifies local hit serving (`PR-06`) and cache-policy status inspection (`PR-05`) as side-effect-free reads.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`CasFinalityMode::into_narrowing` and `CasAdmittedFinalityMode::into_finality_mode`):
//! - `BRANCH-FINALITY-NARROW-ADMITTED`: Condition: `self` is `CasFinalityMode::Compensable` or `CasFinalityMode::Resumable`.
//!   Decision: exhaustive consuming `match` maps `Compensable` to `CasAdmittedFinalityMode::Compensable` and `Resumable` to `CasAdmittedFinalityMode::Resumable` without runtime re-checking.
//!   Dependency: none.
//!   Outcome: returns `CasFinalityModeNarrowing::Admitted(CasAdmittedFinalityMode)`.
//! - `BRANCH-FINALITY-NARROW-TERMINAL`: Condition: `self` is `CasFinalityMode::Terminal`.
//!   Decision: exhaustive consuming `match` preserves the un-admitted `Terminal` value unchanged in the non-admitted arm.
//!   Dependency: none.
//!   Outcome: returns `CasFinalityModeNarrowing::Terminal(CasFinalityMode::Terminal)`.
//! - `BRANCH-ADMITTED-FINALITY-WIDEN`: Condition: `self` is `CasAdmittedFinalityMode::Compensable` or `CasAdmittedFinalityMode::Resumable`.
//!   Decision: exhaustive `match` widens the narrowed finality mode back into `CasFinalityMode`.
//!   Dependency: none.
//!   Outcome: returns `CasFinalityMode::Compensable` or `CasFinalityMode::Resumable`.
//!
//! Branches (`CasRootFormDescriptor` projections, `try_from_merkle_root_form`, and `matches_commit_artifact_forms`):
//! - `BRANCH-ROOT-FORM-PROJECTIONS`: Condition: `self` is `CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind }`.
//!   Decision: projects `codec_kind` unchanged, fixes `(CommitmentSchemeId::CtMerkle512_4kV1, MerkleObjectRole::Plaintext, PlaintextRootDisclosureMode::Public)`, and constructs `MerkleRootForm::PlaintextPublic { codec_kind }`, `MerkleOutboardForm::PlaintextPublic { codec_kind }`, and `MerkleVerifiedSliceForm::PlaintextPublic { codec_kind }` from [`protocol_products::merkle_commitment`].
//!   Dependency: none.
//!   Outcome: returns the projected commitment-scheme, role, disclosure-mode, codec, or `PlaintextPublic` product form descriptor.
//! - `BRANCH-ROOT-FORM-ADMIT-PLAINTEXT-PUBLIC`: Condition: `form` is `MerkleRootForm::PlaintextPublic { codec_kind }`.
//!   Decision: exhaustive `match` over all six `MerkleRootForm` variants admits Option C1 unkeyed `bytes64` `CT-MERKLE-512-4K-V1` public plaintext roots (`PR-04`, `PR-06`).
//!   Dependency: none.
//!   Outcome: returns `Ok(CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind })`.
//! - `BRANCH-ROOT-FORM-REFUSE-NON-PLAINTEXT-PUBLIC`: Condition: `form` is `MerkleRootForm::PlaintextKeyed { .. }`, `MerkleRootForm::PlaintextAbsent { .. }`, `MerkleRootForm::Ciphertext { .. }`, `MerkleRootForm::Sidecar { .. }`, or `MerkleRootForm::ClaimSet { .. }`.
//!   Decision: exhaustive `match` with zero wildcard arms refuses secret-keyed, absent-root, ciphertext, sidecar, and claim-set root forms in the plaintext CAS (`PR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::NonPlaintextPublicCtMerkle512RootForm { actual_form: form })`.
//! - `BRANCH-ROOT-FORM-COMMIT-SLOTS-MATCH`: Condition: `params.outboard_form` equals `MerkleOutboardForm::PlaintextPublic { codec_kind: self.codec_kind() }` and `params.verified_slice_form` equals `MerkleVerifiedSliceForm::PlaintextPublic { codec_kind: self.codec_kind() }`.
//!   Decision: exhaustive `match` across all four `MerkleOutboardForm` variants and all four `MerkleVerifiedSliceForm` variants confirms `PlaintextPublic` `CT-MERKLE-512-4K-V1` commitment alignment and identical `MerkleCodecKind`.
//!   Dependency: `CasRootFormDescriptor::codec_kind`.
//!   Outcome: returns `true`.
//! - `BRANCH-ROOT-FORM-COMMIT-SLOTS-MISMATCH`: Condition: either `params.outboard_form` or `params.verified_slice_form` is non-`PlaintextPublic` (`PlaintextKeyed`, `Ciphertext`, `Sidecar`) or carries a `MerkleCodecKind` distinct from `self.codec_kind()`.
//!   Decision: exhaustive `match` detects commitment-role, disclosure-mode, scheme, or wire-codec disagreement across the commit artifact slots.
//!   Dependency: `CasRootFormDescriptor::codec_kind`.
//!   Outcome: returns `false`.
//!
//! Branches (`CasQuotaFormDescriptor` and `CasCommitProvenanceForm` projections):
//! - `BRANCH-QUOTA-FORM-UNBOUNDED`: Condition: `self` is `CasQuotaFormDescriptor::UnboundedRetention`.
//!   Decision: exhaustive `match` projects unbounded default retention mode (`PR-05`) with absent byte ceiling.
//!   Dependency: none.
//!   Outcome: `mode()` returns `CasQuotaMode::UnboundedRetention` and `max_retained_bytes()` returns `None`.
//! - `BRANCH-QUOTA-FORM-BOUNDED`: Condition: `self` is `CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes }`.
//!   Decision: exhaustive `match` projects bounded byte-ceiling mode (`PR-05`) with its positive `CasQuotaBytes`.
//!   Dependency: none.
//!   Outcome: `mode()` returns `CasQuotaMode::BoundedBytes` and `max_retained_bytes()` returns `Some(max_retained_bytes)`.
//! - `BRANCH-PROVENANCE-UPSTREAM-INGEST`: Condition: `self` is `CasCommitProvenanceForm::PublicUpstreamIngest`.
//!   Decision: exhaustive `match` classifies upstream ingest plaintext commits as carrying zero chain `DeploymentIdFormDescriptor` and requiring zero non-re-authorizable eviction warning (`PR-05`, `PR-06`).
//!   Dependency: none.
//!   Outcome: `kind()` returns `CasCommitProvenanceKind::PublicUpstreamIngest`, `deployment_id_form()` returns `None`, and `requires_non_reauthorizable_eviction_warning()` returns `false`.
//! - `BRANCH-PROVENANCE-DECRYPTION-REAUTHORIZABLE`: Condition: `self` is `CasCommitProvenanceForm::AuthorizedCiphertextDecryption { deployment_id_form, reauthorizable_after_eviction: true }`.
//!   Decision: exhaustive `match` projects `deployment_id_form` (`DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`]) and records that retained ciphertext and active credential allow re-decryption without eviction warning.
//!   Dependency: none.
//!   Outcome: `kind()` returns `CasCommitProvenanceKind::AuthorizedCiphertextDecryption`, `deployment_id_form()` returns `Some(deployment_id_form)`, and `requires_non_reauthorizable_eviction_warning()` returns `false`.
//! - `BRANCH-PROVENANCE-DECRYPTION-EVICTION-WARNING`: Condition: `self` is `CasCommitProvenanceForm::AuthorizedCiphertextDecryption { deployment_id_form, reauthorizable_after_eviction: false }`.
//!   Decision: exhaustive `match` projects `deployment_id_form` and marks unpinned eviction as requiring a `CasEvictionWarningKind::NonReauthorizablePlaintextEvicted` warning (`PR-05`).
//!   Dependency: none.
//!   Outcome: `kind()` returns `CasCommitProvenanceKind::AuthorizedCiphertextDecryption`, `deployment_id_form()` returns `Some(deployment_id_form)`, and `requires_non_reauthorizable_eviction_warning()` returns `true`.
//!
//! Branches (`CasProjectPinId`, `CasQuotaBytes`, and `CasTarballByteLimit` constructors and accessors):
//! - `BRANCH-PROJECT-PIN-ID-REJECT-ALL-ZERO`: Condition: `params.bytes == [0_u8; BYTES64_IDENTIFIER_BYTES]`.
//!   Decision: refuses all-zero uninitialized `64`-byte project pin buffer.
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::AllZeroProjectPinId)`.
//! - `BRANCH-PROJECT-PIN-ID-TRY-NEW-VALID`: Condition: `params.bytes != [0_u8; BYTES64_IDENTIFIER_BYTES]`.
//!   Decision: admits non-zero `64`-byte live-project pin identifier (`PR-05`).
//!   Dependency: none.
//!   Outcome: returns `Ok(CasProjectPinId)` whose `as_bytes()` and `to_bytes()` expose `params.bytes`.
//! - `BRANCH-PROJECT-PIN-ID-FROM-FINGERPRINT`: Condition: `params.fingerprint` is a validated `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`].
//!   Decision: copies `*params.fingerprint.as_bytes()` directly without runtime check because `InputFingerprint` enforces non-zero `64`-byte digests by construction.
//!   Dependency: `InputFingerprint::as_bytes` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `CasProjectPinId` holding the exact `64`-byte digest.
//! - `BRANCH-QUOTA-BYTES-REJECT-ZERO`: Condition: `params.max_retained_bytes < MIN_CAS_QUOTA_BYTES` (`0_u64`).
//!   Decision: `std::num::NonZeroU64::new(params.max_retained_bytes)` returns `None`, refusing a zero-byte bounded quota ceiling.
//!   Dependency: `std::num::NonZeroU64::new`.
//!   Outcome: returns `Err(CasDeclarationError::ZeroQuotaByteCeiling)`.
//! - `BRANCH-QUOTA-BYTES-TRY-NEW-VALID`: Condition: `params.max_retained_bytes >= MIN_CAS_QUOTA_BYTES`.
//!   Decision: `std::num::NonZeroU64::new(params.max_retained_bytes)` yields `Some(non_zero)`.
//!   Dependency: `std::num::NonZeroU64::new`.
//!   Outcome: returns `Ok(CasQuotaBytes)` whose `get()` and `as_non_zero()` expose the positive quota ceiling.
//! - `BRANCH-QUOTA-BYTES-FROM-NON-ZERO`: Condition: `params.max_retained_bytes` is a `std::num::NonZeroU64`.
//!   Decision: wraps `params.max_retained_bytes` directly with zero runtime checks.
//!   Dependency: none.
//!   Outcome: returns `CasQuotaBytes` holding `params.max_retained_bytes`.
//! - `BRANCH-TARBALL-LIMIT-REJECT-ZERO`: Condition: `params.max_tarball_bytes < MIN_CAS_TARBALL_BYTE_LENGTH` (`0_u64`).
//!   Decision: refuses zero-byte maximum tarball ceiling.
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::ZeroMaxTarballByteLength)`.
//! - `BRANCH-TARBALL-LIMIT-REJECT-ABOVE-CEILING`: Condition: `params.max_tarball_bytes > MAX_CAS_TARBALL_BYTE_LENGTH` (`1_073_741_824_u64`).
//!   Decision: refuses per-tarball byte ceiling exceeding `MAX_CAS_TARBALL_BYTE_LENGTH`.
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::MaxTarballByteLengthExceedsCeiling { declared_bytes: params.max_tarball_bytes, max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH })`.
//! - `BRANCH-TARBALL-LIMIT-TRY-NEW-VALID`: Condition: `params.max_tarball_bytes` lies within `[MIN_CAS_TARBALL_BYTE_LENGTH, MAX_CAS_TARBALL_BYTE_LENGTH]`.
//!   Decision: admits bounded per-tarball byte ceiling.
//!   Dependency: none.
//!   Outcome: returns `Ok(CasTarballByteLimit)` whose `get()` returns `params.max_tarball_bytes`.
//! - `BRANCH-TARBALL-LIMIT-FROM-PRESET`: Condition: `params.preset` is any closed `CasTarballLimitPreset` variant (`StandardPackage64MiB`, `LargeSdk256MiB`, or `Maximum1GiB`).
//!   Decision: exhaustive `match` maps the preset to `67_108_864_u64`, `268_435_456_u64`, or `MAX_CAS_TARBALL_BYTE_LENGTH` with zero runtime check.
//!   Dependency: none.
//!   Outcome: returns `CasTarballByteLimit` holding the preset's byte ceiling.
//!
//! Branches (`CasInputSlotForms::validate_single_use_slot`):
//! - `BRANCH-SINGLE-USE-SLOT-NONE`: Condition: `self.single_use_ticket_form` is `None`.
//!   Decision: admits absent optional single-use ticket slot.
//!   Dependency: none.
//!   Outcome: returns `Ok(None)`.
//! - `BRANCH-SINGLE-USE-SLOT-REFUSE-SECRET`: Condition: `self.single_use_ticket_form` is `Some(form)` where `form` is `SingleUseFormDescriptor::Unscoped { .. }`, `SingleUseFormDescriptor::AssetScoped { .. }`, or `SingleUseFormDescriptor::EntitlementScoped { .. }`.
//!   Decision: exhaustive `match` over all four `SingleUseFormDescriptor` variants from [`boundary_wrappers::single_use_wrapper`] refuses `SingleUsePayloadKind::Secret` wrappers so secret material never enters the plaintext CAS (`PR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::SecretSingleUseFormForbiddenInCas { actual_form: form })`.
//! - `BRANCH-SINGLE-USE-SLOT-REFUSE-OUT-OF-BOUNDS`: Condition: `self.single_use_ticket_form` is `Some(SingleUseFormDescriptor::PublicUnscoped { declared_byte_length, .. })` with `declared_byte_length < MIN_SINGLE_USE_BYTE_LENGTH` or `declared_byte_length > MAX_SINGLE_USE_BYTE_LENGTH`.
//!   Decision: rejects public single-use descriptor whose `declared_byte_length` violates `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::SingleUseByteLengthOutOfBounds { declared_byte_length, min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH, max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH })`.
//! - `BRANCH-SINGLE-USE-SLOT-ADMIT-PUBLIC`: Condition: `self.single_use_ticket_form` is `Some(form @ SingleUseFormDescriptor::PublicUnscoped { declared_byte_length, .. })` with `declared_byte_length` in `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
//!   Decision: admits bounded non-secret `PublicUnscoped` single-use ticket form for pre-effect move recovery.
//!   Dependency: none.
//!   Outcome: returns `Ok(Some(form))`.
//!
//! Branches (`CasOutputSlotForms::from_admitted`, `CasOutputSlotForms::try_new`, and accessors):
//! - `BRANCH-OUTPUT-FORMS-FROM-ADMITTED`: Condition: `params` is any closed `CasAdmittedOutputFormsParams` variant (`Commit`, `Finalize`, `Compensate`, `ServeHit`, `PinOrUnpin`, or `EvictOrInspectPolicy`).
//!   Decision: exhaustive `match` populates the exact per-operation slot layout (`CommitArtifact`: `committed_root_form` + `cache_policy_report_form`; `FinalizeCommit`: `committed_root_form`; `CompensateCommit`: all four `None`; `ServeHit`: `served_tarball_form`; `PinProject` (`LiveProjectPinned`) / `UnpinProject` (`LiveProjectUnpin`): `pin_state_form`; `EnforceQuotaEviction` / `InspectCachePolicy`: `cache_policy_report_form`), embeds compliant policy guarantees (`ZeroSymlinks`, `IndependentFromSeedHostObligations`, `LocalRetainedZeroRemoteZeroAuth`), and builds the operation's canonical `BTreeSet<CasSlotInheritanceRule>` with zero runtime checks.
//!   Dependency: `CasPinOperationKind::into_operation_kind` and `CasPolicyOperationKind::into_operation_kind`.
//!   Outcome: returns `CasOutputSlotForms` for the arm's `CasOperationKind`.
//! - `BRANCH-OUTPUT-FORMS-TRY-NEW-SLOT-MISMATCH`: Condition: `params` violates `params.operation`'s required slot presence/absence layout, carries a `pin_state_form.pin_form` other than `LiveProjectPinned` on `PinProject` or `LiveProjectUnpin` on `UnpinProject`, or carries a non-compliant policy flag (`SymlinksPermitted`, `SharedWithCiphertextStore`, or `RequiresRemoteOrAuthorization`).
//!   Decision: rejects output-slot layout, pin-form mismatch, or policy descriptor violating `params.operation`'s contract (`PR-04`, `PR-05`, `PR-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::InvalidOutputSlotCombination { operation: params.operation })`.
//! - `BRANCH-OUTPUT-FORMS-TRY-NEW-INHERITANCE-MISMATCH`: Condition: `params` carries valid output slot descriptors for `params.operation` whose `inheritance_rules` set differs from `params.operation`'s canonical `BTreeSet<CasSlotInheritanceRule>`.
//!   Decision: refuses incomplete or extraneous output-slot inheritance declarations.
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::InvalidOutputInheritanceSet { operation: params.operation })`.
//! - `BRANCH-OUTPUT-FORMS-TRY-NEW-VALID`: Condition: `params` carries the exact output slot combination, compliant policy guarantees, and exact `BTreeSet<CasSlotInheritanceRule>` for `params.operation`.
//!   Decision: admits validated `CasOutputSlotForms`.
//!   Dependency: none.
//!   Outcome: returns `Ok(CasOutputSlotForms)` exposing all fields via accessors.
//!
//! Branches (`CasStagePlanParams::input_fingerprint`):
//! - `BRANCH-FINGERPRINT-CONTEXT-EXCEEDS-MAXIMUM`: Condition: `params.caller_context.len() > MAX_CAS_FINGERPRINT_CONTEXT_BYTES` (`32_768`).
//!   Decision: refuses oversized caller context ahead of transcript allocation or sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::FingerprintContextExceedsMaximum { actual_byte_length: params.caller_context.len(), max_byte_length: MAX_CAS_FINGERPRINT_CONTEXT_BYTES })`.
//! - `BRANCH-FINGERPRINT-INVALID-SINGLE-USE-SLOT`: Condition: `params.caller_context.len() <= MAX_CAS_FINGERPRINT_CONTEXT_BYTES` and `params.input_forms.validate_single_use_slot()` fails.
//!   Decision: refuses secret-bearing or out-of-bounds single-use ticket form ahead of sponge initialization.
//!   Dependency: `CasInputSlotForms::validate_single_use_slot`.
//!   Outcome: returns `Err(CasDeclarationError)` from `validate_single_use_slot` unchanged.
//! - `BRANCH-FINGERPRINT-SECRET-WRAPPER-ERROR`: Condition: `params.caller_context` and `params.input_forms` pass validation, canonical transcript framing succeeds, and `params.secret_key.keyed_digest(...)` returns `Err(error)` (empty or oversized `params.digest_key`).
//!   Decision: surfaces `SecretWrapperError` unchanged without exposing secret bytes.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(CasDeclarationError::SecretWrapper(error))`.
//! - `BRANCH-FINGERPRINT-SUCCESS`: Condition: `params.caller_context.len() <= MAX_CAS_FINGERPRINT_CONTEXT_BYTES`, `params.input_forms.validate_single_use_slot()` succeeds, and `params.digest_key` lies within `[1, MAX_DIGEST_KEY_BYTE_LENGTH]`.
//!   Decision: encodes the injective `CAS_FINGERPRINT_FRAME_VERSION_V1`-prefixed frame over every field of `self`, every slot of `params.input_forms`, and `u32::try_from(params.caller_context.len())` little-endian length plus `params.caller_context` via checked `checked_add` sizing (`TranscriptLengthOverflow` on arithmetic or `TryFrom` overflow), computes a `64`-byte `NIST SP 800-185` `KMAC256` digest under `CAS_DECLARATION_DIGEST_CUSTOMIZATION`, and wraps it via `InputFingerprint::try_new` (`IdempotencyPrimitive(error)` on zero-digest refusal).
//!   Dependency: `CasInputSlotForms::validate_single_use_slot`, `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], and `InputFingerprint::try_new` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(InputFingerprint)` without copying or exposing raw secret bytes.
//!
//! Branches (`CasOperationDeclaration::from_valid`, `CasOperationDeclaration::try_new`, and accessors):
//! - `BRANCH-OPERATION-DECL-FROM-VALID`: Condition: `params` is any closed `CasValidOperationDeclarationParams` variant (`ReadOnly`, `PrimaryIrreversible`, `Finalizer`, `Compensation`, or `Eviction`).
//!   Decision: exhaustive `match` maps the arm's typed operation kind, finality profile (mapping `CasCompensableRefusalProfile` onto `(can_raise_post_admission_refusal, can_refuse_after_own_effect)`), execution-scope profile, and crash-repetition behavior into `CasOperationDeclaration` with zero runtime check.
//!   Dependency: `CasReadOnlyOperationKind::into_operation_kind` and `CasPrimaryIrreversibleOperationKind::into_operation_kind`.
//!   Outcome: returns `CasOperationDeclaration`.
//! - `BRANCH-OPERATION-DECL-READ-ONLY-IRREVERSIBLE-METADATA`: Condition: `!params.operation.performs_irreversible_effect()` (`ServeHit` or `InspectCachePolicy`) and `params.performs_irreversible_effect` is `true`, `!params.admitted_finality_modes.is_empty()`, `!params.admitted_execution_scopes.is_empty()`, `params.crash_repetition != CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey`, or `params.can_refuse_after_own_effect` is `true`.
//!   Decision: refuses irreversible finality, execution-scope, crash-repetition, or post-effect-refusal metadata on read-only operations.
//!   Dependency: `CasOperationKind::performs_irreversible_effect`.
//!   Outcome: returns `Err(CasDeclarationError::ReadOnlyOperationDeclaresIrreversibleMetadata { operation: params.operation })`.
//! - `BRANCH-OPERATION-DECL-IRREVERSIBLE-MISSING-FINALITY`: Condition: `params.operation.performs_irreversible_effect()` is `true` and (`!params.performs_irreversible_effect` or `params.admitted_finality_modes.is_empty()`).
//!   Decision: refuses mutating CAS operation lacking admitted finality modes.
//!   Dependency: `CasOperationKind::performs_irreversible_effect`.
//!   Outcome: returns `Err(CasDeclarationError::IrreversibleOperationMissingFinalityModes { operation: params.operation })`.
//! - `BRANCH-OPERATION-DECL-IRREVERSIBLE-MISSING-SCOPES`: Condition: `params.operation.performs_irreversible_effect()` is `true`, `params.performs_irreversible_effect` is `true`, `!params.admitted_finality_modes.is_empty()`, and `params.admitted_execution_scopes.is_empty()`.
//!   Decision: refuses mutating CAS operation lacking admitted `ExecutionIdempotencyScopeKind` scopes.
//!   Dependency: `CasOperationKind::performs_irreversible_effect`.
//!   Outcome: returns `Err(CasDeclarationError::IrreversibleOperationMissingExecutionScopes { operation: params.operation })`.
//! - `BRANCH-OPERATION-DECL-INVALID-FINALITY-FOR-KIND`: Condition: `params.operation` is `FinalizeCommit`, `CompensateCommit`, or `EnforceQuotaEviction` and `params.admitted_finality_modes` contains `CasAdmittedFinalityMode::Compensable`.
//!   Decision: restricts saga finalizer, saga compensation, and unpinned quota eviction exclusively to `CasAdmittedFinalityMode::Resumable`.
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::InvalidOperationFinalityModes { operation: params.operation })`.
//! - `BRANCH-OPERATION-DECL-INVALID-SCOPES-FOR-KIND`: Condition: `params.operation` is `FinalizeCommit` with scopes differing from `{SagaFinalizer}`, `CompensateCommit` with scopes differing from `{SagaCompensation}`, or `CommitArtifact` / `PinProject` / `UnpinProject` / `EnforceQuotaEviction` containing `SagaFinalizer` or `SagaCompensation`.
//!   Decision: enforces disjoint saga-finalizer, saga-compensation, and primary/inner execution scopes from [`boundary_wrappers::idempotency_primitives`].
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::InvalidOperationExecutionScopes { operation: params.operation })`.
//! - `BRANCH-OPERATION-DECL-POST-EFFECT-REFUSAL-WITHOUT-COMPENSABLE`: Condition: `params.can_refuse_after_own_effect` is `true` while `!params.can_raise_post_admission_refusal` or `!params.admitted_finality_modes.contains(&CasAdmittedFinalityMode::Compensable)`.
//!   Decision: refuses post-effect refusal capability unless `can_raise_post_admission_refusal` holds and `CasAdmittedFinalityMode::Compensable` is admitted.
//!   Dependency: none.
//!   Outcome: returns `Err(CasDeclarationError::PostEffectRefusalRequiresCompensableFinality { operation: params.operation })`.
//! - `BRANCH-OPERATION-DECL-TRY-NEW-VALID`: Condition: `params` satisfies every finality, execution-scope, crash-repetition, and post-effect-refusal rule for `params.operation`.
//!   Decision: admits validated `CasOperationDeclaration`.
//!   Dependency: `CasOperationKind::performs_irreversible_effect`.
//!   Outcome: returns `Ok(CasOperationDeclaration)` exposing all fields via accessors.
//!
//! Branches (`CasMemberDeclaration::from_cohesive`, `CasMemberDeclaration::try_new`, `operation_declaration`, and accessors):
//! - `BRANCH-MEMBER-DECL-FROM-COHESIVE`: Condition: `params` is a `CasCohesiveMemberDeclarationParams`.
//!   Decision: builds non-empty `(primary, additional)` `BTreeSet`s, `CasProvenanceAcceptanceProfile` provenance and deployment-id sets, `ZeroSymlinks`, `IndependentFromSeedHostObligations`, `LocalRetainedZeroRemoteZeroAuth`, `OutputSlotCustodyMode::PublicMultiUse`, and all eight `CasOperationKind::ALL` entries from `CasCohesiveOperationTable` with zero runtime checks.
//!   Dependency: `CasOperationDeclaration::from_valid`.
//!   Outcome: returns cohesive `CasMemberDeclaration`.
//! - `BRANCH-MEMBER-DECL-EMPTY-ACCEPTED-SETS`: Condition: any of `accepted_root_forms`, `accepted_pin_forms`, `accepted_quota_modes`, `accepted_eviction_forms`, or `accepted_commit_provenance_kinds` is empty, or `accepted_commit_provenance_kinds` contains `AuthorizedCiphertextDecryption` while `accepted_deployment_id_forms` is empty.
//!   Decision: refuses incomplete member form-acceptance sets before admission.
//!   Dependency: none.
//!   Outcome: returns `Err` carrying `EmptyAcceptedRootForms`, `EmptyAcceptedPinForms`, `EmptyAcceptedQuotaModes`, `EmptyAcceptedEvictionForms`, `EmptyAcceptedCommitProvenanceKinds`, or `MissingAcceptedDeploymentIdForms`.
//! - `BRANCH-MEMBER-DECL-POLICY-INVARIANT-REFUSALS`: Condition: `params.accepted_symlink_policy != CasSymlinkPolicyForm::ZeroSymlinks`, `params.ciphertext_isolation != CasCiphertextIsolationForm::IndependentFromSeedHostObligations`, `params.hit_access_boundary != CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth`, or `params.output_slot_custody_mode != OutputSlotCustodyMode::PublicMultiUse`.
//!   Decision: enforces zero-symlink storage (`PR-04`), independent plaintext/ciphertext lifecycles preserving obligated ciphertext (`PR-05`), zero-remote/zero-authorization local hit serving (`PR-06`), and non-secret public multi-use settlement output custody.
//!   Dependency: none.
//!   Outcome: returns `Err` carrying `SymlinksNotPermittedOnCasMember`, `CiphertextStoreCouplingRefused`, `RemoteOrAuthOnCasHitRefused`, or `NonPublicOutputSlotCustodyRefused { actual_mode: params.output_slot_custody_mode }`.
//! - `BRANCH-MEMBER-DECL-MISSING-OR-MISMATCHED-OPERATION`: Condition: `params.supported_operations` omits any `CasOperationKind` in `CasOperationKind::ALL` or maps `key_operation` to an entry whose `operation()` differs from `key_operation`.
//!   Decision: enforces cohesive coverage of all eight `CasOperationKind` operations with matching keys.
//!   Dependency: `CasOperationDeclaration::operation`.
//!   Outcome: returns `Err(CasDeclarationError::MissingCohesiveOperation { missing_operation })` or `Err(CasDeclarationError::MismatchedOperationDeclarationKind { key_operation, declared_operation })`.
//! - `BRANCH-MEMBER-DECL-TRY-NEW-VALID-AND-LOOKUP`: Condition: `params` satisfies every non-empty set, policy guarantee (`PR-04`, `PR-05`, `PR-06`), public multi-use custody mode, and cohesive eight-operation coverage rule.
//!   Decision: admits `CasMemberDeclaration` and stores each validated `CasOperationDeclaration` in both the ordered `BTreeMap` and dedicated per-operation fields so `operation_declaration(&self, operation)` resolves via exhaustive eight-arm `match` with zero `Option` or `unwrap`.
//!   Dependency: `CasOperationDeclaration::operation`.
//!   Outcome: returns `Ok(CasMemberDeclaration)` exposing `operation_declaration` and all field accessors.
//!
//! Branches (`CasDeclarationError::fmt` for `std::fmt::Display` and `CasDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE`: Condition: any `CasDeclarationError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms formats a secret-free diagnostic message from numeric bounds and closed-set `.name()` spellings alone and returns `Some(inner)` on `SecretWrapper(inner)` and `IdempotencyPrimitive(inner)` and `None` on every local variant.
//!   Dependency: `CasDeclarationDomain::name`, `CasOperationKind::name`, `OutputSlotCustodyMode::name`, `MerkleRootForm`, `SingleUseFormDescriptor::fmt`, `SecretWrapperError::fmt`, and `IdempotencyPrimitiveError::fmt`.
//!   Outcome: writes a secret-free diagnostic string or returns the exact underlying `Option<&(dyn std::error::Error + 'static)>`.

mod declarations_and_error;
mod forms_and_values;
mod identifiers;
mod identifiers_slots_and_helpers;
mod interface;
mod interface_declarations;
mod interface_error;
mod interface_slots;
mod member_declaration;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_declarations;
#[cfg(any(test, feature = "test-support"))]
mod mock_slots;
mod slots_and_fingerprint;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declarations_and_error;
#[cfg(test)]
mod test_forms_and_values;
#[cfg(test)]
mod test_member_and_error;
#[cfg(test)]
mod test_slots_and_fingerprint;

pub use self::interface::{
    CAS_DECLARATION_DIGEST_CUSTOMIZATION, CAS_FINGERPRINT_FRAME_VERSION_V1,
    CasAdmittedFinalityMode, CasAdmittedFinalityModeAdmissionReturn, CasAdmittedOutputFormsParams,
    CasCachePolicyReportFormDescriptor, CasCiphertextIsolationForm,
    CasCiphertextIsolationFormAdmissionReturn, CasCohesiveMemberDeclarationParams,
    CasCohesiveOperationTable, CasCommitArtifactFormsCheckParams, CasCommitOutputFormsParams,
    CasCommitProvenanceForm, CasCommitProvenanceKind, CasCommitProvenanceKindAdmissionReturn,
    CasCompensableRefusalProfile, CasCrashRepetitionBehavior,
    CasCrashRepetitionBehaviorAdmissionReturn, CasCrossSlotRelation,
    CasCrossSlotRelationAdmissionReturn, CasDeclarationDomain, CasDeclarationDomainAdmissionReturn,
    CasDeclarationError, CasEvictionFormDescriptor, CasEvictionFormDescriptorAdmissionReturn,
    CasEvictionWarningKind, CasEvictionWarningKindAdmissionReturn, CasFinalityMode,
    CasFinalityModeAdmissionReturn, CasFinalityModeNarrowing, CasFinalizeOutputFormsParams,
    CasHitAccessBoundaryForm, CasHitAccessBoundaryFormAdmissionReturn, CasIdentifier,
    CasIdentifierAdmissionReturn, CasIndependentCiphertextGuarantee, CasInheritedProperty,
    CasInheritedPropertyAdmissionReturn, CasInnerSelectionPolicy,
    CasInnerSelectionPolicyAdmissionReturn, CasInputSlotForms, CasInputSlotName,
    CasInputSlotNameAdmissionReturn, CasLocalHitBoundaryGuarantee, CasMemberDeclaration,
    CasMemberDeclarationConstructorParams, CasMemberDeclarationTryNewReturn,
    CasNonZeroQuotaBytesParams, CasOperationDeclaration, CasOperationDeclarationConstructorParams,
    CasOperationDeclarationTryNewReturn, CasOperationKind, CasOperationKindAdmissionReturn,
    CasOutputSlotForms, CasOutputSlotFormsConstructorParams, CasOutputSlotFormsTryNewReturn,
    CasOutputSlotName, CasOutputSlotNameAdmissionReturn, CasPinFormDescriptor,
    CasPinFormDescriptorAdmissionReturn, CasPinOperationKind, CasPinOutcomeFormDescriptor,
    CasPinOutputFormsParams, CasPlanFingerprintParams, CasPlanFingerprintReturn,
    CasPolicyOperationKind, CasPolicyOutputFormsParams, CasPrimaryExecutionScopeProfile,
    CasPrimaryFinalityProfile, CasPrimaryIrreversibleOperationKind,
    CasProjectPinFromFingerprintParams, CasProjectPinId, CasProjectPinIdConstructorParams,
    CasProjectPinIdTryNewReturn, CasProvenanceAcceptanceProfile, CasPublicOutputCustodyGuarantee,
    CasQuotaBytes, CasQuotaBytesConstructorParams, CasQuotaBytesTryNewReturn,
    CasQuotaFormDescriptor, CasQuotaMode, CasQuotaModeAdmissionReturn, CasReadOnlyOperationKind,
    CasRootFormAdmissionReturn, CasRootFormDescriptor, CasServeHitOutputFormsParams,
    CasServedArtifactFormDescriptor, CasSingleUseSlotCheckReturn, CasSlotInheritanceRule,
    CasStagePlanParams, CasSymlinkPolicyForm, CasSymlinkPolicyFormAdmissionReturn,
    CasTarballByteLimit, CasTarballByteLimitConstructorParams, CasTarballByteLimitTryNewReturn,
    CasTarballLimitPreset, CasTarballLimitPresetAdmissionReturn, CasTarballLimitPresetParams,
    CasValidCompensationOperationParams, CasValidEvictionOperationParams,
    CasValidFinalizerOperationParams, CasValidOperationDeclarationParams,
    CasValidPrimaryIrreversibleParams, CasValidReadOnlyOperationParams, CasZeroSymlinkGuarantee,
    MAX_CAS_FINGERPRINT_CONTEXT_BYTES, MAX_CAS_TARBALL_BYTE_LENGTH, MIN_CAS_QUOTA_BYTES,
    MIN_CAS_TARBALL_BYTE_LENGTH,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CasCachePolicyReportFormDescriptorOverrides, CasCommitArtifactFormsCheckParamsOverrides,
    CasInputSlotFormsOverrides, CasNonZeroQuotaBytesParamsOverrides,
    CasPinOutcomeFormDescriptorOverrides, CasProjectPinFromFingerprintParamsOverrides,
    CasProjectPinIdConstructorParamsOverrides, CasQuotaBytesConstructorParamsOverrides,
    CasServedArtifactFormDescriptorOverrides, CasSlotInheritanceRuleOverrides,
    CasTarballByteLimitConstructorParamsOverrides, CasTarballLimitPresetParamsOverrides,
    build_cas_cache_policy_report_form_descriptor, build_cas_commit_artifact_forms_check_params,
    build_cas_input_slot_forms, build_cas_non_zero_quota_bytes_params,
    build_cas_pin_outcome_form_descriptor, build_cas_project_pin_from_fingerprint_params,
    build_cas_project_pin_id, build_cas_project_pin_id_constructor_params, build_cas_quota_bytes,
    build_cas_quota_bytes_constructor_params, build_cas_served_artifact_form_descriptor,
    build_cas_slot_inheritance_rule, build_cas_tarball_byte_limit,
    build_cas_tarball_byte_limit_constructor_params, build_cas_tarball_limit_preset_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_declarations::{
    CasCohesiveMemberDeclarationParamsOverrides, CasCohesiveOperationTableOverrides,
    CasMemberDeclarationConstructorParamsOverrides,
    CasOperationDeclarationConstructorParamsOverrides,
    CasValidCompensationOperationParamsOverrides, CasValidEvictionOperationParamsOverrides,
    CasValidFinalizerOperationParamsOverrides, CasValidPrimaryIrreversibleParamsOverrides,
    CasValidReadOnlyOperationParamsOverrides, build_cas_cohesive_member_declaration_params,
    build_cas_cohesive_operation_table, build_cas_member_declaration,
    build_cas_member_declaration_constructor_params, build_cas_operation_declaration,
    build_cas_operation_declaration_constructor_params,
    build_cas_valid_compensation_operation_params, build_cas_valid_eviction_operation_params,
    build_cas_valid_finalizer_operation_params, build_cas_valid_primary_irreversible_params,
    build_cas_valid_read_only_operation_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_slots::{
    CasCommitOutputFormsParamsOverrides, CasFinalizeOutputFormsParamsOverrides,
    CasOutputSlotFormsConstructorParamsOverrides, CasPinOutputFormsParamsOverrides,
    CasPlanFingerprintParamsOverrides, CasPolicyOutputFormsParamsOverrides,
    CasServeHitOutputFormsParamsOverrides, CasStagePlanParamsOverrides,
    build_cas_commit_output_forms_params, build_cas_finalize_output_forms_params,
    build_cas_output_slot_forms, build_cas_output_slot_forms_constructor_params,
    build_cas_pin_output_forms_params, build_cas_plan_fingerprint_params,
    build_cas_policy_output_forms_params, build_cas_serve_hit_output_forms_params,
    build_cas_stage_plan_params,
};
