//! Pre-parse JSON plan-document size-ceiling enforcement, additive schema-version admission narrowing untrusted JSON values on entry, and total identifier spelling admission across all upstream family ports.
//!
//! Dependencies:
//! - [`crate::error`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::piece_geometry`]
//! - [`protocol_products::merkle_commitment`]
//! - [`protocol_products::key_commitment`]
//! - [`protocol_products::swarm_locators`]
//! - [`protocol_products::credential_forms`]
//! - [`protocol_products::capsule_and_key_forms`]
//! - [`protocol_products::envelope_and_pop_forms`]
//! - [`protocol_products::delivery_statements`]
//! - [`protocol_products::intent_and_voucher_forms`]
//! - [`protocol_products::compatibility_suite`]
//! - [`artifact_verifier_port::declaration`]
//! - [`at_rest_cipher_port::declaration`]
//! - [`cas_port::declaration`]
//! - [`chain_forms_port::declaration`]
//! - [`chain_port::ledger_views`]
//! - [`chain_port::declaration`]
//! - [`cipher_port::declaration`]
//! - [`claim_stage_port::declaration`]
//! - [`claim_verifier_port::declaration`]
//! - [`clock_port::declaration`]
//! - [`consumption_stage_port::declaration`]
//! - [`credential_store_port::declaration`]
//! - [`custody_port::declaration`]
//! - [`delivery_stage_port::declaration`]
//! - [`discovery_port::declaration`]
//! - [`entropy_port::declaration`]
//! - [`envelope_port::declaration`]
//! - [`filesystem_port::declaration`]
//! - [`firewall_port::declaration`]
//! - [`first_finder_stage_port::declaration`]
//! - [`hashing_port::declaration`]
//! - [`idempotency_store_port::declaration`]
//! - [`identity_port::declaration`]
//! - [`identity_stage_port::declaration`]
//! - [`ingest_port::declaration`]
//! - [`install_stage_port::declaration`]
//! - [`ipc_port::declaration`]
//! - [`kdf_port::declaration`]
//! - [`kem_port::declaration`]
//! - [`lifecycle_port::declaration`]
//! - [`operator_escalation_port::declaration`]
//! - [`package_host_port::declaration`]
//! - [`pairing_stage_port::declaration`]
//! - [`payment_port::declaration`]
//! - [`platform_paths_port::declaration`]
//! - [`proof_port::declaration`]
//! - [`publish_stage_port::declaration`]
//! - [`publisher_proof_port::declaration`]
//! - [`redirect_port::declaration`]
//! - [`resolution_stage_port::declaration`]
//! - [`seed_host_port::declaration`]
//! - [`sidecar_stage_port::derivation_context`]
//! - [`sidecar_stage_port::declaration`]
//! - [`signature_port::declaration`]
//! - [`storage_port::declaration`]
//! - [`submission_port::declaration`]
//! - [`transport_port::declaration`]
//! - [`wallet_port::declaration`]
//!
//! This orchestrator intake folder sits directly above [`crate::error`] with zero `canonical-codec`, concrete-only algebraic-capability, concrete, or adapter dependencies, and owns pre-fold JSON plan-document byte-ceiling enforcement, duplicate-key rejection, additive schema-version admission narrowing untrusted `serde_json::Value` on entry, optional release compatibility-suite boundary binding over [`protocol_products::compatibility_suite`], and total member-spelling admission across all `46` upstream family ports returning `ConfigurationRefusal` from [`crate::error`].
//! Every refusal path constructs `ConfigurationRefusal` exclusively through the infallible total constructor `ConfigurationRefusal::from_intake(ValidatedIntakeConfigurationRefusalParams { detail })` over `ValidatedIntakeConfigurationRefusalDetail`, lifting `DocumentByteCeilingExceedance` returned by `AdmittedDocumentByteLength::try_new` directly into `ValidatedIntakeConfigurationRefusalDetail::DocumentByteCeilingExceeded` with zero panics, zero `unwrap`/`expect`, and zero synthetic fallback errors.
//! Raw `serde_json::Value` values never escape this folder: every admitted stage parameter map and optional per-stage operational settings section is narrowed on entry into bounded closed types so downstream declaration-graph, fold, and composition-root callers consume strictly typed values.
//!
//! Architectural surface and owned types (with zero production `Default` implementations, checked integer arithmetic on every production count or byte-length calculation, and `BTreeSet`/`BTreeMap` for all unordered closed-set collections):
//! - Declared pre-parse, identifier, graph, and narrowing bounds (preventing unbounded `serde_json` allocation, stack overflow from deep JSON nesting, and quadratic graph blowup on untrusted intake):
//!   - `MIN_PLAN_DOCUMENT_BYTE_CEILING: usize = 64` (refuses degenerate ceilings smaller than a minimal valid `v1` JSON plan document envelope), `DEFAULT_MAX_PLAN_DOCUMENT_BYTES: usize = 262_144` (`256 KiB`, standard pre-parse ceiling enclosing full multi-stage daemon and installer plans across all `46` upstream family ports), and `MAX_PLAN_DOCUMENT_BYTE_CEILING: usize = 1_048_576` (`1 MiB`, hard upper bound so caller configuration never disables bounded pre-parse intake).
//!   - `MAX_PLAN_NAME_BYTE_LENGTH: usize = 128` (bounds canonical lowercase plan identifiers in parity with `MAX_STAGE_ID_BYTE_LENGTH` from [`crate::error`]).
//!   - `MAX_PLAN_STAGES: usize = 128` (bounds stage count per plan document while accommodating full multi-stage workflows across all `46` families) and `MAX_PLAN_EDGES: usize = 512` (bounds directed product-flow edges per plan document).
//!   - `MAX_STAGE_PARAMETER_ENTRIES: usize = 64` (bounds narrowed parameter keys per stage), `MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH: usize = 128` (bounds canonical snake-case parameter keys), `MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH: usize = 256` (bounds bounded scalar text values), and `MAX_STAGE_PARAMETER_LIST_ITEMS: usize = 64` (bounds scalar parameter arrays).
//!   - `MAX_MEMBER_SETTINGS_SECTIONS: usize = 128` (matches `MAX_PLAN_STAGES`, bounding per-stage narrowed operational settings sections handed to composition-root member settings admission), `MAX_MEMBER_SETTINGS_ENTRY_COUNT: usize = 64` (bounds keys per narrowed settings object), and `MAX_MEMBER_SETTINGS_NESTING_DEPTH: usize = 4` (caps recursive object narrowing depth so deeply nested JSON documents cannot exhaust stack space).
//! - Secret-free typed primitive constructor error `PlanIntakePrimitiveError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, omitting `Default`) covering caller-supplied intake primitive bounds outside plan-document `ConfigurationRefusal`s:
//!   - `ByteCeilingBelowMinimum { actual_byte_ceiling: usize, min_byte_ceiling: usize }`, `ByteCeilingExceedsMaximum { actual_byte_ceiling: usize, max_byte_ceiling: usize }`, `EmptyPlanName`, `PlanNameExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `InvalidPlanNameByte { byte_index: usize, byte: u8 }`, `EmptyParameterKey`, `ParameterKeyExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `InvalidParameterKeyByte { byte_index: usize, byte: u8 }`, `PlanTextExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, and `InvalidPlanTextControlByte { byte_index: usize, byte: u8 }`.
//! - Closed-set identifiers and validated intake primitives (omitting `Default`):
//!   - `PlanDocumentVersion` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ALL: [Self; 1] = [Self::V1]`; `V1` canonical spelling `"v1"`): additive plan-document schema version identifier exposing `const fn name(self) -> &'static str` and boundary spelling admission `PlanDocumentVersion::try_from_name(name: &str) -> PlanDocumentVersionAdmissionReturn` (`Result<PlanDocumentVersion, ConfigurationRefusal>`), refusing any unrecognized spelling infallibly via `ConfigurationRefusal::from_intake` (`UnsupportedSchemaVersion { declared_version_byte_length: name.len() }`).
//!   - `PlanDocumentByteCeilingPreset` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ALL: [Self; 3] = [Self::Minimum, Self::Standard, Self::Maximum]`; spellings `"minimum"`, `"standard"`, `"maximum"`): closed-set ceiling preset exposing `const fn name(self) -> &'static str` and `const fn byte_ceiling(self) -> usize` (`MIN_PLAN_DOCUMENT_BYTE_CEILING`, `DEFAULT_MAX_PLAN_DOCUMENT_BYTES`, `MAX_PLAN_DOCUMENT_BYTE_CEILING`).
//!   - `PlanDocumentByteCeiling` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): private `std::num::NonZeroUsize` bounded to `MIN_PLAN_DOCUMENT_BYTE_CEILING..=MAX_PLAN_DOCUMENT_BYTE_CEILING`, constructed via `PlanDocumentByteCeiling::try_new(params: PlanDocumentByteCeilingParams) -> PlanDocumentByteCeilingReturn` (`PlanDocumentByteCeilingParams { pub max_bytes: usize }`, `Result<PlanDocumentByteCeiling, PlanIntakePrimitiveError>`) or infallible `const fn PlanDocumentByteCeiling::from_preset(params: PlanDocumentByteCeilingPresetParams) -> Self` (`PlanDocumentByteCeilingPresetParams { pub preset: PlanDocumentByteCeilingPreset }`, exhaustive match with zero runtime checks or defaults), exposing `const fn as_non_zero(self) -> std::num::NonZeroUsize` and `const fn as_usize(self) -> usize`.
//!   - `PlanName` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`): private non-empty bounded `String` (`1..=MAX_PLAN_NAME_BYTE_LENGTH`, leading byte in `b'a'..=b'z'`, remaining bytes in `b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'`), constructed via `PlanName::try_new(params: PlanNameConstructorParams) -> PlanNameReturn` (`PlanNameConstructorParams { pub raw: String }`, `Result<PlanName, PlanIntakePrimitiveError>`), exposing `as_str(&self) -> &str`.
//!   - `StageParameterKey` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`): private non-empty bounded `String` (`1..=MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH`, leading byte in `b'a'..=b'z'`, remaining bytes in `b'a'..=b'z' | b'0'..=b'9' | b'_'`), constructed via `StageParameterKey::try_new(params: StageParameterKeyConstructorParams) -> StageParameterKeyReturn` (`StageParameterKeyConstructorParams { pub raw: String }`, `Result<StageParameterKey, PlanIntakePrimitiveError>`), exposing `as_str(&self) -> &str`.
//!   - `BoundedPlanText` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`): private bounded UTF-8 `String` (`0..=MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH`, forbidding ASCII control bytes `< 0x20` and `0x7F`), constructed via `BoundedPlanText::try_new(params: BoundedPlanTextConstructorParams) -> BoundedPlanTextReturn` (`BoundedPlanTextConstructorParams { pub raw: String }`, `Result<BoundedPlanText, PlanIntakePrimitiveError>`), exposing `as_str(&self) -> &str`.
//! - Total closed `46`-family member-selection union `AdmittedMemberSelection` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`, variants declared in strictly ascending `OrchestratorFamilyIdentifier::ALL` order):
//!   - Carries the owning upstream family port's closed member identifier across all `46` families:
//!     - `ArtifactVerifier(ArtifactVerifierIdentifier)`, `AtRestCipher(AtRestCipherIdentifier)`, `Cas(CasIdentifier)`, `Chain(ChainIdentifier)` (from [`chain_port::ledger_views`], reused by [`chain_port::declaration`]), `ChainForms(ChainFormsIdentifier)`, `Cipher(CipherIdentifier)`, `ClaimStage(ClaimStageIdentifier)`, `ClaimVerifier(ClaimVerifierIdentifier)`, `Clock(ClockIdentifier)`, `ConsumptionStage(ConsumptionStageIdentifier)`, `CredentialStore(CredentialStoreIdentifier)`, `Custody(CustodyIdentifier)`, `DeliveryStage(DeliveryStageIdentifier)`, `Discovery(DiscoveryIdentifier)`, `Entropy(EntropyIdentifier)`, `Envelope(EnvelopeIdentifier)`.
//!     - `Filesystem(FilesystemIdentifier)`, `Firewall(FirewallIdentifier)`, `FirstFinderStage(FirstFinderStageIdentifier)`, `Hashing(HashingIdentifier)`, `IdempotencyStore(IdempotencyStoreIdentifier)`, `Identity(IdentityIdentifier)`, `IdentityStage(IdentityStageIdentifier)`, `Ingest(IngestIdentifier)`, `InstallStage(InstallStageIdentifier)`, `Ipc(IpcIdentifier)`, `Kdf(KdfIdentifier)`, `Kem(KemIdentifier)`, `Lifecycle(LifecycleIdentifier)`, `OperatorEscalation(OperatorEscalationIdentifier)`, `PackageHost(PackageHostIdentifier)`, `PairingStage(PairingStageIdentifier)`.
//!     - `Payment(PaymentIdentifier)`, `PlatformPaths(PlatformPathsIdentifier)`, `Proof(DeliveryProofIdentifier)` (from [`proof_port::declaration`]), `PublishStage(PublishStageIdentifier)`, `PublisherProof(PublisherProofIdentifier)`, `Redirect(RedirectIdentifier)`, `ResolutionStage(ResolutionStageIdentifier)`, `SeedHost(SeedHostIdentifier)`, `SidecarStage(SidecarStageIdentifier)`, `Signature(SignatureIdentifier)`, `Storage(StorageIdentifier)`, `Submission(SubmissionIdentifier)`, `Transport(TransportIdentifier)`, and `Wallet(WalletIdentifier)`.
//!   - Exposes `const fn family(self) -> OrchestratorFamilyIdentifier`, `fn member_name(self) -> &'static str` (delegating to each inner identifier's `name`), and boundary spelling admission `AdmittedMemberSelection::try_from_family_and_name(params: MemberSpellingAdmissionParams<'_>) -> MemberSpellingAdmissionReturn` (`MemberSpellingAdmissionParams<'a> { pub stage_id: StageId, pub family: OrchestratorFamilyIdentifier, pub member_spelling: &'a str }`, `Result<AdmittedMemberSelection, ConfigurationRefusal>`), dispatching via exhaustive `46`-arm `match` onto each owning identifier's spelling admission (`try_from_name` on `43` families, `from_name` on `ClockIdentifier` and `RedirectIdentifier`, and `CredentialStoreIdentifier::ALL` `name()` scan on `CredentialStoreIdentifier`) and lifting any unrecognized spelling infallibly into `ConfigurationRefusal::from_intake` (`UnknownMember { stage_id, family, spelling_byte_length }`).
//! - Narrowed compatibility-suite, parameter, stage, edge, settings, and admitted-plan value types (each deriving `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`, holding zero `serde_json::Value`):
//!   - `PlanCompatibilityReleaseBinding` (`Copy`; `DualStagePurePostQuantumLattice`, `DualStageHybridDualCombiner { hash_to_scalar: SuiteHashToScalarIdentifier, target_group_encoding: SuiteTargetGroupEncodingIdentifier }`, `DualStageClassicalPairingLaunch { hash_to_scalar: SuiteHashToScalarIdentifier, target_group_encoding: SuiteTargetGroupEncodingIdentifier }`, `PostQuantumOnlyPurePostQuantumLattice`, `PostQuantumOnlyHybridDualCombiner { hash_to_scalar: SuiteHashToScalarIdentifier, target_group_encoding: SuiteTargetGroupEncodingIdentifier }` from [`protocol_products::compatibility_suite`]):
//!     exposes `const fn release_set_form(self) -> ReleaseCompatibilitySetFormDescriptor`, `const fn statement_form(self) -> CompatibilityStatementFormDescriptor`, `const fn hash_to_scalar(self) -> Option<SuiteHashToScalarIdentifier>`, and `const fn target_group_encoding(self) -> Option<SuiteTargetGroupEncodingIdentifier>`.
//!   - `AdmittedPlanCompatibilityBinding` (`Copy`; `{ pub release_binding: PlanCompatibilityReleaseBinding, pub chain_forms: SuiteChainFormsIdentifier, pub kem: SuiteKemConstructionIdentifier, pub envelope: SuiteEnvelopeConstructionIdentifier, pub proof: SuiteProofConstructionIdentifier, pub payload_cipher: SuitePayloadCipherIdentifier, pub kdf: SuiteKdfIdentifier, pub canonical_codec: SuiteCanonicalCodecIdentifier }`) narrows optional root `"compatibility_suite"` bindings under `IC-09`, making `PostQuantumOnly` classical pairing plans, pairing collaborators on `PurePostQuantumLattice` plans, and omitted pairing collaborators on `HybridDualCombiner`/`ClassicalPairingLaunch` plans unrepresentable.
//!   - `NarrowedPlanScalar` (`Bool(bool)`, `UnsignedInt(u64)`, `SignedInt(i64)`, `Text(BoundedPlanText)`; non-negative JSON integers narrow deterministically via `as_u64()` to `UnsignedInt(u64)` and negative integers narrow via `as_i64()` to `SignedInt(i64)`) and `NarrowedPlanValue` (`Scalar(NarrowedPlanScalar)`, `ScalarList(Vec<NarrowedPlanScalar>)` where `Vec` preserves declared list order and allows repeated scalars).
//!   - Named collection aliases `StageParameterMap = BTreeMap<StageParameterKey, NarrowedPlanValue>`, `StageSettingsMap = BTreeMap<StageParameterKey, NarrowedSettingsValue>`, `AdmittedStageMap = BTreeMap<StageId, AdmittedPlanStage>`, `AdmittedEdgeSet = BTreeSet<AdmittedPlanEdge>`, and `MemberSettingsMap = BTreeMap<StageId, StageSettingsMap>` (eliminating nested generics in signatures), plus `NarrowedSettingsValue` (`Scalar(NarrowedPlanScalar)`, `ScalarList(Vec<NarrowedPlanScalar>)`, `Object(StageSettingsMap)` bounded to `MAX_MEMBER_SETTINGS_NESTING_DEPTH` and `MAX_MEMBER_SETTINGS_ENTRY_COUNT`).
//!   - `AdmittedPlanStage` (`{ pub stage_id: StageId, pub selection: AdmittedMemberSelection, pub parameters: StageParameterMap }`) and `AdmittedPlanEdge` (`{ pub from_stage: StageId, pub from_output_slot: SlotName, pub to_stage: StageId, pub to_input_slot: SlotName }`).
//!   - `AdmittedPlanDocument` (private validated fields `admitted_byte_length: AdmittedDocumentByteLength`, `schema_version: PlanDocumentVersion`, `plan_name: PlanName`, `compatibility_suite: Option<AdmittedPlanCompatibilityBinding>`, `stages: AdmittedStageMap`, `edges: AdmittedEdgeSet`, `member_settings: MemberSettingsMap`):
//!     exposes copy and shared-reference accessors `admitted_byte_length`, `schema_version`, `plan_name`, `compatibility_suite`, `stages(&self) -> &AdmittedStageMap`, `stage(&self, stage_id: &StageId) -> Option<&AdmittedPlanStage>`, `edges(&self) -> &AdmittedEdgeSet`, `member_settings(&self) -> &MemberSettingsMap`, and `member_settings_for_stage(&self, stage_id: &StageId) -> Option<&StageSettingsMap>`.
//! - Primary standalone four-slot entrypoint `admit_plan_document` (`AdmitPlanDocumentFn = fn(&AdmitPlanDocumentDeps, AdmitPlanDocumentParams, AdmitPlanDocumentPayload<'_>) -> AdmitPlanDocumentReturn`, `AdmitPlanDocumentReturn = Result<AdmittedPlanDocument, ConfigurationRefusal>`):
//!   - `AdmitPlanDocumentDeps {}` (fieldless struct supplying the `deps` slot with zero process-boundary collaborators).
//!   - `AdmitPlanDocumentParams { pub byte_ceiling: PlanDocumentByteCeiling, pub admitted_versions: BTreeSet<PlanDocumentVersion> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`).
//!   - `AdmitPlanDocumentPayload<'a> { pub raw_document_bytes: &'a [u8] }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, omitting `Default`).
//!   - Emits secret-free `tracing` spans and structured events recording admitted byte length, schema version spelling, stage/edge counts, reached-bound refusals naming the governing `byte_ceiling` setting, or typed refusal section/family/recovery-action identifiers without ever logging raw JSON document bytes, parameter values, or unvalidated untrusted spellings; `#[cfg(test)]` instrumentation assertions capture and verify all spans and events exclusively through `telemetry_capture::capture` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, or local capture harness).
//! - `#[cfg(any(test, feature = "test-support"))]` builders, standalone function mock, `46`-family enumerator, deterministic canonical JSON serializer, shrinking malformed-intake generators, and coverage-guided fuzz target (`XA-01`):
//!   - `Option`-override builders for every owned struct and parameter struct (`PlanDocumentByteCeilingPresetParams`, `PlanDocumentByteCeilingParams`, `PlanDocumentByteCeiling`, `PlanNameConstructorParams`, `PlanName`, `StageParameterKeyConstructorParams`, `StageParameterKey`, `BoundedPlanTextConstructorParams`, `BoundedPlanText`, `MemberSpellingAdmissionParams`, `AdmittedPlanCompatibilityBinding`, `AdmittedPlanStage`, `AdmittedPlanEdge`, `AdmittedPlanDocument`, `AdmitPlanDocumentDeps`, `AdmitPlanDocumentParams`, `AdmitPlanDocumentPayload`), taking borrowed fields (`member_spelling: &'a str` on `MemberSpellingAdmissionParams<'a>` and `raw_document_bytes: &'a [u8]` on `AdmitPlanDocumentPayload<'a>`) as leading builder parameters ahead of overrides, plus standalone function mock `mock_admit_plan_document` matching `AdmitPlanDocumentFn` with zero extra parameters and total enumerator `all_46_family_member_selections`.
//!   - Deterministic test JSON encoder `render_admitted_plan_document_json_for_test` and `proptest`-backed shrinking malformed-intake fixtures and generators (`MalformedPlanDocumentInput`, `persisted_plan_intake_regression_inputs`, `malformed_plan_document_input_strategy`, and `generate_malformed_plan_document_inputs`) exercising oversized byte slices, invalid UTF-8/JSON syntax, duplicate JSON object keys (including Unicode-escaped duplicates), missing/malformed/unsupported `schema_version`, unknown fields, empty/over-ceiling `stages`, duplicate `stage_id`s, unknown `family` and `member` spellings across all `46` families, malformed `parameters`, malformed/duplicate-target `edges`, invalid `compatibility_suite` bindings, and malformed/over-deep `member_settings`.
//!   - Coverage-guided fuzz target `packages/plan-orchestrator/fuzz/fuzz_targets/plan_intake.rs` (`packages/plan-orchestrator/fuzz/Cargo.toml`) seeded from `generate_malformed_plan_document_inputs` with reduced failing inputs persisted as unit-test regression fixtures.
//!
//! Requirements:
//! - `XA-01`
//! - `IC-05`
//! - `IC-09`
//!
//! Branches (`PlanDocumentVersion`, `PlanDocumentByteCeilingPreset`, `AdmittedMemberSelection`, and `PlanCompatibilityReleaseBinding` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `PlanDocumentVersion::ALL` and `PlanDocumentByteCeilingPreset::ALL` are inspected across adjacent pairs and `BTreeSet` insertion, `AdmittedMemberSelection` variants are compared across all `46` families in `OrchestratorFamilyIdentifier::ALL` order and across inner member variants, and `PlanCompatibilityReleaseBinding` variants are compared across declared variants and pairing-collaborator fields. Decision: derived `Ord` ranks `PlanDocumentVersion` and `PlanDocumentByteCeilingPreset` in strictly ascending `ALL` order, ranks `AdmittedMemberSelection` by family variant in ascending `OrchestratorFamilyIdentifier::ALL` order then inner member identifier order, and ranks `PlanCompatibilityReleaseBinding` by declared variant order then `hash_to_scalar` and `target_group_encoding`. Dependency: `Ord::cmp`. Outcome: `ALL`, `OrchestratorFamilyIdentifier::ALL`, and `BTreeSet` iteration orders agree identically.
//!
//! Branches (`PlanDocumentVersion::name` and `PlanDocumentVersion::try_from_name`):
//! - `BRANCH-DOC-VERSION-SPELLING`: Condition: `self` is any closed `PlanDocumentVersion` variant (`PlanDocumentVersion::V1`). Decision: exhaustive `match` maps `PlanDocumentVersion::V1` to `"v1"`. Dependency: none. Outcome: returns `"v1"`.
//! - `BRANCH-DOC-VERSION-ADMITTED`: Condition: `name` equals the canonical spelling of an admitted `PlanDocumentVersion` variant (`"v1"`). Decision: matches `name` to `PlanDocumentVersion::V1`. Dependency: none. Outcome: returns `Ok(PlanDocumentVersion::V1)`.
//! - `BRANCH-DOC-VERSION-UNSUPPORTED`: Condition: `name` matches no declared `PlanDocumentVersion` spelling (including empty `""`, non-canonical casing, surrounding whitespace, or unknown future version strings). Decision: refuses unrecognized schema version fail-closed without echoing untrusted text via infallible `ConfigurationRefusal::from_intake`. Dependency: `ConfigurationRefusal::from_intake`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::UnsupportedSchemaVersion { declared_version_byte_length: name.len() }`.
//!
//! Branches (`PlanDocumentByteCeilingPreset::name` and `PlanDocumentByteCeilingPreset::byte_ceiling`):
//! - `BRANCH-BYTE-CEILING-PRESET-PROJECTIONS`: Condition: `self` is any closed `PlanDocumentByteCeilingPreset` variant (`Minimum`, `Standard`, or `Maximum`). Decision: exhaustive `match` maps each preset to its distinct canonical spelling (`"minimum"`, `"standard"`, `"maximum"`) and declared byte ceiling (`MIN_PLAN_DOCUMENT_BYTE_CEILING`, `DEFAULT_MAX_PLAN_DOCUMENT_BYTES`, `MAX_PLAN_DOCUMENT_BYTE_CEILING`). Dependency: none. Outcome: returns the variant's `&'static str` spelling or `usize` ceiling.
//!
//! Branches (`PlanDocumentByteCeiling::try_new`, `PlanDocumentByteCeiling::from_preset`, `as_non_zero`, and `as_usize`):
//! - `BRANCH-BYTE-CEILING-BELOW-MIN`: Condition: `params.max_bytes < MIN_PLAN_DOCUMENT_BYTE_CEILING` (`64`). Decision: rejects degenerate byte ceiling below minimum valid `v1` envelope size. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::ByteCeilingBelowMinimum { actual_byte_ceiling: params.max_bytes, min_byte_ceiling: MIN_PLAN_DOCUMENT_BYTE_CEILING })`.
//! - `BRANCH-BYTE-CEILING-EXCEEDS-MAX`: Condition: `params.max_bytes > MAX_PLAN_DOCUMENT_BYTE_CEILING` (`1_048_576`). Decision: rejects byte ceiling exceeding the hard `1 MiB` pre-parse intake limit. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::ByteCeilingExceedsMaximum { actual_byte_ceiling: params.max_bytes, max_byte_ceiling: MAX_PLAN_DOCUMENT_BYTE_CEILING })`.
//! - `BRANCH-BYTE-CEILING-VALID`: Condition: `params.max_bytes` lies in `MIN_PLAN_DOCUMENT_BYTE_CEILING..=MAX_PLAN_DOCUMENT_BYTE_CEILING`. Decision: converts `params.max_bytes` via checked `std::num::NonZeroUsize::new` into private `PlanDocumentByteCeiling` storage. Dependency: `std::num::NonZeroUsize::new`. Outcome: returns `Ok(PlanDocumentByteCeiling)`.
//! - `BRANCH-BYTE-CEILING-PRESET-AND-ACCESSORS`: Condition: `PlanDocumentByteCeiling::from_preset(params)` is called with any `PlanDocumentByteCeilingPreset` variant or an existing `PlanDocumentByteCeiling` is inspected via `as_non_zero` or `as_usize`. Decision: exhaustive `match` maps `params.preset` directly to its compile-time positive `NonZeroUsize` constant (`64`, `262_144`, or `1_048_576`) with zero runtime checks, and accessors expose the stored `NonZeroUsize` and `usize` values directly. Dependency: `std::num::NonZeroUsize::get`. Outcome: returns `PlanDocumentByteCeiling`, `std::num::NonZeroUsize`, or `usize`.
//!
//! Branches (`PlanName::try_new`, `as_str`, and `Display::fmt`):
//! - `BRANCH-PLAN-NAME-EMPTY`: Condition: `params.raw.is_empty()`. Decision: rejects empty plan identifier before byte scan. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::EmptyPlanName)`.
//! - `BRANCH-PLAN-NAME-EXCEEDS-MAX`: Condition: `params.raw.len() > MAX_PLAN_NAME_BYTE_LENGTH` (`128`). Decision: rejects oversized plan identifier exceeding `MAX_PLAN_NAME_BYTE_LENGTH`. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::PlanNameExceedsMaximum { actual_byte_length: params.raw.len(), max_byte_length: MAX_PLAN_NAME_BYTE_LENGTH })`.
//! - `BRANCH-PLAN-NAME-INVALID-LEADING-BYTE`: Condition: `params.raw.len()` lies in `1..=MAX_PLAN_NAME_BYTE_LENGTH` and byte `0` lies outside `b'a'..=b'z'`. Decision: rejects leading byte outside lowercase ASCII letters. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::InvalidPlanNameByte { byte_index: 0, byte })`.
//! - `BRANCH-PLAN-NAME-INVALID-SUBSEQUENT-BYTE`: Condition: leading byte is in `b'a'..=b'z'` and a byte at index `byte_index >= 1` lies outside `b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'`. Decision: rejects lowest offending byte index. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::InvalidPlanNameByte { byte_index, byte })`.
//! - `BRANCH-PLAN-NAME-VALID-AND-ACCESSORS`: Condition: `params.raw` satisfies length and byte rules, or a validated `PlanName` is read via `as_str` or formatted via `std::fmt::Display`. Decision: stores validated string privately and returns or writes `&str`. Dependency: `std::fmt::Formatter::write_str`. Outcome: returns `Ok(PlanName)`, `&str`, or `std::fmt::Result`.
//!
//! Branches (`StageParameterKey::try_new`, `as_str`, and `Display::fmt`):
//! - `BRANCH-PARAM-KEY-EMPTY`: Condition: `params.raw.is_empty()`. Decision: rejects empty parameter key before byte scan. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::EmptyParameterKey)`.
//! - `BRANCH-PARAM-KEY-EXCEEDS-MAX`: Condition: `params.raw.len() > MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH` (`128`). Decision: rejects oversized parameter key exceeding `MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH`. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::ParameterKeyExceedsMaximum { actual_byte_length: params.raw.len(), max_byte_length: MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH })`.
//! - `BRANCH-PARAM-KEY-INVALID-LEADING-BYTE`: Condition: `params.raw.len()` lies in `1..=MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH` and byte `0` lies outside `b'a'..=b'z'`. Decision: rejects leading byte outside lowercase ASCII letters. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::InvalidParameterKeyByte { byte_index: 0, byte })`.
//! - `BRANCH-PARAM-KEY-INVALID-SUBSEQUENT-BYTE`: Condition: leading byte is in `b'a'..=b'z'` and a byte at index `byte_index >= 1` lies outside `b'a'..=b'z' | b'0'..=b'9' | b'_'`. Decision: rejects lowest offending byte index. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::InvalidParameterKeyByte { byte_index, byte })`.
//! - `BRANCH-PARAM-KEY-VALID-AND-ACCESSORS`: Condition: `params.raw` satisfies canonical snake-case bounds, or a validated `StageParameterKey` is read via `as_str` or formatted via `std::fmt::Display`. Decision: stores validated key privately and returns or writes `&str`. Dependency: `std::fmt::Formatter::write_str`. Outcome: returns `Ok(StageParameterKey)`, `&str`, or `std::fmt::Result`.
//!
//! Branches (`BoundedPlanText::try_new`, `as_str`, and `Display::fmt`):
//! - `BRANCH-PLAN-TEXT-EXCEEDS-MAX`: Condition: `params.raw.len() > MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH` (`256`). Decision: rejects text exceeding `MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH`. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::PlanTextExceedsMaximum { actual_byte_length: params.raw.len(), max_byte_length: MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH })`.
//! - `BRANCH-PLAN-TEXT-CONTROL-BYTE`: Condition: `params.raw.len() <= MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH` and any byte at index `byte_index` satisfies `byte < 0x20 || byte == 0x7F`. Decision: rejects ASCII control byte at lowest offending index `byte_index`. Dependency: none. Outcome: returns `Err(PlanIntakePrimitiveError::InvalidPlanTextControlByte { byte_index, byte })`.
//! - `BRANCH-PLAN-TEXT-VALID-AND-ACCESSORS`: Condition: `params.raw` has length `<= MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH` with zero ASCII control bytes, or a validated `BoundedPlanText` is read via `as_str` or formatted via `std::fmt::Display`. Decision: stores validated text privately and returns or writes `&str`. Dependency: `std::fmt::Formatter::write_str`. Outcome: returns `Ok(BoundedPlanText)`, `&str`, or `std::fmt::Result`.
//!
//! Branches (`PlanIntakePrimitiveError::fmt` for `std::fmt::Display`):
//! - `BRANCH-PRIMITIVE-ERROR-DISPLAY`: Condition: any `PlanIntakePrimitiveError` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` formats non-secret lengths, ceilings, indices, and byte values alone without echoing untrusted text. Dependency: `std::fmt::Formatter::write_fmt`. Outcome: writes secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`AdmittedMemberSelection::family`, `AdmittedMemberSelection::member_name`, and `AdmittedMemberSelection::try_from_family_and_name`):
//! - `BRANCH-MEMBER-SELECTION-FAMILY-AND-NAME`: Condition: `self` is any of the `46` closed `AdmittedMemberSelection` variants. Decision: exhaustive `46`-arm `match` projects each variant onto its owning `OrchestratorFamilyIdentifier` and delegates `member_name` to the inner identifier's `name(self) -> &'static str`. Dependency: each upstream family identifier's `name`. Outcome: returns the exact `OrchestratorFamilyIdentifier` and canonical `&'static str` member spelling.
//! - `BRANCH-MEMBER-SPELLING-ADMITTED`: Condition: `params.member_spelling` matches a canonical member spelling admitted by the upstream family port named by `params.family`. Decision: exhaustive `46`-arm `match` on `params.family` invokes `try_from_name` on `43` upstream family identifiers (`ChainIdentifier` in [`chain_port::ledger_views`], `DeliveryProofIdentifier` in [`proof_port::declaration`], and the `41` other `*-port::declaration` identifiers), `from_name` on `ClockIdentifier` ([`clock_port::declaration`]) and `RedirectIdentifier` ([`redirect_port::declaration`]), and `CredentialStoreIdentifier::ALL` `name()` matching on `CredentialStoreIdentifier` ([`credential_store_port::declaration`]), wrapping the admitted identifier into `AdmittedMemberSelection`. Dependency: all `46` upstream family member identifier spelling admissions. Outcome: returns `Ok(AdmittedMemberSelection)`.
//! - `BRANCH-MEMBER-SPELLING-UNKNOWN`: Condition: `params.member_spelling` matches no member spelling of the upstream family port named by `params.family` (including empty `""`, non-canonical casing, surrounding whitespace, or a member spelling belonging to a different family). Decision: lifts the refusal infallibly through `ConfigurationRefusal::from_intake` without echoing untrusted text. Dependency: all `46` upstream family member identifier spelling admissions and `ConfigurationRefusal::from_intake`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::UnknownMember { stage_id: params.stage_id, family: params.family, spelling_byte_length: params.member_spelling.len() }`.
//!
//! Branches (`PlanCompatibilityReleaseBinding::release_set_form`, `statement_form`, `hash_to_scalar`, and `target_group_encoding`):
//! - `BRANCH-COMPAT-RELEASE-BINDING-PROJECTIONS`: Condition: `self` is any of the `5` closed `PlanCompatibilityReleaseBinding` variants (`DualStagePurePostQuantumLattice`, `DualStageHybridDualCombiner`, `DualStageClassicalPairingLaunch`, `PostQuantumOnlyPurePostQuantumLattice`, or `PostQuantumOnlyHybridDualCombiner`). Decision: exhaustive `match` projects each variant onto its owning `ReleaseCompatibilitySetFormDescriptor`, `CompatibilityStatementFormDescriptor`, and optional pairing collaborators (`None` on `*PurePostQuantumLattice`, `Some(...)` on `*HybridDualCombiner` and `DualStageClassicalPairingLaunch`). Dependency: none. Outcome: returns the exact `ReleaseCompatibilitySetFormDescriptor`, `CompatibilityStatementFormDescriptor`, `Option<SuiteHashToScalarIdentifier>`, or `Option<SuiteTargetGroupEncodingIdentifier>`.
//!
//! Branches (`admit_plan_document`):
//! - `BRANCH-INTAKE-BYTE-CEILING-EXCEEDED`: Condition: `payload.raw_document_bytes.len() > params.byte_ceiling.as_usize()`. Decision: invokes `AdmittedDocumentByteLength::try_new` ahead of `serde_json::from_slice` and lifts the returned `DocumentByteCeilingExceedance` infallibly into `ConfigurationRefusal::from_intake` without parsing JSON; emits a secret-free `tracing` reached-bound refusal event naming the governing `byte_ceiling` setting. Dependency: `AdmittedDocumentByteLength::try_new`, `ConfigurationRefusal::from_intake`, and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::DocumentByteCeilingExceeded(exceedance)`.
//! - `BRANCH-INTAKE-JSON-SYNTAX-INVALID`: Condition: `AdmittedDocumentByteLength::try_new` succeeds and `serde_json::from_slice::<serde_json::Value>(payload.raw_document_bytes)` fails due to invalid UTF-8 or malformed JSON syntax. Decision: lifts `json_err.line()` and `json_err.column()` infallibly into `ConfigurationRefusal::from_intake`; emits a secret-free `tracing` refusal event. Dependency: `AdmittedDocumentByteLength::try_new`, `serde_json::from_slice`, `ConfigurationRefusal::from_intake`, and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::JsonSyntax { line, column }`.
//! - `BRANCH-INTAKE-DUPLICATE-JSON-KEY`: Condition: `serde_json::from_slice` succeeds and the single-pass canonical JSON object-key uniqueness scan over `payload.raw_document_bytes` (decoding escaped JSON key strings via `serde_json::from_str::<String>` per nesting frame in a bounded non-recursive stack) detects a repeated key within any JSON object in the document. Decision: refuses duplicate-key key-smuggling fail-closed via `ConfigurationRefusal::from_intake` attributed to the offending `ConfigurationSectionKind`; emits a secret-free `tracing` refusal event. Dependency: `serde_json::from_str`, `ConfigurationRefusal::from_intake`, and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::MalformedStructure { section, stage_id: None }`.
//! - `BRANCH-INTAKE-ROOT-OBJECT-OR-PLAN-NAME-MALFORMED`: Condition: parsed root `serde_json::Value` is not a JSON object, carries an unrecognized top-level key outside `{ "schema_version", "plan_name", "stages", "edges", "compatibility_suite", "member_settings" }`, omits `"plan_name"`, supplies a non-string `"plan_name"`, or supplies a `"plan_name"` rejected by `PlanName::try_new`. Decision: refuses malformed root structure via `ConfigurationRefusal::from_intake`; emits a secret-free `tracing` refusal event. Dependency: `PlanName::try_new`, `ConfigurationRefusal::from_intake`, and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::MalformedStructure { section: ConfigurationSectionKind::RootObject, stage_id: None }`.
//! - `BRANCH-INTAKE-MISSING-SCHEMA-VERSION`: Condition: root JSON object omits `"schema_version"`. Decision: refuses missing schema version fail-closed via `ConfigurationRefusal::from_intake`; emits a secret-free `tracing` refusal event. Dependency: `ConfigurationRefusal::from_intake` and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::MissingSchemaVersion`.
//! - `BRANCH-INTAKE-MALFORMED-SCHEMA-VERSION`: Condition: root `"schema_version"` is present with a non-string JSON value (null, boolean, number, array, or object). Decision: refuses non-string schema version via `ConfigurationRefusal::from_intake`; emits a secret-free `tracing` refusal event. Dependency: `ConfigurationRefusal::from_intake` and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::MalformedStructure { section: ConfigurationSectionKind::SchemaVersion, stage_id: None }`.
//! - `BRANCH-INTAKE-UNSUPPORTED-SCHEMA-VERSION`: Condition: root `"schema_version"` is a JSON string rejected by `PlanDocumentVersion::try_from_name` or absent from `params.admitted_versions`. Decision: refuses unsupported schema version fail-closed via `ConfigurationRefusal::from_intake` without echoing untrusted text; emits a secret-free `tracing` refusal event. Dependency: `PlanDocumentVersion::try_from_name`, `ConfigurationRefusal::from_intake`, and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::UnsupportedSchemaVersion { declared_version_byte_length }`.
//! - `BRANCH-INTAKE-COMPATIBILITY-SUITE-INVALID`: Condition: optional root `"compatibility_suite"` is present and is non-object, carries an unknown key outside `{ "release_set_form", "statement_form", "chain_forms", "kem", "envelope", "proof", "payload_cipher", "kdf", "canonical_codec", "hash_to_scalar", "target_group_encoding" }`, omits a required suite identifier (`"release_set_form"`, `"statement_form"`, `"chain_forms"`, `"kem"`, `"envelope"`, `"proof"`, `"payload_cipher"`, `"kdf"`, `"canonical_codec"`), or fails `release_set_form.admits_statement_form(statement_form)`.
//!   Also selected when any [`protocol_products::compatibility_suite`] identifier (`ReleaseCompatibilitySetFormDescriptor`, `CompatibilityStatementFormDescriptor`, `SuiteChainFormsIdentifier`, `SuiteKemConstructionIdentifier`, `SuiteEnvelopeConstructionIdentifier`, `SuiteProofConstructionIdentifier`, `SuitePayloadCipherIdentifier`, `SuiteKdfIdentifier`, `SuiteCanonicalCodecIdentifier`, `SuiteHashToScalarIdentifier`, `SuiteTargetGroupEncodingIdentifier`) carries a non-string or unrecognized spelling, supplies `"hash_to_scalar"` or `"target_group_encoding"` on `PurePostQuantumLattice`, or omits either on `HybridDualCombiner`/`ClassicalPairingLaunch`.
//!   Decision: refuses incompatible or malformed suite binding fail-closed via `ConfigurationRefusal::from_intake`; emits a secret-free `tracing` refusal event. Dependency: [`protocol_products::compatibility_suite`] `try_from_name` admissions, `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`, `ConfigurationRefusal::from_intake`, and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::MalformedStructure { section: ConfigurationSectionKind::RootObject, stage_id: None }`.
//! - `BRANCH-INTAKE-STAGES-SECTION-MALFORMED`: Condition: root `"stages"` is missing, is not a JSON array, is empty, or has length exceeding `MAX_PLAN_STAGES` (`128`). Decision: refuses missing, empty, or over-ceiling stage list via `ConfigurationRefusal::from_intake`; emits a secret-free `tracing` refusal event. Dependency: `ConfigurationRefusal::from_intake` and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::MalformedStructure { section: ConfigurationSectionKind::Stages, stage_id: None }`.
//! - `BRANCH-INTAKE-STAGE-ENTRY-MALFORMED`: Condition: an element of `"stages"` is not a JSON object, carries an unknown key outside `{ "stage_id", "family", "member", "parameters" }`, omits or supplies a non-string/invalid `"stage_id"` (`StageId::try_new`), or omits or supplies a non-string `"family"` or `"member"`. Decision: refuses malformed stage entry via `ConfigurationRefusal::from_intake` carrying `Some(stage_id)` once `stage_id` is admitted or `None` before `stage_id` is admitted; emits a secret-free `tracing` refusal event. Dependency: `StageId::try_new`, `ConfigurationRefusal::from_intake`, and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::MalformedStructure { section: ConfigurationSectionKind::StageEntry, stage_id }`.
//! - `BRANCH-INTAKE-DUPLICATE-STAGE-ID`: Condition: a stage's admitted `StageId` already exists in the admitted `stages` map. Decision: refuses duplicate stage identity fail-closed via `ConfigurationRefusal::from_intake`; emits a secret-free `tracing` refusal event. Dependency: `ConfigurationRefusal::from_intake` and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::DuplicateStage { stage_id }`.
//! - `BRANCH-INTAKE-UNKNOWN-FAMILY`: Condition: a stage's `"family"` string fails `OrchestratorFamilyIdentifier::try_from_name`. Decision: refuses unrecognized family spelling fail-closed via `ConfigurationRefusal::from_intake` without echoing untrusted text; emits a secret-free `tracing` refusal event. Dependency: `OrchestratorFamilyIdentifier::try_from_name`, `ConfigurationRefusal::from_intake`, and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::UnknownFamily { stage_id: Some(stage_id), spelling_byte_length }`.
//! - `BRANCH-INTAKE-UNKNOWN-MEMBER`: Condition: a stage's `"member"` string fails `AdmittedMemberSelection::try_from_family_and_name` for the stage's admitted `OrchestratorFamilyIdentifier`. Decision: propagates the `ConfigurationRefusal` produced by `AdmittedMemberSelection::try_from_family_and_name`; emits a secret-free `tracing` refusal event. Dependency: `AdmittedMemberSelection::try_from_family_and_name` and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::UnknownMember { stage_id, family, spelling_byte_length }`.
//! - `BRANCH-INTAKE-STAGE-PARAMETERS-MALFORMED`: Condition: a stage's `"parameters"` field is missing, is not a JSON object, has more than `MAX_STAGE_PARAMETER_ENTRIES` (`64`) entries, carries a key rejected by `StageParameterKey::try_new`, or carries any floating-point number, `null`, nested JSON object, nested array, string rejected by `BoundedPlanText::try_new`, or array exceeding `MAX_STAGE_PARAMETER_LIST_ITEMS` (`64`). Decision: refuses unnarrowable or out-of-bounds stage parameters fail-closed via `ConfigurationRefusal::from_intake`; emits a secret-free `tracing` refusal event. Dependency: `StageParameterKey::try_new`, `BoundedPlanText::try_new`, `ConfigurationRefusal::from_intake`, and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::MalformedStructure { section: ConfigurationSectionKind::StageParameters, stage_id: Some(stage_id) }`.
//! - `BRANCH-INTAKE-EDGES-SECTION-MALFORMED-OR-DUPLICATE-TARGET`: Condition: root `"edges"` is missing, is not a JSON array, exceeds `MAX_PLAN_EDGES` (`512`) entries, or binds two edges to the same `(to_stage, to_input_slot)` input target. Decision: refuses malformed edge collection or duplicate input-slot binding fail-closed via `ConfigurationRefusal::from_intake` (leaving missing upstream stage resolution and DAG cycle checks to downstream fold composition refusals); emits a secret-free `tracing` refusal event. Dependency: `ConfigurationRefusal::from_intake` and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::MalformedStructure { section: ConfigurationSectionKind::Edges, stage_id }`.
//! - `BRANCH-INTAKE-EDGE-ENTRY-MALFORMED`: Condition: an element of `"edges"` is not a JSON object, carries an unknown key outside `{ "from_stage", "from_output_slot", "to_stage", "to_input_slot" }`, or omits or supplies a non-string or invalid `StageId` (`StageId::try_new`) or `SlotName` (`SlotName::try_new`). Decision: refuses malformed edge entry fail-closed via `ConfigurationRefusal::from_intake`; emits a secret-free `tracing` refusal event. Dependency: `StageId::try_new`, `SlotName::try_new`, `ConfigurationRefusal::from_intake`, and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::MalformedStructure { section: ConfigurationSectionKind::EdgeEntry, stage_id }`.
//! - `BRANCH-INTAKE-MEMBER-SETTINGS-MALFORMED`: Condition: optional root `"member_settings"` is present and is not a JSON object, exceeds `MAX_MEMBER_SETTINGS_SECTIONS` (`128`) entries, carries a key rejected by `StageId::try_new`, maps a stage to a non-object JSON value, exceeds `MAX_MEMBER_SETTINGS_ENTRY_COUNT` (`64`) keys at any object level, nests objects deeper than `MAX_MEMBER_SETTINGS_NESTING_DEPTH` (`4`), carries a key rejected by `StageParameterKey::try_new`, or carries floats, `null`, nested arrays, strings rejected by `BoundedPlanText::try_new`, or arrays exceeding `MAX_STAGE_PARAMETER_LIST_ITEMS` (`64`).
//!   Decision: refuses malformed or over-bounded settings section fail-closed via `ConfigurationRefusal::from_intake`; emits a secret-free `tracing` refusal event. Dependency: `StageId::try_new`, `StageParameterKey::try_new`, `BoundedPlanText::try_new`, `ConfigurationRefusal::from_intake`, and `tracing`. Outcome: returns `Err(ConfigurationRefusal)` carrying `ValidatedIntakeConfigurationRefusalDetail::MalformedStructure { section: ConfigurationSectionKind::MemberSettings, stage_id }`.
//! - `BRANCH-INTAKE-ADMITTED`: Condition: `AdmittedDocumentByteLength::try_new`, JSON parsing, duplicate-key scanning, root/version/plan-name admission, optional `compatibility_suite` binding, non-empty bounded `stages` with unique `StageId`s and valid all-`46`-family member spellings and narrowed `parameters`, bounded `edges` with unique `(to_stage, to_input_slot)` targets, and optional narrowed `member_settings` all succeed.
//!   Decision: constructs `AdmittedPlanDocument` retaining zero `serde_json::Value` and emits a secret-free `tracing` admission summary event. Dependency: `AdmittedDocumentByteLength::try_new`, `serde_json::from_slice`, `PlanDocumentVersion::try_from_name`, `PlanName::try_new`, `StageId::try_new`, `SlotName::try_new`, `OrchestratorFamilyIdentifier::try_from_name`, `AdmittedMemberSelection::try_from_family_and_name`, `StageParameterKey::try_new`, `BoundedPlanText::try_new`, [`protocol_products::compatibility_suite`] admissions, and `tracing`. Outcome: returns `Ok(AdmittedPlanDocument)`.
//!
//! Branches (`AdmittedPlanDocument` accessors):
//! - `BRANCH-ADMITTED-PLAN-ACCESSORS`: Condition: `AdmittedPlanDocument` is queried via `admitted_byte_length`, `schema_version`, `plan_name`, `compatibility_suite`, `stages`, `stage`, `edges`, `member_settings`, or `member_settings_for_stage`. Decision: returns copy or shared-reference views of the private validated fields (`BTreeMap::get` for `stage` and `member_settings_for_stage`) without exposing mutable internals or `serde_json::Value`. Dependency: `BTreeMap::get`. Outcome: returns `AdmittedDocumentByteLength`, `PlanDocumentVersion`, `&PlanName`, `Option<AdmittedPlanCompatibilityBinding>`, `&AdmittedStageMap`, `Option<&AdmittedPlanStage>`, `&AdmittedEdgeSet`, `&MemberSettingsMap`, or `Option<&StageSettingsMap>`.

mod intake;
mod interface;
mod interface_document;
mod interface_selection;
mod json_scan;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_generators;
#[cfg(any(test, feature = "test-support"))]
mod mock_render;
mod narrow_edges_and_settings;
mod narrow_sections;
mod primitives;
mod selection;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_intake_stages;
#[cfg(test)]
mod test_intake_stages_edges_settings;
#[cfg(test)]
mod test_intake_structure;
#[cfg(test)]
mod test_intake_telemetry_and_properties;
#[cfg(test)]
mod test_member_selection;

pub use self::interface::{
    BoundedPlanText, BoundedPlanTextConstructorParams, BoundedPlanTextReturn,
    DEFAULT_MAX_PLAN_DOCUMENT_BYTES, MAX_MEMBER_SETTINGS_ENTRY_COUNT,
    MAX_MEMBER_SETTINGS_NESTING_DEPTH, MAX_MEMBER_SETTINGS_SECTIONS, MAX_PLAN_EDGES,
    MAX_PLAN_NAME_BYTE_LENGTH, MAX_PLAN_STAGES, MAX_STAGE_PARAMETER_ENTRIES,
    MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH, MAX_STAGE_PARAMETER_LIST_ITEMS,
    MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH, MIN_PLAN_DOCUMENT_BYTE_CEILING,
    PlanDocumentByteCeiling, PlanDocumentByteCeilingParams, PlanDocumentByteCeilingPreset,
    PlanDocumentByteCeilingPresetParams, PlanDocumentByteCeilingReturn, PlanDocumentVersion,
    PlanDocumentVersionAdmissionReturn, PlanIntakePrimitiveError, PlanName,
    PlanNameConstructorParams, PlanNameReturn, StageParameterKey,
    StageParameterKeyConstructorParams, StageParameterKeyReturn,
};
pub use self::interface_document::{
    AdmitPlanDocumentDeps, AdmitPlanDocumentFn, AdmitPlanDocumentParams, AdmitPlanDocumentPayload,
    AdmitPlanDocumentReturn, AdmittedEdgeSet, AdmittedPlanCompatibilityBinding,
    AdmittedPlanDocument, AdmittedPlanEdge, AdmittedPlanStage, AdmittedStageMap, MemberSettingsMap,
    NarrowedPlanScalar, NarrowedPlanValue, NarrowedSettingsValue, PlanCompatibilityReleaseBinding,
    StageParameterMap, StageSettingsMap,
};
pub use self::interface_selection::{
    AdmittedMemberSelection, MemberSpellingAdmissionParams, MemberSpellingAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitPlanDocumentDepsOverrides, AdmitPlanDocumentParamsOverrides,
    AdmitPlanDocumentPayloadOverrides, AdmittedPlanCompatibilityBindingOverrides,
    AdmittedPlanDocumentOverrides, AdmittedPlanEdgeOverrides, AdmittedPlanStageOverrides,
    BoundedPlanTextConstructorParamsOverrides, MemberSpellingAdmissionParamsOverrides,
    PlanDocumentByteCeilingParamsOverrides, PlanDocumentByteCeilingPresetParamsOverrides,
    PlanNameConstructorParamsOverrides, StageParameterKeyConstructorParamsOverrides,
    all_46_family_member_selections, build_admit_plan_document_deps,
    build_admit_plan_document_params, build_admit_plan_document_payload,
    build_admitted_plan_compatibility_binding, build_admitted_plan_document,
    build_admitted_plan_edge, build_admitted_plan_stage, build_bounded_plan_text,
    build_bounded_plan_text_constructor_params, build_member_spelling_admission_params,
    build_plan_document_byte_ceiling, build_plan_document_byte_ceiling_params,
    build_plan_document_byte_ceiling_preset_params, build_plan_name,
    build_plan_name_constructor_params, build_stage_parameter_key,
    build_stage_parameter_key_constructor_params, mock_admit_plan_document,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_generators::{
    MalformedPlanDocumentInput, generate_malformed_plan_document_inputs,
    malformed_plan_document_input_strategy, persisted_plan_intake_regression_inputs,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_render::render_admitted_plan_document_json_for_test;

/// Admits and narrows an untrusted raw JSON plan document ahead of Phase (3) DAG folding (`XA-01`, `IC-05`, `IC-09`).
///
/// Enforces the pre-parse byte ceiling before `serde_json::from_slice`, rejects duplicate JSON object
/// keys (including Unicode-escaped duplicates), admits additive schema versions, validates optional
/// `compatibility_suite` bindings, admits member spellings across all `46` upstream family ports, and
/// narrows every stage parameter and operational settings section so zero `serde_json::Value` values
/// escape into downstream modules.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, IC-05, BRANCH-INTAKE-ADMITTED, BRANCH-ADMITTED-PLAN-ACCESSORS
/// // Contract: admit_plan_document narrows a canonical v1 JSON plan document into AdmittedPlanDocument exposing validated accessors.
/// // Arrange: AdmitPlanDocumentDeps, Standard byte ceiling with {V1}, and a minimal valid v1 JSON plan selecting chain::base.
/// // Act: invoke admit_plan_document and inspect admitted_byte_length(), schema_version(), plan_name(), stages(), and edges().
/// // Assert: returns Ok with exact byte length, PlanDocumentVersion::V1, "demo_plan", one stage selecting Chain(Base), and zero edges.
/// use std::collections::BTreeSet;
/// use chain_port::ledger_views::ChainIdentifier;
/// use plan_orchestrator::plan_intake::{
///     AdmitPlanDocumentDeps, AdmitPlanDocumentParams, AdmitPlanDocumentPayload,
///     AdmittedMemberSelection, PlanDocumentByteCeiling, PlanDocumentByteCeilingPreset,
///     PlanDocumentByteCeilingPresetParams, PlanDocumentVersion, admit_plan_document,
/// };
///
/// // Arrange
/// let raw = br#"{"schema_version":"v1","plan_name":"demo_plan","stages":[{"stage_id":"stage_chain","family":"chain","member":"base","parameters":{"confirmations":2}}],"edges":[]}"#;
/// let deps = AdmitPlanDocumentDeps {};
/// let mut admitted_versions = BTreeSet::new();
/// admitted_versions.insert(PlanDocumentVersion::V1);
/// let params = AdmitPlanDocumentParams {
///     byte_ceiling: PlanDocumentByteCeiling::from_preset(PlanDocumentByteCeilingPresetParams {
///         preset: PlanDocumentByteCeilingPreset::Standard,
///     }),
///     admitted_versions,
/// };
/// let payload = AdmitPlanDocumentPayload {
///     raw_document_bytes: raw,
/// };
///
/// // Act
/// let document = admit_plan_document(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(document.admitted_byte_length().actual_byte_length(), raw.len());
/// assert_eq!(document.schema_version(), PlanDocumentVersion::V1);
/// assert_eq!(document.plan_name().as_str(), "demo_plan");
/// assert_eq!(document.stages().len(), 1);
/// assert!(document.edges().is_empty());
/// let stage = document.stages().values().next().expect("one admitted stage");
/// assert_eq!(stage.selection, AdmittedMemberSelection::Chain(ChainIdentifier::Base));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_plan_document(
    _deps: &AdmitPlanDocumentDeps,
    params: AdmitPlanDocumentParams,
    payload: AdmitPlanDocumentPayload<'_>,
) -> AdmitPlanDocumentReturn {
    let span = tracing::info_span!(
        target: "plan_orchestrator::plan_intake",
        "admit_plan_document",
        byte_ceiling = params.byte_ceiling.as_usize(),
        raw_byte_length = payload.raw_document_bytes.len(),
        admitted_version_count = params.admitted_versions.len(),
    );
    let _entered = span.enter();

    match intake::admit_plan_document_inner(params, payload) {
        Ok(document) => {
            tracing::info!(
                target: "plan_orchestrator::plan_intake",
                admitted_byte_length = document.admitted_byte_length().actual_byte_length(),
                byte_ceiling = document.admitted_byte_length().max_byte_length(),
                schema_version = document.schema_version().name(),
                stage_count = document.stages().len(),
                edge_count = document.edges().len(),
                member_settings_count = document.member_settings().len(),
                has_compatibility_suite = document.compatibility_suite().is_some(),
                "plan document admitted"
            );
            Ok(document)
        }
        Err(refusal) => {
            intake::emit_intake_refusal_event(&refusal);
            Err(refusal)
        }
    }
}
