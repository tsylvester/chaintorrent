//! Closed `FirstFinderStageIdentifier` member identifier (`bootstrap`), foreground CAS serve, `FF-04` registry-assigned `deployment_id`, KEM setup, `k_j`-zeroized AES-256-CTR encryption (`CR-05`), race-safe escrow, seeding, and self-grant forms, and `compensable`, `terminal`, and `resumable` static member finality declarations (zero `port_substitute`; `FF-01` to `FF-09`, `CR-05`).
//!
//! Cross-references [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-declaration folder sits at the root of the write-path irreversible in-process application stage family-port package `first-finder-stage-port` (with zero `port_substitute` and zero concrete or vendor dependencies) and owns the closed member identifier, bounded plan parameters, input and output slot form descriptors, output-to-input field-inheritance rules, cross-slot relations, fixed inner family selections, per-phase `compensable`/`terminal`/`resumable` finality declarations, crash-repetition policy, and secret-free declaration validation error consumed by `error`, `port`, `acceptance`, `call`, `reconcile`, `concrete-first-finder-stage`, `settings-catalogue`, and `plan-orchestrator`.
//! Every form descriptor and declaration property is computable strictly from plan parameters and static declarations without reading runtime payload bytes, keeps secrets and single-use artifacts confined inside [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`] descriptors, binds lease-fenced durable job metadata over [`boundary_wrappers::idempotency_primitives`], and carries zero production `Default` implementations and zero raw text closed-set names between boundaries.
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
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Bounded declaration constants:
//!   - `MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES` (`1_048_576_usize`, `1 MiB`, bounding per-slice verified streaming chunks over `O(log N)` `CT-MERKLE-512-4K-V1` outboard sessions under `FF-01` and `FF-02`).
//!   - `MAX_FIRST_FINDER_FRAME_BYTES` (`2_097_152_usize`, `2 MiB`, bounding per-encoded wire or IPC frames during First Finder bootstrap under `FF-01` and `FF-02`).
//!   - `MAX_FIRST_FINDER_MEDIA_TYPE_BYTES` (`128_usize`, bounding optional opaque RFC 6838 `media_type` descriptors carried strictly as pass-through metadata and never branched on by `L1-CT`).
//!   - `MAX_DECLARED_SLOT_FORMS` (`128_usize`, bounding each static member declaration slot-form `BTreeSet` so pre-fold DAG acceptance and receipt admission execute in bounded time and memory).
//!   - Logical Content Object size carries zero arbitrary core cap beyond `u64` Merkle framing (`0`-byte objects valid); optional total-object ceilings live solely in adapter-configured `ContentByteLimitPolicy` (`Unbounded | Bounded { max_object_bytes: NonZeroU64 }`).
//! - Neutral Content Object policy and opaque media-type descriptor value objects (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `ContentByteLimitPolicy` (`Copy`; `Unbounded` | `Bounded { max_object_bytes: NonZeroU64 }`) exposing `const fn admits_object_bytes(self, byte_length: u64) -> bool` (always admitting `0_u64`), `const fn is_within_policy(self, parent: Self) -> bool`, and `const fn max_object_bytes(self) -> Option<NonZeroU64>`.
//!   - `OpaqueContentMediaType` (`OpaqueContentMediaTypeConstructorParams`, `OpaqueContentMediaTypeReturn`) validating bounded `1..=MAX_FIRST_FINDER_MEDIA_TYPE_BYTES` RFC 6838 `type/subtype` restricted-name ASCII grammar without semantic parsing or branching and exposing `fn as_str(&self) -> &str`.
//! - Closed member, domain, finality, crash-repetition, phase, randomness, race, handover, origin, checkpoint, slot, relation, inheritance, and inner-family identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zero-initialized or scrubbed memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias (`Result<Self, FirstFinderStageDeclarationError>`):
//!   - `FirstFinderStageIdentifier` (`FirstFinderStageIdentifierAdmissionReturn`; `Bootstrap`, spelling `"bootstrap"`, wire code `1_u8`; zero mock or substitute variants because `first-finder-stage-port` declares zero `port_substitute`).
//!   - `FirstFinderStageDeclarationDomain` (`FirstFinderStageDeclarationDomainAdmissionReturn`; `Domain`, `Member`, `FinalityMode`, `CrashRepetitionPolicy`, `BootstrapPhase`, `RandomnessPolicy`, `EscrowRaceDisposition`, `EscrowHandoverState`, `BootstrapOrigin`, `CheckpointKind`, `DeclaredSlotKind`, `CrossSlotRelation`, `OutputInheritanceRule`, `InnerFamilySelection`, spellings `"domain"` through `"inner_family_selection"`, wire codes `1_u8..=14_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `FirstFinderStageFinalityMode` (`FirstFinderStageFinalityModeAdmissionReturn`; `Compensable`, `Terminal`, `Resumable`, spellings `"compensable"`, `"terminal"`, `"resumable"`, wire codes `1_u8..=3_u8`) exposing `const fn requires_finalizer_and_compensation(self) -> bool` (`true` solely for `Compensable`), `const fn is_retried_to_completion_under_key(self) -> bool` (`true` solely for `Resumable`), and `const fn permits_post_admission_refusal(self) -> bool` (`true` solely for `Compensable`, because `Terminal` marks the irreversible point past which bootstrap no longer refuses and `Resumable` completes strictly downstream).
//!   - `FirstFinderStageCrashRepetitionPolicy` (`FirstFinderStageCrashRepetitionPolicyAdmissionReturn`; `LeaseFencedReconcileByKey`, `IdempotentCheckpointResume`, `AtomicSingleCommit`, spellings `"lease_fenced_reconcile_by_key"`, `"idempotent_checkpoint_resume"`, `"atomic_single_commit"`, wire codes `1_u8..=3_u8`) declaring durable crash-repetition recovery semantics under `FF-03` and `FF-07`.
//!   - `FirstFinderBootstrapPhase` (`FirstFinderBootstrapPhaseAdmissionReturn`; `ForegroundCasServe`, `RegistryDeploymentAllocation`, `KemSetupAndEncryption`, `EscrowRaceRegistration`, `PersistentSeedAndSelfGrant`, `EscrowCustodyHandover`, spellings `"foreground_cas_serve"`, `"registry_deployment_allocation"`, `"kem_setup_and_encryption"`, `"escrow_race_registration"`, `"persistent_seed_and_self_grant"`, `"escrow_custody_handover"`, wire codes `1_u8..=6_u8`):
//!     - Exposes `const fn finality_mode(self) -> FirstFinderStageFinalityMode`, mapping pre-registration provisional phases (`ForegroundCasServe`, `RegistryDeploymentAllocation`, `KemSetupAndEncryption`) to `Compensable` so pre-registration failures or race losses compensate cleanly, `EscrowRaceRegistration` to `Terminal` because state-locked canonical winner registration on chain is the irreversible commit point (`FF-05`), and post-registration completion phases (`PersistentSeedAndSelfGrant`, `EscrowCustodyHandover`) to `Resumable` so seeding, self-grant mint, and acknowledged handover/erasure retry idempotently under their key across restarts (`FF-03`, `FF-06`, `FF-07`).
//!     - Exposes `const fn runs_in_foreground(self) -> bool` (`true` solely for `ForegroundCasServe`, separating synchronous foreground CAS commit and serve `FF-02` from asynchronous background bootstrap `FF-03`) and `const fn requires_durable_idempotency_key(self) -> bool` (`false` for `ForegroundCasServe`, `true` for all five asynchronous durable job phases).
//!   - `FirstFinderRandomnessPolicy` (`FirstFinderRandomnessPolicyAdmissionReturn`; `CsprngOnly`, spelling `"csprng_only"`, wire code `1_u8`) enforcing `CR-05` and `FF-04` cryptographic random-source generation for issuance secrets, capsule coins, piece-group keys `k_j`, and IVs, exposing `const fn requires_entropy_port_draw(self) -> bool` (`true`) and `const fn forbids_public_or_seed_derivation(self) -> bool` (`true`).
//!   - `FirstFinderEscrowRaceDisposition` (`FirstFinderEscrowRaceDispositionAdmissionReturn`; `CanonicalWinner`, `RaceLoserZeroizedAndResolved`, spellings `"canonical_winner"`, `"race_loser_zeroized_and_resolved"`, wire codes `1_u8`, `2_u8`) modeling `FF-05` state-locked race outcomes and exposing `const fn retains_escrow_issuance_secret(self) -> bool` (`true` solely for `CanonicalWinner`) and `const fn requires_loser_material_zeroization(self) -> bool` (`true` solely for `RaceLoserZeroizedAndResolved`).
//!   - `FirstFinderEscrowHandoverState` (`FirstFinderEscrowHandoverStateAdmissionReturn`; `RetainedAwaitingClaim`, `HandoverAcknowledgedErased`, spellings `"retained_awaiting_claim"`, `"handover_acknowledged_erased"`, wire codes `1_u8`, `2_u8`) modeling `FF-06` escrow issuance-secret custody and exposing `const fn permits_issuance_secret_erasure(self) -> bool` (`true` solely for `HandoverAcknowledgedErased`, forbidding erasure before acknowledged claimant handover).
//!   - `FirstFinderBootstrapOrigin` (`FirstFinderBootstrapOriginAdmissionReturn`; `DirectOnMiss`, `ExplicitPublisherDependencyClosure`, spellings `"direct_on_miss"`, `"explicit_publisher_dependency_closure"`, wire codes `1_u8`, `2_u8`) distinguishing local-and-remote miss bootstrap (`FF-01`, `FF-02`) from explicit-publisher dependency-closure bootstrap of absent dependencies (`FF-09`).
//!   - `FirstFinderCheckpointKind` (`FirstFinderCheckpointKindAdmissionReturn`; `ForegroundPlaintextCommitted`, `DeploymentIdAllocated`, `ArtifactsEncryptedAndWrapped`, `CanonicalDeploymentRegistered`, `SeedAndSelfGrantSettled`, `EscrowHandoverErased`, spellings `"foreground_plaintext_committed"`, `"deployment_id_allocated"`, `"artifacts_encrypted_and_wrapped"`, `"canonical_deployment_registered"`, `"seed_and_self_grant_settled"`, `"escrow_handover_erased"`, wire codes `1_u8..=6_u8`) tagging recoverable durable job checkpoints (`FF-03`, `FF-07`).
//!   - `FirstFinderDeclaredSlotKind` (`FirstFinderDeclaredSlotKindAdmissionReturn`; `ForegroundIngest`, `DeploymentBootstrap`, `EscrowKemAndDelivery`, `RegistrationAndSeeding`, `EmittedOutput`, `AdmittedOrigins`, `AdmittedIntentActions`, `CrossSlotRelations`, `OutputInheritance`, `InnerFamilySelections`, spellings `"foreground_ingest"` through `"inner_family_selections"`, wire codes `1_u8..=10_u8`) typing empty-set and max-size declaration refusals without raw slot-name strings.
//!   - `FirstFinderCrossSlotRelation` (`FirstFinderCrossSlotRelationAdmissionReturn`; `PlaintextRootIsUniversalCtMerkle512`, `DeploymentIdSingleUseMatchesForm`, `CiphertextAndSidecarShareCommitmentScheme`, `PieceGroupKeyMatchesCounterLayout`, `EscrowCredentialScopeIsAsset`, `SelfGrantDeliveryMatchesCredentialAndMint`, `HashCardIsFirstFinderEscrowPublic`, `SignedIntentMatchesChainPrincipalForm`, `SidecarAndCiphertextLocatorsMatchScheme`, `RandomnessIsCsprngOnlyWithImmediateKeyZeroization`, spellings matching snake-case variant names, wire codes `1_u8..=10_u8`) declaring cross-slot invariants verified by pre-run and receipt acceptance.
//!   - `FirstFinderOutputInheritanceRule` (`FirstFinderOutputInheritanceRuleAdmissionReturn`; `ForegroundPlaintextRootFromIngest`, `AttestationPresenceFromIngest`, `DeploymentIdFromBootstrapAllocation`, `CiphertextAndSidecarRootsFromBootstrap`, `HashCardAndLocatorsFromRegistration`, `SelfGrantEnvelopeAndIntervalFromEscrowDelivery`, `CheckpointRecordVersionFromRegistration`, spellings matching snake-case variant names, wire codes `1_u8..=7_u8`) declaring which emitted output form properties inherit from which named input slot.
//!   - `FirstFinderInnerFamilySelection` (`FirstFinderInnerFamilySelectionAdmissionReturn`; `Ingest`, `Cas`, `Entropy`, `AtRestCipher`, `Signature`, `ChainForms`, `Kem`, `Cipher`, `Hashing`, `SidecarStage`, `Envelope`, `Proof`, `Chain`, `Transport`, `Discovery`, `Submission`, `Custody`, `SeedHost`, `IdempotencyStore`, spellings `"ingest_port"`, `"cas_port"`, `"entropy_port"`, `"at_rest_cipher_port"`, `"signature_port"`, `"chain_forms_port"`, `"kem_port"`, `"cipher_port"`, `"hashing_port"`, `"sidecar_stage_port"`, `"envelope_port"`, `"proof_port"`, `"chain_port"`, `"transport_port"`, `"discovery_port"`, `"submission_port"`, `"custody_port"`, `"seed_host_port"`, `"idempotency_store_port"`, wire codes `1_u8..=19_u8`) naming the fixed inner family ports invoked by `FirstFinderStageIdentifier::Bootstrap`.
//! - Closed bounded input and output slot form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), computable strictly from plan parameters and declarations with private validated fields, named `*ConstructorParams` structs, named `*Return` (`Result<Self, FirstFinderStageDeclarationError>`) aliases, and read-only accessors:
//!   - `ForegroundIngestInputForm` (`ForegroundIngestInputFormConstructorParams`, `ForegroundIngestInputFormReturn`) over [`protocol_products::merkle_commitment`], [`protocol_products::compatibility_suite`], and [`protocol_products::key_commitment`]:
//!     binds `plaintext_root_form: MerkleRootForm` (requiring `MerkleRootForm::PlaintextPublic { .. }` universal `CT-MERKLE-512-4K-V1` `asset_root`), `upstream_attestation_presence: UpstreamAttestationPresence`, `attestation_scheme: Option<SignatureSchemeId>` (requiring `Some(SignatureSchemeId::EcdsaP256)` when `SignedSourceStatement` and `None` when `RecordedAbsence`), adapter `content_byte_limit_policy: ContentByteLimitPolicy`, `max_verified_slice_bytes: usize` (`1..=MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES`), and `max_frame_bytes: usize` (`max_verified_slice_bytes..=MAX_FIRST_FINDER_FRAME_BYTES`) for `FF-01` and `FF-02`.
//!   - `DeploymentBootstrapInputForm` (`DeploymentBootstrapInputFormConstructorParams`, `DeploymentBootstrapInputFormReturn`) over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`]:
//!     - Identity, geometry, and root descriptors: binds `origin: FirstFinderBootstrapOrigin`, `compatibility_statement_form: CompatibilityStatementFormDescriptor`, `deployment_id_form: DeploymentIdFormDescriptor`, `deployment_id_single_use_form: SingleUseFormDescriptor` (requiring `deployment_id_form.single_use_form_descriptor()`, registry-assigned `PublicSingleUseMaterialKind::DeploymentId` under `FF-04`), `piece_geometry_form: PieceGeometryForm`, `group_index_form: GroupIndexForm` (matching `piece_geometry_form.wire_encoding()`), `ciphertext_root_form: MerkleRootForm` (`MerkleObjectRole::Ciphertext`), and `sidecar_root_form: MerkleRootForm` (`MerkleObjectRole::Sidecar` sharing ciphertext `CommitmentSchemeId`).
//!     - Randomness and memory-only secret descriptors (`FF-04`, `FF-05`, `FF-09`, `CR-05`): binds `randomness_policy: FirstFinderRandomnessPolicy` (`CsprngOnly`), `piece_group_key_form: PieceGroupKeyFormDescriptor` (matching `piece_geometry_form.counter_layout()`), `MemoryOnly` secret descriptors `entropy_draw_secret_form` (`SecretMaterialKind::EntropyDraw`), `piece_group_key_secret_form` (`SecretMaterialKind::PieceGroupKey`), `cipher_state_secret_form` (`SecretMaterialKind::CipherState`), and `trapdoor_intermediate_secret_form: Option<SecretFormDescriptor>` (`Some(TrapdoorSetupIntermediate)` when `compatibility_statement_form.uses_lattice_algebra()` for `[MP12]` `R_Z` erasure, `None` otherwise).
//!   - `EscrowKemAndDeliveryInputForm` (`EscrowKemAndDeliveryInputFormConstructorParams`, `EscrowKemAndDeliveryInputFormReturn`) over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::delivery_statements`]:
//!     - Escrow KEM and sidecar descriptors (`FF-04`, `FF-06`, `CR-05`): binds `parameter_set_form: ParameterSetFormDescriptor` (requiring `IdentityScope::Asset`), `issuance_secret_form: IssuanceSecretFormDescriptor`, `issuance_secret_custody_form: SingleUseFormDescriptor` (requiring `SingleUseFormDescriptor::AssetScoped { secret_form }` with `SecretMaterialKind::IssuanceSecret` and `SecretCustodyClass::CustodyProtected`), `credential_product_form: CredentialProductFormDescriptor`, `reissue_witness_form: ReissueWitnessFormDescriptor` (`WitnessOrigin::MintIssuance`), `capsule_form: CapsuleFormDescriptor`, `encapsulated_key_form: EncapsulatedKeyFormDescriptor`, `wrapped_piece_group_key_form: WrappedPieceGroupKeyFormDescriptor`, and `sidecar_entry_form: SidecarEntryFormDescriptor` (with `wrap_suite` admitting `credential_form`).
//!     - Self-grant mint delivery descriptors (`FF-07`, `CR-05`): binds `finder_envelope_public_key_form: EnvelopePublicKeyFormDescriptor`, `self_grant_envelope_form: EnvelopeProductFormDescriptor`, `self_grant_wrap_coins_form: WrapCoinsFormDescriptor` (matching `self_grant_envelope_form`), `self_grant_statement_form: DeliveryStatementFormDescriptor` (admitting `DeliveryPurpose::Mint`), `self_grant_proof_form: DeliveryProofFormDescriptor` (matching `self_grant_statement_form.expected_proof_form()`), and `self_grant_interval_form: IntervalIndexFormDescriptor` (`GenesisZero`).
//!   - `RegistrationAndSeedingInputForm` (`RegistrationAndSeedingInputFormConstructorParams`, `RegistrationAndSeedingInputFormReturn`) over [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`]:
//!     - Escrow card, identity, and intent descriptors (`FF-05`, `FF-06`, `FF-07`): binds `authority_posture: DeploymentAuthorityPosture` (`FirstFinderEscrow`), `hash_card_form: DeploymentHashCardFormDescriptor` (`FirstFinderEscrowPublic`), `suite_id_form: CompatibilitySuiteIdFormDescriptor`, `parameter_set_digest_form: ParameterSetDigestFormDescriptor`, `principal_form: PrincipalIdFormDescriptor`, `entitlement_form: EntitlementIdFormDescriptor`, `min_settlement_tier: SettlementTierIdentifier`, `content_terms_form: ContentTermsFormDescriptor` (`RightsHolder`), `handshake_key_commitment_form: HandshakeKeyCommitmentFormDescriptor`, `authority_pq_anchor_form: PqKeyCommitmentFormDescriptor` (`InitialMlDsa87Anchor`), `signed_intent_form: SignedIntentFormDescriptor` (matching `principal_form`), and `caip2_namespace: Caip2ChainNamespace` (matching `signed_intent_form.caip2_namespace()`).
//!     - Seeding locator and durable idempotency descriptors (`FF-03`, `FF-07`, `FF-08`): binds `ciphertext_locator_form: SwarmLocatorForm` (`SwarmLocatorScope::DeploymentCiphertext`), `sidecar_locator_form: SwarmLocatorForm` (`SwarmLocatorScope::DeploymentSidecar` sharing ciphertext `CommitmentSchemeId`), `idempotency_scope: ExecutionIdempotencyScopeKind` (`StageExecution`), `outcome_record_version: SettlementOutcomeRecordVersion` (`V1`), and `output_slot_custody_mode: OutputSlotCustodyMode`.
//!   - Closed input-slot sum `FirstFinderStageInputForm` (`ForegroundIngest(ForegroundIngestInputForm)`, `DeploymentBootstrap(DeploymentBootstrapInputForm)`, `EscrowKemAndDelivery(EscrowKemAndDeliveryInputForm)`, `RegistrationAndSeeding(RegistrationAndSeedingInputForm)`) and closed output-slot sum `FirstFinderStageOutputForm` (`ForegroundCasServed { plaintext_root_form, upstream_attestation_presence }`, `BootstrapCompleted { deployment_id_form, hash_card_form, ciphertext_root_form, sidecar_root_form, ciphertext_locator_form, sidecar_locator_form, self_grant_envelope_form, self_grant_interval_form }`, `BootstrapCheckpointRecorded { outcome_record_version, idempotency_scope, output_slot_custody_mode }`, keeping runtime `FirstFinderEscrowRaceDisposition`, `FirstFinderEscrowHandoverState`, and `FirstFinderCheckpointKind` values strictly on runtime output product views rather than pre-fold form descriptors).
//! - Plan parameters and static member declaration:
//!   - `FirstFinderStagePlanParameters` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `FirstFinderStagePlanParametersConstructorParams`, `FirstFinderStagePlanParametersReturn`) binding `origin: FirstFinderBootstrapOrigin`, `compatibility_statement_form: CompatibilityStatementFormDescriptor`, `commitment_scheme_id: CommitmentSchemeId`, `counter_layout: CounterLayout`, `wrap_suite: SidecarWrapSuiteIdentifier`, `chain_forms: SuiteChainFormsIdentifier`, `signed_intent_form: SignedIntentFormDescriptor`, `min_settlement_tier: SettlementTierIdentifier`, `require_self_grant_on_completion: bool` (`true` required per `FF-07`), `require_persistent_seeding_on_completion: bool` (`true` required per `FF-07` and `FF-08`), `content_byte_limit_policy: ContentByteLimitPolicy`, `max_verified_slice_bytes: usize` (`1..=MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES`), and `max_frame_bytes: usize` (`max_verified_slice_bytes..=MAX_FIRST_FINDER_FRAME_BYTES`).
//!   - `FirstFinderStageMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `FirstFinderStageMemberDeclarationConstructorParams`, `FirstFinderStageMemberDeclarationReturn`) plus static infallible `FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration() -> FirstFinderStageMemberDeclaration`:
//!     - Accepted and emitted slot sets: holds `member: FirstFinderStageIdentifier`, non-empty bounded (`1..=MAX_DECLARED_SLOT_FORMS`) `BTreeSet`s for each accepted input slot (`accepted_foreground_ingest_forms`, `accepted_deployment_bootstrap_forms`, `accepted_escrow_kem_and_delivery_forms`, `accepted_registration_and_seeding_forms`) and `emitted_output_forms`, `content_byte_limit_policy: ContentByteLimitPolicy` (`Unbounded` in canonical bootstrap), `max_verified_slice_bytes: usize` and `max_frame_bytes: usize`, and non-empty `admitted_origins: BTreeSet<FirstFinderBootstrapOrigin>`.
//!     - Relations, provenance, and inner selections: holds `admitted_intent_actions: BTreeSet<IntentActionKind>` (requiring `RegisterAsset`, `RegisterParameterSet`, `RegisterDeployment`, `RegisterEscrow`, `AddSidecar`, `Mint`, and `Grant`), `cross_slot_relations: BTreeSet<FirstFinderCrossSlotRelation>` (requiring all `FirstFinderCrossSlotRelation::ALL`), `output_inheritance: BTreeSet<FirstFinderOutputInheritanceRule>` (requiring all `FirstFinderOutputInheritanceRule::ALL`), and `inner_family_selections: BTreeSet<FirstFinderInnerFamilySelection>` (requiring all `FirstFinderInnerFamilySelection::ALL`).
//!     - Irreversible finality and refusal declarations: holds `performs_irreversible_side_effect: bool` (`true`), `phase_finality_modes: BTreeMap<FirstFinderBootstrapPhase, FirstFinderStageFinalityMode>` (covering all six phases in `FirstFinderBootstrapPhase::ALL` with each phase's required `Compensable`, `Terminal`, or `Resumable` finality mode), `crash_repetition_policy: FirstFinderStageCrashRepetitionPolicy`, `can_raise_post_admission_refusal: bool`, and `refusal_can_follow_own_effect: bool`.
//! - Uniquely owned secret-free thread-safe validation error `FirstFinderStageDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, with zero shared variant prefix or suffix):
//!   - Identifier and slot-bound variants: `UnknownIdentifierName { domain: FirstFinderStageDeclarationDomain, unrecognized_name: String }`, `UnknownWireCode { domain: FirstFinderStageDeclarationDomain, wire_code: u8 }`, `EmptyDeclaredSlotSet { slot_kind: FirstFinderDeclaredSlotKind }`, `DeclaredSlotSetExceedsMaximum { slot_kind: FirstFinderDeclaredSlotKind, actual_count: usize, max_count: usize }`, `InvalidStreamingFrameBounds { max_verified_slice_bytes: usize, max_frame_bytes: usize, slice_ceiling_bytes: usize, frame_ceiling_bytes: usize }`, and `InvalidOpaqueMediaType { byte_length: usize, max_bytes: usize }`.
//!   - Ingest and bootstrap form variants: `NonUniversalPlaintextRootForm { actual_form: MerkleRootForm }`, `InvalidAttestationSchemePairing { presence: UpstreamAttestationPresence, scheme_id: Option<SignatureSchemeId> }`, `DeploymentIdSingleUseFormMismatch { expected_form: SingleUseFormDescriptor, actual_form: SingleUseFormDescriptor }`, `InvalidCiphertextOrSidecarRootForm { expected_role: MerkleObjectRole, actual_form: MerkleRootForm }`, `CommitmentSchemeDisagreement { ciphertext_scheme: CommitmentSchemeId, sidecar_scheme: CommitmentSchemeId }`, `GeometryWireEncodingMismatch { geometry_encoding: PieceGeometryWireEncoding, group_index_encoding: PieceGeometryWireEncoding }`, `PieceGroupKeyCounterLayoutMismatch { geometry_layout: CounterLayout, key_layout: CounterLayout }`, `NonMemoryOnlyTransientSecret { expected_kind: SecretMaterialKind, actual_form: SecretFormDescriptor }`, and `TrapdoorIntermediatePolicyMismatch { uses_lattice: bool, has_trapdoor_form: bool }`.
//!   - Escrow KEM and self-grant delivery variants: `NonAssetEscrowIdentityScope { actual_scope: IdentityScope }`, `NonCustodyProtectedIssuanceSecret { actual_form: SingleUseFormDescriptor }`, `EscrowCredentialFormDisagreement { parameter_set_form: CredentialForm, mismatched_form: CredentialForm }`, `NonMintWitnessOrigin { actual_origin: WitnessOrigin }`, `IncompatibleSidecarWrapSuite { credential_form: CredentialForm, wrap_suite: SidecarWrapSuiteIdentifier }`,
//!     `IncompatibleFinderEnvelopePublicKeyForm { expected_form: EnvelopePublicKeyFormDescriptor, actual_form: EnvelopePublicKeyFormDescriptor }`, `IncompatibleSelfGrantEnvelopeForm { expected_form: EnvelopeProductFormDescriptor, actual_form: EnvelopeProductFormDescriptor }`, `IncompatibleEnvelopeOrWrapCoinsForm { envelope_form: EnvelopeProductFormDescriptor, wrap_coins_form: WrapCoinsFormDescriptor }`, `SelfGrantStatementRefusesMint { statement_form: DeliveryStatementFormDescriptor }`, `IncompatibleSelfGrantDeliveryForm { expected_proof_form: DeliveryProofFormDescriptor, actual_proof_form: DeliveryProofFormDescriptor }`, and `NonGenesisSelfGrantIntervalForm { actual_form: IntervalIndexFormDescriptor }`.
//!   - Registration and seeding variants: `NonEscrowAuthorityPosture { actual_posture: DeploymentAuthorityPosture }`, `NonEscrowHashCardForm { actual_form: DeploymentHashCardFormDescriptor }`, `DisallowedEscrowContentTermsForm { actual_form: ContentTermsFormDescriptor }`, `NonInitialPqAnchorForm { actual_form: PqKeyCommitmentFormDescriptor }`, `SignedIntentPrincipalFormMismatch { expected_principal_form: PrincipalIdFormDescriptor, actual_principal_form: PrincipalIdFormDescriptor }`, `Caip2NamespaceMismatch { expected_namespace: Caip2ChainNamespace, actual_namespace: Caip2ChainNamespace }`, `InvalidSwarmLocatorScope { expected_scope: SwarmLocatorScope, actual_form: SwarmLocatorForm }`, `SwarmLocatorSchemeDisagreement { ciphertext_scheme: CommitmentSchemeId, sidecar_scheme: CommitmentSchemeId }`, and `NonStageExecutionIdempotencyScope { actual_scope: ExecutionIdempotencyScopeKind }`.
//!   - Plan-parameter variants: `IncompatiblePlanWrapSuite { statement_form: CompatibilityStatementFormDescriptor, wrap_suite: SidecarWrapSuiteIdentifier }` and `CompletionRequiresSelfGrantAndSeeding`.
//!   - Member-declaration finality and completeness variants: `IrreversibleStageMustDeclareIrreversibleEffect`, `IncompletePhaseFinalityMap { missing_phase: FirstFinderBootstrapPhase }`, `DisallowedPhaseFinalityMode { phase: FirstFinderBootstrapPhase, expected_mode: FirstFinderStageFinalityMode, actual_mode: FirstFinderStageFinalityMode }`, `PostEffectRefusalRequiresPostAdmissionRefusal`, `MissingRequiredIntentAction { missing_action: IntentActionKind }`, `MissingRequiredCrossSlotRelation { missing_relation: FirstFinderCrossSlotRelation }`, `MissingRequiredOutputInheritance { missing_rule: FirstFinderOutputInheritanceRule }`, and `MissingRequiredInnerFamily { missing_family: FirstFinderInnerFamilySelection }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   owned-object `<Type>Overrides` and `build_<type>` builders for `OpaqueContentMediaTypeConstructorParams`, `OpaqueContentMediaType`, `ForegroundIngestInputFormConstructorParams`, `ForegroundIngestInputForm`, `DeploymentBootstrapInputFormConstructorParams`, `DeploymentBootstrapInputForm`, `EscrowKemAndDeliveryInputFormConstructorParams`, `EscrowKemAndDeliveryInputForm`, `RegistrationAndSeedingInputFormConstructorParams`, `RegistrationAndSeedingInputForm`, `FirstFinderStagePlanParametersConstructorParams`, `FirstFinderStagePlanParameters`, `FirstFinderStageMemberDeclarationConstructorParams`, and `FirstFinderStageMemberDeclaration`, with zero enum builders on `ContentByteLimitPolicy`, `FirstFinderStageInputForm`, or `FirstFinderStageOutputForm` and zero `port_substitute`.
//!
//! Branches (canonical `Ord` and `ALL` ordering across owned closed-set identifiers and slot form sums):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across `FirstFinderStageIdentifier`, `FirstFinderStageDeclarationDomain`, `FirstFinderStageFinalityMode`, `FirstFinderStageCrashRepetitionPolicy`, `FirstFinderBootstrapPhase`, `FirstFinderRandomnessPolicy`, `FirstFinderEscrowRaceDisposition`, `FirstFinderEscrowHandoverState`, `FirstFinderBootstrapOrigin`, `FirstFinderCheckpointKind`, `FirstFinderDeclaredSlotKind`, `FirstFinderCrossSlotRelation`, `FirstFinderOutputInheritanceRule`, and `FirstFinderInnerFamilySelection`, plus `FirstFinderStageInputForm` and `FirstFinderStageOutputForm` arms, are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`) and orders parameterized slot form sums by variant then fields in declared order.
//!   Dependency: `Ord::cmp` and each closed identifier's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending `wire_code` values and deterministic form-bundle ordering.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` across owned closed identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned identifier enum is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"bootstrap"` for `FirstFinderStageIdentifier::Bootstrap`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique identifier variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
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
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`FirstFinderStageFinalityMode::requires_finalizer_and_compensation`, `is_retried_to_completion_under_key`, and `permits_post_admission_refusal`):
//! - `BRANCH-FINALITY-COMPENSABLE`: Condition: `self` equals `FirstFinderStageFinalityMode::Compensable`.
//!   Decision: exhaustive `match` classifies provisional pre-registration phases as requiring both an idempotent finalizer and an idempotent compensation and permitting post-admission refusal.
//!   Dependency: none.
//!   Outcome: returns `true` for `requires_finalizer_and_compensation` and `permits_post_admission_refusal`, and `false` for `is_retried_to_completion_under_key`.
//! - `BRANCH-FINALITY-TERMINAL`: Condition: `self` equals `FirstFinderStageFinalityMode::Terminal`.
//!   Decision: exhaustive `match` classifies the canonical on-chain race-registration commit point as neither compensable nor retried post-commit and past which bootstrap no longer refuses.
//!   Dependency: none.
//!   Outcome: returns `false` across all three predicates.
//! - `BRANCH-FINALITY-RESUMABLE`: Condition: `self` equals `FirstFinderStageFinalityMode::Resumable`.
//!   Decision: exhaustive `match` classifies post-registration seeding, self-grant, and handover phases as retried idempotently under their key to completion without post-admission refusal or compensation.
//!   Dependency: none.
//!   Outcome: returns `true` for `is_retried_to_completion_under_key`, and `false` for `requires_finalizer_and_compensation` and `permits_post_admission_refusal`.
//!
//! Branches (`FirstFinderBootstrapPhase::finality_mode`, `runs_in_foreground`, and `requires_durable_idempotency_key`):
//! - `BRANCH-PHASE-FOREGROUND-CAS`: Condition: `self` equals `FirstFinderBootstrapPhase::ForegroundCasServe`.
//!   Decision: exhaustive `match` classifies synchronous foreground verified Content Object CAS commit and serve (`FF-01`, `FF-02`) as foreground and `Compensable` with zero asynchronous durable job key required to serve the initiating request.
//!   Dependency: none.
//!   Outcome: returns `FirstFinderStageFinalityMode::Compensable`, `runs_in_foreground() == true`, and `requires_durable_idempotency_key() == false`.
//! - `BRANCH-PHASE-PRE-RACE-COMPENSABLE`: Condition: `self` equals `RegistryDeploymentAllocation` or `KemSetupAndEncryption`.
//!   Decision: exhaustive `match` classifies asynchronous pre-registration `FF-04` `deployment_id` allocation and `CR-05` KEM/encryption/sidecar construction as background durable `Compensable` phases.
//!   Dependency: none.
//!   Outcome: returns `FirstFinderStageFinalityMode::Compensable`, `runs_in_foreground() == false`, and `requires_durable_idempotency_key() == true`.
//! - `BRANCH-PHASE-RACE-TERMINAL`: Condition: `self` equals `FirstFinderBootstrapPhase::EscrowRaceRegistration`.
//!   Decision: exhaustive `match` classifies state-locked canonical winner registration (`FF-05`) as the background durable `Terminal` commit phase.
//!   Dependency: none.
//!   Outcome: returns `FirstFinderStageFinalityMode::Terminal`, `runs_in_foreground() == false`, and `requires_durable_idempotency_key() == true`.
//! - `BRANCH-PHASE-POST-RACE-RESUMABLE`: Condition: `self` equals `PersistentSeedAndSelfGrant` or `EscrowCustodyHandover`.
//!   Decision: exhaustive `match` classifies post-registration seeding, self-grant mint (`FF-07`), and acknowledged escrow custody handover (`FF-06`) as background durable `Resumable` phases.
//!   Dependency: none.
//!   Outcome: returns `FirstFinderStageFinalityMode::Resumable`, `runs_in_foreground() == false`, and `requires_durable_idempotency_key() == true`.
//!
//! Branches (`FirstFinderRandomnessPolicy`, `FirstFinderEscrowRaceDisposition`, and `FirstFinderEscrowHandoverState` predicates):
//! - `BRANCH-RANDOMNESS-CSPRNG-ONLY`: Condition: `self` equals `FirstFinderRandomnessPolicy::CsprngOnly`.
//!   Decision: exhaustive `match` enforces cryptographic random-source draws (`CR-05`, `FF-04`) and forbids public-material or publisher-seed derivation.
//!   Dependency: none.
//!   Outcome: returns `true` for `requires_entropy_port_draw` and `forbids_public_or_seed_derivation`.
//! - `BRANCH-RACE-DISPOSITION-WINNER`: Condition: `self` equals `FirstFinderEscrowRaceDisposition::CanonicalWinner`.
//!   Decision: exhaustive `match` marks the canonical race winner (`FF-05`, `FF-06`) as retaining its escrow issuance secret without loser scrub.
//!   Dependency: none.
//!   Outcome: returns `retains_escrow_issuance_secret() == true` and `requires_loser_material_zeroization() == false`.
//! - `BRANCH-RACE-DISPOSITION-LOSER-ZEROIZED`: Condition: `self` equals `FirstFinderEscrowRaceDisposition::RaceLoserZeroizedAndResolved`.
//!   Decision: exhaustive `match` marks a race loser (`FF-05`) as requiring full zeroization of ciphertext, sidecar, issuance secret, derivatives, and buffered keystream before resolving the canonical winner.
//!   Dependency: none.
//!   Outcome: returns `retains_escrow_issuance_secret() == false` and `requires_loser_material_zeroization() == true`.
//! - `BRANCH-HANDOVER-RETAINED-AWAITING-CLAIM`: Condition: `self` equals `FirstFinderEscrowHandoverState::RetainedAwaitingClaim`.
//!   Decision: exhaustive `match` forbids premature erasure of the winning First Finder's escrow issuance secret prior to acknowledged claimant handover (`FF-06`).
//!   Dependency: none.
//!   Outcome: returns `permits_issuance_secret_erasure() == false`.
//! - `BRANCH-HANDOVER-ACKNOWLEDGED-ERASED`: Condition: `self` equals `FirstFinderEscrowHandoverState::HandoverAcknowledgedErased`.
//!   Decision: exhaustive `match` admits issuance-secret erasure strictly after acknowledged claimant handover (`FF-06`).
//!   Dependency: none.
//!   Outcome: returns `permits_issuance_secret_erasure() == true`.
//!
//! Branches (`ContentByteLimitPolicy` and `OpaqueContentMediaType::try_new`):
//! - `BRANCH-CONTENT-BYTE-LIMIT-POLICY-ADMISSION`: Condition: `admits_object_bytes`, `is_within_policy`, and `max_object_bytes` are queried on `ContentByteLimitPolicy::Unbounded` and `ContentByteLimitPolicy::Bounded { max_object_bytes }`.
//!   Decision: `Unbounded` admits every `u64` including `0` and `u64::MAX`, `Bounded` admits `0..=max_object_bytes.get()`, and `is_within_policy` enforces monotonic narrowing (`Bounded` within `Unbounded` or larger `Bounded`, refusing `Unbounded` against `Bounded`).
//!   Dependency: none.
//!   Outcome: returns deterministic boolean admission results and optional `NonZeroU64` ceiling.
//! - `BRANCH-OPAQUE-MEDIA-TYPE-INVALID`: Condition: `params.media_type` is empty, exceeds `MAX_FIRST_FINDER_MEDIA_TYPE_BYTES` (`128`), lacks a single `'/'` separator, or violates RFC 6838 `restricted-name "/" restricted-name` ASCII grammar.
//!   Decision: validates bounded structural RFC 6838 syntax without branching on media-type semantics (`FF-01`, `FF-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::InvalidOpaqueMediaType { byte_length, max_bytes: MAX_FIRST_FINDER_MEDIA_TYPE_BYTES })`.
//! - `BRANCH-OPAQUE-MEDIA-TYPE-VALID`: Condition: `params.media_type` lies within `1..=MAX_FIRST_FINDER_MEDIA_TYPE_BYTES` and matches RFC 6838 `restricted-name "/" restricted-name` ASCII grammar.
//!   Decision: admits the opaque pass-through media-type descriptor without semantic inspection (`FF-01`, `FF-02`).
//!   Dependency: none.
//!   Outcome: returns `Ok(OpaqueContentMediaType)`.
//!
//! Branches (`ForegroundIngestInputForm::try_new`):
//! - `BRANCH-FOREGROUND-INGEST-NON-UNIVERSAL-ROOT`: Condition: `params.plaintext_root_form` is not `MerkleRootForm::PlaintextPublic { .. }`.
//!   Decision: rejects any non-`PlaintextPublic` root form because First Finder CAS commit and asset registration require universal `CT-MERKLE-512-4K-V1` `asset_root` (`FF-01`, `FF-02`, `FF-04`).
//!   Dependency: `MerkleRootForm::role` and `MerkleRootForm::disclosure_mode` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::NonUniversalPlaintextRootForm { actual_form: params.plaintext_root_form })`.
//! - `BRANCH-FOREGROUND-INGEST-ATTESTATION-PAIRING-MISMATCH`: Condition: `(params.upstream_attestation_presence, params.attestation_scheme)` is neither `(UpstreamAttestationPresence::SignedSourceStatement, Some(SignatureSchemeId::EcdsaP256))` nor `(UpstreamAttestationPresence::RecordedAbsence, None)`.
//!   Decision: refuses missing or non-`EcdsaP256` schemes on signed upstream release attestations and refuses extraneous scheme declarations on recorded-absence registrations (`FF-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::InvalidAttestationSchemePairing { presence: params.upstream_attestation_presence, scheme_id: params.attestation_scheme })`.
//! - `BRANCH-FOREGROUND-INGEST-STREAMING-BOUNDS-INVALID`: Condition: `params.max_verified_slice_bytes` is `0` or `> MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES` (`1 MiB`), `params.max_frame_bytes` is `0` or `> MAX_FIRST_FINDER_FRAME_BYTES` (`2 MiB`), or `params.max_verified_slice_bytes > params.max_frame_bytes`.
//!   Decision: rejects zero, inverted, or over-ceiling streaming verified-slice and wire/IPC frame limits ahead of foreground streaming CAS staging while imposing zero logical-object cap beyond `u64` Merkle framing (`FF-01`, `FF-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::InvalidStreamingFrameBounds { max_verified_slice_bytes, max_frame_bytes, slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES, frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES })`.
//! - `BRANCH-FOREGROUND-INGEST-VALID`: Condition: `plaintext_root_form` is `MerkleRootForm::PlaintextPublic { .. }`, attestation presence and scheme pair validly, and streaming slice/frame ceilings lie in `1..=MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES` and `max_verified_slice_bytes..=MAX_FIRST_FINDER_FRAME_BYTES`.
//!   Decision: admits the foreground ingest input slot form.
//!   Dependency: none.
//!   Outcome: returns `Ok(ForegroundIngestInputForm)`.
//!
//! Branches (`DeploymentBootstrapInputForm::try_new`):
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-SINGLE-USE-ID-MISMATCH`: Condition: `params.deployment_id_single_use_form != params.deployment_id_form.single_use_form_descriptor()`.
//!   Decision: refuses registry `deployment_id` declarations whose single-use wrapper form diverges from `DeploymentIdFormDescriptor::single_use_form_descriptor` (`FF-04`).
//!   Dependency: `DeploymentIdFormDescriptor::single_use_form_descriptor` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::DeploymentIdSingleUseFormMismatch { expected_form, actual_form: params.deployment_id_single_use_form })`.
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-ROOT-OR-GEOMETRY-MISMATCH`: Condition: `ciphertext_root_form` is not `MerkleRootForm::Ciphertext { .. }`, `sidecar_root_form` is not `MerkleRootForm::Sidecar { .. }`, their `CommitmentSchemeId` values disagree, `group_index_form.wire_encoding() != piece_geometry_form.wire_encoding()`, or `piece_group_key_form.counter_layout() != piece_geometry_form.counter_layout()`.
//!   Decision: enforces Option C1 per-deployment ciphertext/sidecar Merkle scheme alignment and `AES-256-CTR` piece-group geometry and counter-layout alignment (`FF-04`, `CR-05`).
//!   Dependency: `MerkleRootForm::role`, `MerkleRootForm::scheme_id`, `PieceGeometryForm::wire_encoding`, `PieceGeometryForm::counter_layout`, `GroupIndexForm::wire_encoding`, and `PieceGroupKeyFormDescriptor::counter_layout`.
//!   Outcome: returns `Err(InvalidCiphertextOrSidecarRootForm | CommitmentSchemeDisagreement | GeometryWireEncodingMismatch | PieceGroupKeyCounterLayoutMismatch)`.
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-SECRET-HYGIENE-REFUSED`: Condition: `entropy_draw_secret_form`, `piece_group_key_secret_form`, or `cipher_state_secret_form` does not carry its required `MemoryOnly` `SecretMaterialKind` (`EntropyDraw`, `PieceGroupKey`, `CipherState`), or `trapdoor_intermediate_secret_form` disagrees with `compatibility_statement_form.uses_lattice_algebra()` or is not `MemoryOnly` `TrapdoorSetupIntermediate`.
//!   Decision: enforces `CR-05` and `FF-05` memory-only ephemeral zeroize-on-drop secret custody for CSPRNG draws, encryptor `k_j`, cipher keystream state, and `[MP12]` `R_Z` trapdoor intermediates.
//!   Dependency: `SecretFormDescriptor::material_kind`, `SecretFormDescriptor::custody_class`, and `CompatibilityStatementFormDescriptor::uses_lattice_algebra`.
//!   Outcome: returns `Err(NonMemoryOnlyTransientSecret | TrapdoorIntermediatePolicyMismatch)`.
//! - `BRANCH-DEPLOYMENT-BOOTSTRAP-VALID`: Condition: single-use `deployment_id`, Option C1 Merkle roots, piece geometry, counter layout, `CsprngOnly` randomness policy, and `MemoryOnly` transient secret descriptors all satisfy every invariant.
//!   Decision: admits the deployment bootstrap input slot form.
//!   Dependency: none.
//!   Outcome: returns `Ok(DeploymentBootstrapInputForm)`.
//!
//! Branches (`EscrowKemAndDeliveryInputForm::try_new`):
//! - `BRANCH-ESCROW-KEM-NON-ASSET-SCOPE`: Condition: `params.parameter_set_form.identity_scope() != IdentityScope::Asset`.
//!   Decision: refuses entitlement-scoped suites for First Finder escrow bootstrap because escrow deployments must admit holder-assisted asset-scope grants (`FF-06`, `FF-07`).
//!   Dependency: `ParameterSetFormDescriptor::identity_scope` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::NonAssetEscrowIdentityScope { actual_scope })`.
//! - `BRANCH-ESCROW-KEM-ISSUANCE-CUSTODY-REFUSED`: Condition: `params.issuance_secret_custody_form` is not `SingleUseFormDescriptor::AssetScoped { secret_form }` with `secret_form.material_kind() == SecretMaterialKind::IssuanceSecret` and `secret_form.custody_class() == SecretCustodyClass::CustodyProtected`.
//!   Decision: refuses non-asset-scoped, non-issuance-secret, or memory-only issuance-secret custody forms because the winning First Finder must retain the escrow issuance secret under protected key custody until acknowledged claimant handover (`FF-06`).
//!   Dependency: `SingleUseFormDescriptor::scope`, `SingleUseFormDescriptor::material_kind`, and `SingleUseFormDescriptor::custody_class` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::NonCustodyProtectedIssuanceSecret { actual_form: params.issuance_secret_custody_form })`.
//! - `BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH`: Condition: `issuance_secret_form`, `credential_product_form`, `reissue_witness_form`, `capsule_form`, `encapsulated_key_form`, `sidecar_entry_form`, or `self_grant_statement_form` disagrees with `parameter_set_form.credential_form()`, `reissue_witness_form.witness_origin() != WitnessOrigin::MintIssuance`, `wrapped_piece_group_key_form.wrap_suite() != sidecar_entry_form.wrap_suite()`,
//!   `finder_envelope_public_key_form != EnvelopePublicKeyFormDescriptor::from_algebra(EnvelopeAlgebraIdentifier::for_credential_form(credential_form))`, `self_grant_envelope_form != EnvelopeProductFormDescriptor::from_credential_form(credential_form)`, `self_grant_wrap_coins_form.envelope_form() != self_grant_envelope_form`, `!self_grant_statement_form.admits_purpose(DeliveryPurpose::Mint)`, `self_grant_proof_form != self_grant_statement_form.expected_proof_form()`, or `self_grant_interval_form != IntervalIndexFormDescriptor::GenesisZero`.
//!   Decision: verifies end-to-end cryptographic suite, `O(1)` sidecar wrap, and genesis-interval self-grant mint delivery alignment (`FF-04`, `FF-07`, `CR-05`).
//!   Dependency: credential, capsule, envelope, and delivery-statement descriptor projections across [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::delivery_statements`].
//!   Outcome: returns `Err(EscrowCredentialFormDisagreement | NonMintWitnessOrigin | IncompatibleSidecarWrapSuite | IncompatibleFinderEnvelopePublicKeyForm | IncompatibleSelfGrantEnvelopeForm | IncompatibleEnvelopeOrWrapCoinsForm | SelfGrantStatementRefusesMint | IncompatibleSelfGrantDeliveryForm | NonGenesisSelfGrantIntervalForm)`.
//! - `BRANCH-ESCROW-KEM-VALID`: Condition: asset-scoped escrow KEM forms, `CustodyProtected` `AssetScoped` issuance-secret custody, `O(1)` sidecar wrap forms, and genesis-zero self-grant mint delivery forms all align.
//!   Decision: admits the escrow KEM and self-grant delivery input slot form.
//!   Dependency: none.
//!   Outcome: returns `Ok(EscrowKemAndDeliveryInputForm)`.
//!
//! Branches (`RegistrationAndSeedingInputForm::try_new`):
//! - `BRANCH-REGISTRATION-NON-ESCROW-POSTURE-OR-CARD`: Condition: `authority_posture != DeploymentAuthorityPosture::FirstFinderEscrow`, `hash_card_form != DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic`, or `content_terms_form != ContentTermsFormDescriptor::RightsHolder`.
//!   Decision: refuses explicit-publisher postures, confidential/project-package hash cards, or disallowed content terms on `$0.00` public First Finder escrow registrations (`FF-05`, `FF-06`, `FF-07`).
//!   Dependency: `DeploymentHashCardFormDescriptor::admits_content_terms_form` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(NonEscrowAuthorityPosture | NonEscrowHashCardForm | DisallowedEscrowContentTermsForm)`.
//! - `BRANCH-REGISTRATION-ANCHOR-OR-INTENT-MISMATCH`: Condition: `authority_pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`, `signed_intent_form.principal_form() != principal_form`, or `caip2_namespace != signed_intent_form.caip2_namespace()`.
//!   Decision: enforces Day-1 initial `ML-DSA-87` anchor form and `CAIP-2`/principal-width alignment on signed escrow registration and self-grant intents (`FF-01`, `FF-04`, `FF-07`).
//!   Dependency: `SignedIntentFormDescriptor::principal_form` and `SignedIntentFormDescriptor::caip2_namespace` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(NonInitialPqAnchorForm | SignedIntentPrincipalFormMismatch | Caip2NamespaceMismatch)`.
//! - `BRANCH-REGISTRATION-LOCATOR-OR-IDEMPOTENCY-MISMATCH`: Condition: `ciphertext_locator_form.scope() != SwarmLocatorScope::DeploymentCiphertext`, `sidecar_locator_form.scope() != SwarmLocatorScope::DeploymentSidecar`, `ciphertext_locator_form.scheme_id() != sidecar_locator_form.scheme_id()`, or `idempotency_scope != ExecutionIdempotencyScopeKind::StageExecution`.
//!   Decision: enforces persistent ciphertext and sidecar locator scopes, shared Option C1 scheme alignment (`FF-07`, `FF-08`), and stage-execution durable idempotency scope (`FF-03`).
//!   Dependency: `SwarmLocatorForm::scope` and `SwarmLocatorForm::scheme_id` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(InvalidSwarmLocatorScope | SwarmLocatorSchemeDisagreement | NonStageExecutionIdempotencyScope)`.
//! - `BRANCH-REGISTRATION-VALID`: Condition: escrow posture, `$0.00` public hash card, initial `ML-DSA-87` anchor, aligned signed intent and `CAIP-2` namespace, aligned ciphertext/sidecar locators, and durable stage-execution idempotency settings all hold.
//!   Decision: admits the registration and seeding input slot form.
//!   Dependency: none.
//!   Outcome: returns `Ok(RegistrationAndSeedingInputForm)`.
//!
//! Branches (`FirstFinderStagePlanParameters::try_new`):
//! - `BRANCH-PLAN-PARAMS-STREAMING-BOUNDS-INVALID`: Condition: `params.max_verified_slice_bytes` is `0` or `> MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES`, `params.max_frame_bytes` is `0` or `> MAX_FIRST_FINDER_FRAME_BYTES`, or `params.max_verified_slice_bytes > params.max_frame_bytes`.
//!   Decision: refuses zero, inverted, or over-ceiling plan streaming slice/frame ceilings.
//!   Dependency: none.
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::InvalidStreamingFrameBounds { max_verified_slice_bytes, max_frame_bytes, slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES, frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES })`.
//! - `BRANCH-PLAN-PARAMS-CHAIN-INTENT-MISMATCH`: Condition: `params.signed_intent_form.principal_form() != params.chain_forms.principal_form()` or `params.wrap_suite == SidecarWrapSuiteIdentifier::Blake3KeyedClassical` while `params.compatibility_statement_form.uses_lattice_algebra()`.
//!   Decision: refuses mismatched chain-principal/signed-intent forms and refuses classical `Blake3KeyedClassical` sidecar wrapping on post-quantum or hybrid lattice suites (`FF-04`, `FF-07`).
//!   Dependency: `SuiteChainFormsIdentifier::principal_form`, `SignedIntentFormDescriptor::principal_form`, and `CompatibilityStatementFormDescriptor::uses_lattice_algebra`.
//!   Outcome: returns `Err(SignedIntentPrincipalFormMismatch | IncompatiblePlanWrapSuite)`.
//! - `BRANCH-PLAN-PARAMS-INCOMPLETE-COMPLETION-POLICY`: Condition: `!params.require_self_grant_on_completion` or `!params.require_persistent_seeding_on_completion`.
//!   Decision: refuses any plan attempting to mark First Finder bootstrap complete without persistent ciphertext/sidecar seeding and the finder's self-grant mint (`FF-07`, `FF-08`).
//!   Dependency: none.
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::CompletionRequiresSelfGrantAndSeeding)`.
//! - `BRANCH-PLAN-PARAMS-VALID`: Condition: streaming slice/frame ceilings, chain-intent alignment, wrap-suite compatibility, and mandatory seeding plus self-grant completion flags all hold.
//!   Decision: admits `FirstFinderStagePlanParameters`.
//!   Dependency: none.
//!   Outcome: returns `Ok(FirstFinderStagePlanParameters)`.
//!
//! Branches (`FirstFinderStageMemberDeclaration::try_new`):
//! - `BRANCH-MEMBER-DECL-EMPTY-OR-OVERSIZED-SLOT-SET`: Condition: any declared slot-form or metadata `BTreeSet` is empty or exceeds `MAX_DECLARED_SLOT_FORMS`.
//!   Decision: refuses empty or unbounded static declarations ahead of DAG fold admission.
//!   Dependency: none.
//!   Outcome: returns `Err(EmptyDeclaredSlotSet { slot_kind } | DeclaredSlotSetExceedsMaximum { slot_kind, actual_count, max_count: MAX_DECLARED_SLOT_FORMS })`.
//! - `BRANCH-MEMBER-DECL-STREAMING-BOUNDS-INVALID`: Condition: `params.max_verified_slice_bytes` is `0` or `> MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES`, `params.max_frame_bytes` is `0` or `> MAX_FIRST_FINDER_FRAME_BYTES`, or `params.max_verified_slice_bytes > params.max_frame_bytes`.
//!   Decision: refuses zero, inverted, or over-ceiling member streaming slice/frame ceilings.
//!   Dependency: none.
//!   Outcome: returns `Err(FirstFinderStageDeclarationError::InvalidStreamingFrameBounds { max_verified_slice_bytes, max_frame_bytes, slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES, frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES })`.
//! - `BRANCH-MEMBER-DECL-IRREVERSIBLE-OR-FINALITY-VIOLATION`: Condition: `!params.performs_irreversible_side_effect`, `params.phase_finality_modes` omits any phase in `FirstFinderBootstrapPhase::ALL`, any phase maps to a finality mode other than `phase.finality_mode()`, or `params.refusal_can_follow_own_effect && !params.can_raise_post_admission_refusal`.
//!   Decision: enforces write-path irreversible stage identity, exact `Compensable`/`Terminal`/`Resumable` finality ordering across all six First Finder bootstrap phases (`FF-03`, `FF-05`, `FF-06`, `FF-07`), and refusal-declaration consistency.
//!   Dependency: `FirstFinderBootstrapPhase::ALL` and `FirstFinderBootstrapPhase::finality_mode`.
//!   Outcome: returns `Err(IrreversibleStageMustDeclareIrreversibleEffect | IncompletePhaseFinalityMap | DisallowedPhaseFinalityMode | PostEffectRefusalRequiresPostAdmissionRefusal)`.
//! - `BRANCH-MEMBER-DECL-MISSING-REQUIRED-RELATIONS-OR-FAMILIES`: Condition: `admitted_intent_actions` omits any required escrow action (`RegisterAsset`, `RegisterParameterSet`, `RegisterDeployment`, `RegisterEscrow`, `AddSidecar`, `Mint`, `Grant`), `cross_slot_relations` omits any variant of `FirstFinderCrossSlotRelation::ALL`, `output_inheritance` omits any variant of `FirstFinderOutputInheritanceRule::ALL`, or `inner_family_selections` omits any variant of `FirstFinderInnerFamilySelection::ALL`.
//!   Decision: refuses incomplete member declarations so pre-fold DAG cycle checks, acceptance checks, and output provenance tracking never miss a declared dependency or invariant.
//!   Dependency: `FirstFinderCrossSlotRelation::ALL`, `FirstFinderOutputInheritanceRule::ALL`, and `FirstFinderInnerFamilySelection::ALL`.
//!   Outcome: returns `Err(MissingRequiredIntentAction | MissingRequiredCrossSlotRelation | MissingRequiredOutputInheritance | MissingRequiredInnerFamily)`.
//! - `BRANCH-MEMBER-DECL-VALID`: Condition: all slot sets are non-empty and bounded, streaming slice/frame ceilings are valid, irreversible and per-phase `Compensable`/`Terminal`/`Resumable` finality declarations hold, and all required intent actions, cross-slot relations, output-inheritance rules, and inner family selections are present.
//!   Decision: admits `FirstFinderStageMemberDeclaration`.
//!   Dependency: none.
//!   Outcome: returns `Ok(FirstFinderStageMemberDeclaration)`.
//!
//! Branches (`FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration`):
//! - `BRANCH-CANONICAL-BOOTSTRAP-DECLARATION`: Condition: caller requests the static canonical member declaration for `FirstFinderStageIdentifier::Bootstrap`.
//!   Decision: constructs the complete, bounded, validated declaration covering all admitted First Finder `ForegroundIngestInputForm`, `DeploymentBootstrapInputForm`, `EscrowKemAndDeliveryInputForm`, `RegistrationAndSeedingInputForm`, and `FirstFinderStageOutputForm` forms across both `DirectOnMiss` and `ExplicitPublisherDependencyClosure` origins (`FF-01` to `FF-09`, `CR-05`), all six phases with `Compensable`/`Terminal`/`Resumable` finality modes, `LeaseFencedReconcileByKey` crash-repetition policy, and all required relations, inheritance rules, intent actions, and inner families without fallible panics.
//!   Dependency: `FirstFinderBootstrapPhase::ALL`, `FirstFinderBootstrapPhase::finality_mode`, `FirstFinderCrossSlotRelation::ALL`, `FirstFinderOutputInheritanceRule::ALL`, and `FirstFinderInnerFamilySelection::ALL`.
//!   Outcome: returns the canonical `FirstFinderStageMemberDeclaration` for `FirstFinderStageIdentifier::Bootstrap`.
//!
//! Branches (`FirstFinderStageDeclarationError::fmt` for `std::fmt::Display`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `FirstFinderStageDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders a deterministic diagnostic message solely from closed identifier canonical spellings (`name()`), form descriptors, and integer bounds with zero raw secret bytes.
//!   Dependency: each closed identifier's `name()` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.

mod canonical_forms;
mod error_fmt;
mod identifiers;
mod identifiers_lifecycle;
mod identifiers_slots;
mod interface;
mod interface_error;
mod interface_forms;
mod interface_identifiers;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_forms;
#[cfg(any(test, feature = "test-support"))]
mod mock_ingest_and_bootstrap;
mod plan_and_declaration;
mod slot_forms;
mod slot_forms_escrow;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_canonical_declaration;
#[cfg(test)]
mod test_error_display;
#[cfg(test)]
mod test_escrow_and_registration;
#[cfg(test)]
mod test_plan_and_declaration;
#[cfg(test)]
mod test_registration_and_seeding;
#[cfg(test)]
mod test_slot_forms;

pub use self::interface::{
    ContentByteLimitPolicy, DeploymentBootstrapInputForm,
    DeploymentBootstrapInputFormConstructorParams, DeploymentBootstrapInputFormReturn,
    EscrowKemAndDeliveryInputForm, EscrowKemAndDeliveryInputFormConstructorParams,
    EscrowKemAndDeliveryInputFormReturn, FirstFinderBootstrapOrigin,
    FirstFinderBootstrapOriginAdmissionReturn, FirstFinderBootstrapPhase,
    FirstFinderBootstrapPhaseAdmissionReturn, FirstFinderCheckpointKind,
    FirstFinderCheckpointKindAdmissionReturn, FirstFinderCrossSlotRelation,
    FirstFinderCrossSlotRelationAdmissionReturn, FirstFinderDeclaredSlotKind,
    FirstFinderDeclaredSlotKindAdmissionReturn, FirstFinderEscrowHandoverState,
    FirstFinderEscrowHandoverStateAdmissionReturn, FirstFinderEscrowRaceDisposition,
    FirstFinderEscrowRaceDispositionAdmissionReturn, FirstFinderInnerFamilySelection,
    FirstFinderInnerFamilySelectionAdmissionReturn, FirstFinderOutputInheritanceRule,
    FirstFinderOutputInheritanceRuleAdmissionReturn, FirstFinderRandomnessPolicy,
    FirstFinderRandomnessPolicyAdmissionReturn, FirstFinderStageCrashRepetitionPolicy,
    FirstFinderStageCrashRepetitionPolicyAdmissionReturn, FirstFinderStageDeclarationDomain,
    FirstFinderStageDeclarationDomainAdmissionReturn, FirstFinderStageDeclarationError,
    FirstFinderStageFinalityMode, FirstFinderStageFinalityModeAdmissionReturn,
    FirstFinderStageIdentifier, FirstFinderStageIdentifierAdmissionReturn,
    FirstFinderStageInputForm, FirstFinderStageMemberDeclaration,
    FirstFinderStageMemberDeclarationConstructorParams, FirstFinderStageMemberDeclarationReturn,
    FirstFinderStageOutputForm, FirstFinderStagePlanParameters,
    FirstFinderStagePlanParametersConstructorParams, FirstFinderStagePlanParametersReturn,
    ForegroundIngestInputForm, ForegroundIngestInputFormConstructorParams,
    ForegroundIngestInputFormReturn, MAX_DECLARED_SLOT_FORMS, MAX_FIRST_FINDER_FRAME_BYTES,
    MAX_FIRST_FINDER_MEDIA_TYPE_BYTES, MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
    OpaqueContentMediaType, OpaqueContentMediaTypeConstructorParams, OpaqueContentMediaTypeReturn,
    RegistrationAndSeedingInputForm, RegistrationAndSeedingInputFormConstructorParams,
    RegistrationAndSeedingInputFormReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeploymentBootstrapInputFormConstructorParamsOverrides, DeploymentBootstrapInputFormOverrides,
    EscrowKemAndDeliveryInputFormConstructorParamsOverrides,
    EscrowKemAndDeliveryInputFormOverrides,
    FirstFinderStageMemberDeclarationConstructorParamsOverrides,
    FirstFinderStageMemberDeclarationOverrides,
    FirstFinderStagePlanParametersConstructorParamsOverrides,
    FirstFinderStagePlanParametersOverrides, ForegroundIngestInputFormConstructorParamsOverrides,
    ForegroundIngestInputFormOverrides, OpaqueContentMediaTypeConstructorParamsOverrides,
    OpaqueContentMediaTypeOverrides, RegistrationAndSeedingInputFormConstructorParamsOverrides,
    RegistrationAndSeedingInputFormOverrides, build_deployment_bootstrap_input_form,
    build_deployment_bootstrap_input_form_constructor_params,
    build_escrow_kem_and_delivery_input_form,
    build_escrow_kem_and_delivery_input_form_constructor_params,
    build_first_finder_stage_member_declaration,
    build_first_finder_stage_member_declaration_constructor_params,
    build_first_finder_stage_plan_parameters,
    build_first_finder_stage_plan_parameters_constructor_params,
    build_foreground_ingest_input_form, build_foreground_ingest_input_form_constructor_params,
    build_opaque_content_media_type, build_opaque_content_media_type_constructor_params,
    build_registration_and_seeding_input_form,
    build_registration_and_seeding_input_form_constructor_params,
};
