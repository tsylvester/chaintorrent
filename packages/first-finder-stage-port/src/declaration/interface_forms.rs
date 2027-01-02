//! Closed bounded input/output slot form descriptors, plan parameters, static member declaration, constructor parameter records, and return aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRootForm};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm, PieceGeometryForm};
use protocol_products::swarm_locators::SwarmLocatorForm;

use super::interface_error::FirstFinderStageDeclarationError;
use super::interface_identifiers::{
    ContentByteLimitPolicy, FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase,
    FirstFinderCrossSlotRelation, FirstFinderInnerFamilySelection,
    FirstFinderOutputInheritanceRule, FirstFinderRandomnessPolicy,
    FirstFinderStageCrashRepetitionPolicy, FirstFinderStageFinalityMode,
    FirstFinderStageIdentifier,
};

/// Constructor parameters for [`ForegroundIngestInputForm::try_new`] (`FF-01`, `FF-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ForegroundIngestInputFormConstructorParams {
    /// Universal `CT-MERKLE-512-4K-V1` plaintext root form (`MerkleRootForm::PlaintextPublic`).
    pub plaintext_root_form: MerkleRootForm,
    /// Explicit upstream release-attestation presence classification.
    pub upstream_attestation_presence: UpstreamAttestationPresence,
    /// Required `Some(SignatureSchemeId::EcdsaP256)` for `SignedSourceStatement` and `None` for `RecordedAbsence`.
    pub attestation_scheme: Option<SignatureSchemeId>,
    /// Adapter-configured logical `u64` Content Object byte-limit policy (`0`-byte objects valid; zero arbitrary core cap).
    pub content_byte_limit_policy: ContentByteLimitPolicy,
    /// Bounded streaming verified-slice byte ceiling in `1..=MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES` (`<= 1 MiB`).
    pub max_verified_slice_bytes: usize,
    /// Bounded wire/IPC frame byte ceiling in `max_verified_slice_bytes..=MAX_FIRST_FINDER_FRAME_BYTES` (`<= 2 MiB`).
    pub max_frame_bytes: usize,
}

/// Two-arm return alias for [`ForegroundIngestInputForm::try_new`].
pub type ForegroundIngestInputFormReturn =
    Result<ForegroundIngestInputForm, FirstFinderStageDeclarationError>;

/// Validated foreground streaming Content Object ingest and CAS commit input slot form (`FF-01`, `FF-02`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, FF-02, BRANCH-FOREGROUND-INGEST-VALID
/// // Contract: ForegroundIngestInputForm::try_new admits PlaintextPublic root form, SignedSourceStatement paired with EcdsaP256, ContentByteLimitPolicy::Unbounded, and bounded <= 1 MiB slice / <= 2 MiB frame ceilings.
/// // Arrange: ForegroundIngestInputFormConstructorParams with PlaintextPublic (EvmAbi), SignedSourceStatement, Some(EcdsaP256), Unbounded policy, and canonical slice/frame ceilings.
/// // Act: construct ForegroundIngestInputForm via try_new and read its accessors.
/// // Assert: construction succeeds and accessors return the validated fields unchanged.
/// use first_finder_stage_port::declaration::{
///     ContentByteLimitPolicy, FirstFinderStageDeclarationError, ForegroundIngestInputForm,
///     ForegroundIngestInputFormConstructorParams, MAX_FIRST_FINDER_FRAME_BYTES,
///     MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
/// };
/// use protocol_products::compatibility_suite::UpstreamAttestationPresence;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};
///
/// // Arrange
/// let root_form = MerkleRootForm::PlaintextPublic {
///     codec_kind: MerkleCodecKind::EvmAbi,
/// };
/// let params = ForegroundIngestInputFormConstructorParams {
///     plaintext_root_form: root_form,
///     upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
///     attestation_scheme: Some(SignatureSchemeId::EcdsaP256),
///     content_byte_limit_policy: ContentByteLimitPolicy::Unbounded,
///     max_verified_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
///     max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
/// };
///
/// // Act
/// let form = ForegroundIngestInputForm::try_new(params)?;
///
/// // Assert
/// assert_eq!(form.plaintext_root_form(), root_form);
/// assert_eq!(
///     form.upstream_attestation_presence(),
///     UpstreamAttestationPresence::SignedSourceStatement
/// );
/// assert_eq!(form.attestation_scheme(), Some(SignatureSchemeId::EcdsaP256));
/// assert_eq!(form.content_byte_limit_policy(), ContentByteLimitPolicy::Unbounded);
/// assert_eq!(form.max_verified_slice_bytes(), MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES);
/// assert_eq!(form.max_frame_bytes(), MAX_FIRST_FINDER_FRAME_BYTES);
/// # Ok::<(), FirstFinderStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ForegroundIngestInputForm {
    pub(super) plaintext_root_form: MerkleRootForm,
    pub(super) upstream_attestation_presence: UpstreamAttestationPresence,
    pub(super) attestation_scheme: Option<SignatureSchemeId>,
    pub(super) content_byte_limit_policy: ContentByteLimitPolicy,
    pub(super) max_verified_slice_bytes: usize,
    pub(super) max_frame_bytes: usize,
}

/// Constructor parameters for [`DeploymentBootstrapInputForm::try_new`] (`FF-04`, `FF-05`, `FF-09`, `CR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeploymentBootstrapInputFormConstructorParams {
    /// Bootstrap trigger origin (`DirectOnMiss` or `ExplicitPublisherDependencyClosure`).
    pub origin: FirstFinderBootstrapOrigin,
    /// Declared compatibility-statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Registry-assigned deployment identifier product form descriptor (`FF-04`).
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Single-use wrapper form descriptor matching `deployment_id_form.single_use_form_descriptor()`.
    pub deployment_id_single_use_form: SingleUseFormDescriptor,
    /// Piece-geometry product form descriptor.
    pub piece_geometry_form: PieceGeometryForm,
    /// Piece-group index form descriptor matching `piece_geometry_form.wire_encoding()`.
    pub group_index_form: GroupIndexForm,
    /// Ciphertext Merkle root form descriptor (`MerkleObjectRole::Ciphertext`).
    pub ciphertext_root_form: MerkleRootForm,
    /// Sidecar Merkle root form descriptor (`MerkleObjectRole::Sidecar` sharing ciphertext scheme).
    pub sidecar_root_form: MerkleRootForm,
    /// Cryptographic randomness policy (`CsprngOnly`).
    pub randomness_policy: FirstFinderRandomnessPolicy,
    /// Symmetric piece-group key form descriptor matching `piece_geometry_form.counter_layout()`.
    pub piece_group_key_form: PieceGroupKeyFormDescriptor,
    /// Memory-only CSPRNG entropy draw secret descriptor.
    pub entropy_draw_secret_form: SecretFormDescriptor,
    /// Memory-only ephemeral piece-group key `k_j` secret descriptor (`CR-05`).
    pub piece_group_key_secret_form: SecretFormDescriptor,
    /// Memory-only symmetric cipher state secret descriptor (`CR-05`).
    pub cipher_state_secret_form: SecretFormDescriptor,
    /// Memory-only `[MP12]` `R_Z` trapdoor intermediate descriptor required iff `compatibility_statement_form.uses_lattice_algebra()`.
    pub trapdoor_intermediate_secret_form: Option<SecretFormDescriptor>,
}

/// Two-arm return alias for [`DeploymentBootstrapInputForm::try_new`].
pub type DeploymentBootstrapInputFormReturn =
    Result<DeploymentBootstrapInputForm, FirstFinderStageDeclarationError>;

/// Validated deployment-identity, piece-geometry, Option C1 Merkle root, and transient-secret bootstrap input slot form (`FF-04`, `FF-05`, `FF-09`, `CR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeploymentBootstrapInputForm {
    pub(super) origin: FirstFinderBootstrapOrigin,
    pub(super) compatibility_statement_form: CompatibilityStatementFormDescriptor,
    pub(super) deployment_id_form: DeploymentIdFormDescriptor,
    pub(super) deployment_id_single_use_form: SingleUseFormDescriptor,
    pub(super) piece_geometry_form: PieceGeometryForm,
    pub(super) group_index_form: GroupIndexForm,
    pub(super) ciphertext_root_form: MerkleRootForm,
    pub(super) sidecar_root_form: MerkleRootForm,
    pub(super) randomness_policy: FirstFinderRandomnessPolicy,
    pub(super) piece_group_key_form: PieceGroupKeyFormDescriptor,
    pub(super) entropy_draw_secret_form: SecretFormDescriptor,
    pub(super) piece_group_key_secret_form: SecretFormDescriptor,
    pub(super) cipher_state_secret_form: SecretFormDescriptor,
    pub(super) trapdoor_intermediate_secret_form: Option<SecretFormDescriptor>,
}

/// Constructor parameters for [`EscrowKemAndDeliveryInputForm::try_new`] (`FF-04`, `FF-06`, `FF-07`, `CR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscrowKemAndDeliveryInputFormConstructorParams {
    /// Asset-scoped escrow parameter-set form descriptor.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Escrow issuance-secret form descriptor matching `parameter_set_form.credential_form()`.
    pub issuance_secret_form: IssuanceSecretFormDescriptor,
    /// `AssetScoped` + `CustodyProtected` `IssuanceSecret` single-use custody form descriptor (`FF-06`).
    pub issuance_secret_custody_form: SingleUseFormDescriptor,
    /// Credential product form descriptor matching `parameter_set_form.credential_form()`.
    pub credential_product_form: CredentialProductFormDescriptor,
    /// Mint reissue-witness form descriptor (`WitnessOrigin::MintIssuance`).
    pub reissue_witness_form: ReissueWitnessFormDescriptor,
    /// KEM capsule form descriptor matching `parameter_set_form.credential_form()`.
    pub capsule_form: CapsuleFormDescriptor,
    /// Encapsulated-key form descriptor matching `parameter_set_form.credential_form()`.
    pub encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    /// Wrapped piece-group key form descriptor sharing `sidecar_entry_form.wrap_suite()`.
    pub wrapped_piece_group_key_form: WrappedPieceGroupKeyFormDescriptor,
    /// Header-sidecar entry form descriptor matching `parameter_set_form.credential_form()`.
    pub sidecar_entry_form: SidecarEntryFormDescriptor,
    /// Finder recipient envelope public-key form descriptor matching the credential form's algebra.
    pub finder_envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Self-grant credential envelope form descriptor matching `parameter_set_form.credential_form()`.
    pub self_grant_envelope_form: EnvelopeProductFormDescriptor,
    /// Self-grant wrap-coins form descriptor matching `self_grant_envelope_form`.
    pub self_grant_wrap_coins_form: WrapCoinsFormDescriptor,
    /// Self-grant delivery-statement form descriptor admitting `DeliveryPurpose::Mint`.
    pub self_grant_statement_form: DeliveryStatementFormDescriptor,
    /// Self-grant delivery-proof form descriptor matching `self_grant_statement_form.expected_proof_form()`.
    pub self_grant_proof_form: DeliveryProofFormDescriptor,
    /// Self-grant interval form descriptor (`IntervalIndexFormDescriptor::GenesisZero`).
    pub self_grant_interval_form: IntervalIndexFormDescriptor,
}

/// Two-arm return alias for [`EscrowKemAndDeliveryInputForm::try_new`].
pub type EscrowKemAndDeliveryInputFormReturn =
    Result<EscrowKemAndDeliveryInputForm, FirstFinderStageDeclarationError>;

/// Validated asset-scoped escrow KEM, `O(1)` sidecar wrap, and genesis-zero self-grant delivery input slot form (`FF-04`, `FF-06`, `FF-07`, `CR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscrowKemAndDeliveryInputForm {
    pub(super) parameter_set_form: ParameterSetFormDescriptor,
    pub(super) issuance_secret_form: IssuanceSecretFormDescriptor,
    pub(super) issuance_secret_custody_form: SingleUseFormDescriptor,
    pub(super) credential_product_form: CredentialProductFormDescriptor,
    pub(super) reissue_witness_form: ReissueWitnessFormDescriptor,
    pub(super) capsule_form: CapsuleFormDescriptor,
    pub(super) encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    pub(super) wrapped_piece_group_key_form: WrappedPieceGroupKeyFormDescriptor,
    pub(super) sidecar_entry_form: SidecarEntryFormDescriptor,
    pub(super) finder_envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    pub(super) self_grant_envelope_form: EnvelopeProductFormDescriptor,
    pub(super) self_grant_wrap_coins_form: WrapCoinsFormDescriptor,
    pub(super) self_grant_statement_form: DeliveryStatementFormDescriptor,
    pub(super) self_grant_proof_form: DeliveryProofFormDescriptor,
    pub(super) self_grant_interval_form: IntervalIndexFormDescriptor,
}

/// Constructor parameters for [`RegistrationAndSeedingInputForm::try_new`] (`FF-03`, `FF-05`, `FF-06`, `FF-07`, `FF-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegistrationAndSeedingInputFormConstructorParams {
    /// Authority posture (must be `DeploymentAuthorityPosture::FirstFinderEscrow`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Deployment hash-card form (must be `DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic`).
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// Compatibility-suite identifier product form descriptor.
    pub suite_id_form: CompatibilitySuiteIdFormDescriptor,
    /// Parameter-set digest product form descriptor.
    pub parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    /// Chain principal identifier form descriptor matching `signed_intent_form.principal_form()`.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Chain entitlement identifier form descriptor.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Minimum settlement finality tier required for canonical registration.
    pub min_settlement_tier: SettlementTierIdentifier,
    /// Content-terms form descriptor (must be `ContentTermsFormDescriptor::RightsHolder`).
    pub content_terms_form: ContentTermsFormDescriptor,
    /// Handshake key-commitment form descriptor.
    pub handshake_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Initial `ML-DSA-87` post-quantum anchor form (`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`).
    pub authority_pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Signed intent form descriptor matching `principal_form` and `caip2_namespace`.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// `CAIP-2` chain namespace matching `signed_intent_form.caip2_namespace()`.
    pub caip2_namespace: Caip2ChainNamespace,
    /// Ciphertext swarm locator form descriptor (`SwarmLocatorScope::DeploymentCiphertext`).
    pub ciphertext_locator_form: SwarmLocatorForm,
    /// Sidecar swarm locator form descriptor (`SwarmLocatorScope::DeploymentSidecar` sharing ciphertext scheme).
    pub sidecar_locator_form: SwarmLocatorForm,
    /// Durable idempotency scope (`ExecutionIdempotencyScopeKind::StageExecution`).
    pub idempotency_scope: ExecutionIdempotencyScopeKind,
    /// Durable settlement outcome record version (`SettlementOutcomeRecordVersion::V1`).
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Durable output-slot custody mode.
    pub output_slot_custody_mode: OutputSlotCustodyMode,
}

/// Two-arm return alias for [`RegistrationAndSeedingInputForm::try_new`].
pub type RegistrationAndSeedingInputFormReturn =
    Result<RegistrationAndSeedingInputForm, FirstFinderStageDeclarationError>;

/// Validated escrow registration, swarm-seeding locator, and durable idempotency input slot form (`FF-03`, `FF-05`, `FF-06`, `FF-07`, `FF-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegistrationAndSeedingInputForm {
    pub(super) authority_posture: DeploymentAuthorityPosture,
    pub(super) hash_card_form: DeploymentHashCardFormDescriptor,
    pub(super) suite_id_form: CompatibilitySuiteIdFormDescriptor,
    pub(super) parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) entitlement_form: EntitlementIdFormDescriptor,
    pub(super) min_settlement_tier: SettlementTierIdentifier,
    pub(super) content_terms_form: ContentTermsFormDescriptor,
    pub(super) handshake_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    pub(super) authority_pq_anchor_form: PqKeyCommitmentFormDescriptor,
    pub(super) signed_intent_form: SignedIntentFormDescriptor,
    pub(super) caip2_namespace: Caip2ChainNamespace,
    pub(super) ciphertext_locator_form: SwarmLocatorForm,
    pub(super) sidecar_locator_form: SwarmLocatorForm,
    pub(super) idempotency_scope: ExecutionIdempotencyScopeKind,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) output_slot_custody_mode: OutputSlotCustodyMode,
}

/// Closed input-slot form descriptor sum across all four First Finder stage input slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageInputForm {
    /// Foreground Content Object ingest and CAS commit input slot form.
    ForegroundIngest(ForegroundIngestInputForm),
    /// Deployment-identity, geometry, root, and transient-secret bootstrap input slot form.
    DeploymentBootstrap(DeploymentBootstrapInputForm),
    /// Asset-scoped escrow KEM, sidecar wrap, and self-grant delivery input slot form.
    EscrowKemAndDelivery(EscrowKemAndDeliveryInputForm),
    /// Escrow registration, seeding locator, and durable idempotency input slot form.
    RegistrationAndSeeding(RegistrationAndSeedingInputForm),
}

/// Closed output-slot form descriptor sum across foreground CAS serve, completed bootstrap, and durable checkpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageOutputForm {
    /// Synchronous foreground CAS serve output slot form (`FF-01`, `FF-02`).
    ForegroundCasServed {
        /// Universal `CT-MERKLE-512-4K-V1` plaintext root form inherited from ingest.
        plaintext_root_form: MerkleRootForm,
        /// Upstream attestation presence inherited from ingest.
        upstream_attestation_presence: UpstreamAttestationPresence,
    },
    /// Completed asynchronous escrow bootstrap, persistent seeding, and self-grant output slot form (`FF-04` to `FF-08`).
    BootstrapCompleted {
        /// Registry-assigned deployment identifier form inherited from bootstrap allocation.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Public First Finder escrow hash-card form inherited from registration.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Ciphertext Merkle root form inherited from bootstrap.
        ciphertext_root_form: MerkleRootForm,
        /// Sidecar Merkle root form inherited from bootstrap.
        sidecar_root_form: MerkleRootForm,
        /// Ciphertext swarm locator form inherited from registration.
        ciphertext_locator_form: SwarmLocatorForm,
        /// Sidecar swarm locator form inherited from registration.
        sidecar_locator_form: SwarmLocatorForm,
        /// Self-grant credential envelope form inherited from escrow delivery.
        self_grant_envelope_form: EnvelopeProductFormDescriptor,
        /// Self-grant genesis interval form inherited from escrow delivery.
        self_grant_interval_form: IntervalIndexFormDescriptor,
    },
    /// Durable lease-fenced bootstrap checkpoint output slot form (`FF-03`, `FF-07`).
    BootstrapCheckpointRecorded {
        /// Durable settlement outcome record version inherited from registration.
        outcome_record_version: SettlementOutcomeRecordVersion,
        /// Durable execution idempotency scope inherited from registration.
        idempotency_scope: ExecutionIdempotencyScopeKind,
        /// Durable output-slot custody mode inherited from registration.
        output_slot_custody_mode: OutputSlotCustodyMode,
    },
}

/// Constructor parameters for [`FirstFinderStagePlanParameters::try_new`] (`FF-01` to `FF-09`, `CR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStagePlanParametersConstructorParams {
    /// Bootstrap trigger origin (`DirectOnMiss` or `ExplicitPublisherDependencyClosure`).
    pub origin: FirstFinderBootstrapOrigin,
    /// Declared compatibility-statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Active Option C1 Merkle commitment scheme for ciphertext and sidecar objects.
    pub commitment_scheme_id: CommitmentSchemeId,
    /// Active `AES-256-CTR` piece-group counter layout.
    pub counter_layout: CounterLayout,
    /// Sidecar key-wrapping suite (`Kmac256OptionH1` required when `compatibility_statement_form.uses_lattice_algebra()`).
    pub wrap_suite: SidecarWrapSuiteIdentifier,
    /// Settlement chain-forms profile whose `principal_form()` must match `signed_intent_form.principal_form()`.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Signed-intent form descriptor matching `chain_forms.principal_form()`.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Minimum settlement finality tier required for canonical registration.
    pub min_settlement_tier: SettlementTierIdentifier,
    /// Must be `true` per `FF-07` so completion requires the finder's self-grant mint.
    pub require_self_grant_on_completion: bool,
    /// Must be `true` per `FF-07` and `FF-08` so completion requires persistent ciphertext and sidecar seeding.
    pub require_persistent_seeding_on_completion: bool,
    /// Adapter-configured logical `u64` Content Object byte-limit policy (`0`-byte objects valid; zero arbitrary core cap).
    pub content_byte_limit_policy: ContentByteLimitPolicy,
    /// Bounded streaming verified-slice byte ceiling in `1..=MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES` (`<= 1 MiB`).
    pub max_verified_slice_bytes: usize,
    /// Bounded wire/IPC frame byte ceiling in `max_verified_slice_bytes..=MAX_FIRST_FINDER_FRAME_BYTES` (`<= 2 MiB`).
    pub max_frame_bytes: usize,
}

/// Two-arm return alias for [`FirstFinderStagePlanParameters::try_new`].
pub type FirstFinderStagePlanParametersReturn =
    Result<FirstFinderStagePlanParameters, FirstFinderStageDeclarationError>;

/// Validated bounded plan parameters governing pre-fold First Finder DAG acceptance (`FF-01` to `FF-09`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: FF-04, FF-07, FF-08, BRANCH-PLAN-PARAMS-VALID
/// // Contract: FirstFinderStagePlanParameters::try_new admits aligned ChainPq/PqNativeMlDsa87 lattice plans requiring both self-grant and persistent seeding within streaming slice/frame bounds.
/// // Arrange: FirstFinderStagePlanParametersConstructorParams for PurePostQuantumLattice, Kmac256OptionH1, ChainPq, and PqNativeMlDsa87.
/// // Act: construct FirstFinderStagePlanParameters via try_new and inspect its accessors.
/// // Assert: construction succeeds and every accessor returns the declared plan parameter.
/// use first_finder_stage_port::declaration::{
///     ContentByteLimitPolicy, FirstFinderBootstrapOrigin, FirstFinderStageDeclarationError,
///     FirstFinderStagePlanParameters, FirstFinderStagePlanParametersConstructorParams,
///     MAX_FIRST_FINDER_FRAME_BYTES, MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
/// };
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let params = FirstFinderStagePlanParametersConstructorParams {
///     origin: FirstFinderBootstrapOrigin::DirectOnMiss,
///     compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     min_settlement_tier: SettlementTierIdentifier::Hard,
///     require_self_grant_on_completion: true,
///     require_persistent_seeding_on_completion: true,
///     content_byte_limit_policy: ContentByteLimitPolicy::Unbounded,
///     max_verified_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
///     max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
/// };
///
/// // Act
/// let plan = FirstFinderStagePlanParameters::try_new(params)?;
///
/// // Assert
/// assert_eq!(plan.origin(), FirstFinderBootstrapOrigin::DirectOnMiss);
/// assert_eq!(
///     plan.compatibility_statement_form(),
///     CompatibilityStatementFormDescriptor::PurePostQuantumLattice
/// );
/// assert_eq!(plan.commitment_scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
/// assert_eq!(plan.counter_layout(), CounterLayout::SixtyFourIvSixtyFour);
/// assert_eq!(plan.wrap_suite(), SidecarWrapSuiteIdentifier::Kmac256OptionH1);
/// assert_eq!(plan.chain_forms(), SuiteChainFormsIdentifier::ChainPq);
/// assert_eq!(plan.signed_intent_form(), SignedIntentFormDescriptor::PqNativeMlDsa87);
/// assert_eq!(plan.min_settlement_tier(), SettlementTierIdentifier::Hard);
/// assert!(plan.require_self_grant_on_completion());
/// assert!(plan.require_persistent_seeding_on_completion());
/// assert_eq!(plan.content_byte_limit_policy(), ContentByteLimitPolicy::Unbounded);
/// assert_eq!(plan.max_verified_slice_bytes(), MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES);
/// assert_eq!(plan.max_frame_bytes(), MAX_FIRST_FINDER_FRAME_BYTES);
/// # Ok::<(), FirstFinderStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStagePlanParameters {
    pub(super) origin: FirstFinderBootstrapOrigin,
    pub(super) compatibility_statement_form: CompatibilityStatementFormDescriptor,
    pub(super) commitment_scheme_id: CommitmentSchemeId,
    pub(super) counter_layout: CounterLayout,
    pub(super) wrap_suite: SidecarWrapSuiteIdentifier,
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) signed_intent_form: SignedIntentFormDescriptor,
    pub(super) min_settlement_tier: SettlementTierIdentifier,
    pub(super) require_self_grant_on_completion: bool,
    pub(super) require_persistent_seeding_on_completion: bool,
    pub(super) content_byte_limit_policy: ContentByteLimitPolicy,
    pub(super) max_verified_slice_bytes: usize,
    pub(super) max_frame_bytes: usize,
}

/// Constructor parameters for [`FirstFinderStageMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStageMemberDeclarationConstructorParams {
    /// Declared family member identifier (`FirstFinderStageIdentifier::Bootstrap`).
    pub member: FirstFinderStageIdentifier,
    /// Non-empty bounded set of accepted foreground ingest slot forms (`1..=MAX_DECLARED_SLOT_FORMS`).
    pub accepted_foreground_ingest_forms: BTreeSet<ForegroundIngestInputForm>,
    /// Non-empty bounded set of accepted deployment bootstrap slot forms (`1..=MAX_DECLARED_SLOT_FORMS`).
    pub accepted_deployment_bootstrap_forms: BTreeSet<DeploymentBootstrapInputForm>,
    /// Non-empty bounded set of accepted escrow KEM and delivery slot forms (`1..=MAX_DECLARED_SLOT_FORMS`).
    pub accepted_escrow_kem_and_delivery_forms: BTreeSet<EscrowKemAndDeliveryInputForm>,
    /// Non-empty bounded set of accepted registration and seeding slot forms (`1..=MAX_DECLARED_SLOT_FORMS`).
    pub accepted_registration_and_seeding_forms: BTreeSet<RegistrationAndSeedingInputForm>,
    /// Non-empty bounded set of emitted output slot forms (`1..=MAX_DECLARED_SLOT_FORMS`).
    pub emitted_output_forms: BTreeSet<FirstFinderStageOutputForm>,
    /// Declared adapter logical `u64` Content Object byte-limit policy (`Unbounded` in canonical bootstrap).
    pub content_byte_limit_policy: ContentByteLimitPolicy,
    /// Inclusive maximum admitted streaming verified-slice byte length (`1..=MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES`).
    pub max_verified_slice_bytes: usize,
    /// Inclusive maximum admitted wire/IPC frame byte length (`max_verified_slice_bytes..=MAX_FIRST_FINDER_FRAME_BYTES`).
    pub max_frame_bytes: usize,
    /// Non-empty bounded set of admitted bootstrap trigger origins.
    pub admitted_origins: BTreeSet<FirstFinderBootstrapOrigin>,
    /// Non-empty bounded set of admitted escrow intent actions covering all seven required actions.
    pub admitted_intent_actions: BTreeSet<IntentActionKind>,
    /// Complete set of cross-slot invariant relations covering all [`FirstFinderCrossSlotRelation::ALL`].
    pub cross_slot_relations: BTreeSet<FirstFinderCrossSlotRelation>,
    /// Complete set of output-inheritance rules covering all [`FirstFinderOutputInheritanceRule::ALL`].
    pub output_inheritance: BTreeSet<FirstFinderOutputInheritanceRule>,
    /// Complete set of fixed inner family selections covering all [`FirstFinderInnerFamilySelection::ALL`].
    pub inner_family_selections: BTreeSet<FirstFinderInnerFamilySelection>,
    /// Must be `true` because First Finder bootstrap performs irreversible state-locked registration effects.
    pub performs_irreversible_side_effect: bool,
    /// Complete per-phase finality map covering all six [`FirstFinderBootstrapPhase::ALL`] entries with exact required modes.
    pub phase_finality_modes: BTreeMap<FirstFinderBootstrapPhase, FirstFinderStageFinalityMode>,
    /// Declared durable crash-repetition recovery policy.
    pub crash_repetition_policy: FirstFinderStageCrashRepetitionPolicy,
    /// Declares whether the member can raise a post-admission refusal prior to the `Terminal` commit point.
    pub can_raise_post_admission_refusal: bool,
    /// Declares whether a post-admission refusal can follow a provisional pre-registration effect (requires `can_raise_post_admission_refusal`).
    pub refusal_can_follow_own_effect: bool,
}

/// Two-arm return alias for [`FirstFinderStageMemberDeclaration::try_new`].
pub type FirstFinderStageMemberDeclarationReturn =
    Result<FirstFinderStageMemberDeclaration, FirstFinderStageDeclarationError>;

/// Validated static member declaration for `first-finder-stage-port` (`FF-01` to `FF-09`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, BRANCH-CANONICAL-BOOTSTRAP-DECLARATION
/// // Contract: FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration returns the complete bounded static declaration for Bootstrap across both origins and all six phases.
/// // Arrange: none.
/// // Act: invoke FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration() and inspect member, origins, finality modes, and policy.
/// // Assert: member is Bootstrap, performs_irreversible_side_effect is true, policy is LeaseFencedReconcileByKey, both origins are admitted, all five slot sets stay within MAX_DECLARED_SLOT_FORMS, and all six phases map to exact finality modes.
/// use first_finder_stage_port::declaration::{
///     FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase,
///     FirstFinderStageCrashRepetitionPolicy, FirstFinderStageIdentifier,
///     FirstFinderStageMemberDeclaration, MAX_DECLARED_SLOT_FORMS,
/// };
///
/// // Arrange / Act
/// let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
///
/// // Assert
/// assert_eq!(declaration.member(), FirstFinderStageIdentifier::Bootstrap);
/// assert!(declaration.performs_irreversible_side_effect());
/// assert_eq!(
///     declaration.crash_repetition_policy(),
///     FirstFinderStageCrashRepetitionPolicy::LeaseFencedReconcileByKey
/// );
/// assert!(declaration.admitted_origins().contains(&FirstFinderBootstrapOrigin::DirectOnMiss));
/// assert!(declaration.admitted_origins().contains(&FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure));
/// assert!(declaration.accepted_foreground_ingest_forms().len() <= MAX_DECLARED_SLOT_FORMS);
/// assert!(declaration.accepted_deployment_bootstrap_forms().len() <= MAX_DECLARED_SLOT_FORMS);
/// assert!(declaration.accepted_escrow_kem_and_delivery_forms().len() <= MAX_DECLARED_SLOT_FORMS);
/// assert!(declaration.accepted_registration_and_seeding_forms().len() <= MAX_DECLARED_SLOT_FORMS);
/// assert!(declaration.emitted_output_forms().len() <= MAX_DECLARED_SLOT_FORMS);
/// for phase in FirstFinderBootstrapPhase::ALL {
///     assert_eq!(declaration.phase_finality_modes().get(&phase), Some(&phase.finality_mode()));
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStageMemberDeclaration {
    pub(super) member: FirstFinderStageIdentifier,
    pub(super) accepted_foreground_ingest_forms: BTreeSet<ForegroundIngestInputForm>,
    pub(super) accepted_deployment_bootstrap_forms: BTreeSet<DeploymentBootstrapInputForm>,
    pub(super) accepted_escrow_kem_and_delivery_forms: BTreeSet<EscrowKemAndDeliveryInputForm>,
    pub(super) accepted_registration_and_seeding_forms: BTreeSet<RegistrationAndSeedingInputForm>,
    pub(super) emitted_output_forms: BTreeSet<FirstFinderStageOutputForm>,
    pub(super) content_byte_limit_policy: ContentByteLimitPolicy,
    pub(super) max_verified_slice_bytes: usize,
    pub(super) max_frame_bytes: usize,
    pub(super) admitted_origins: BTreeSet<FirstFinderBootstrapOrigin>,
    pub(super) admitted_intent_actions: BTreeSet<IntentActionKind>,
    pub(super) cross_slot_relations: BTreeSet<FirstFinderCrossSlotRelation>,
    pub(super) output_inheritance: BTreeSet<FirstFinderOutputInheritanceRule>,
    pub(super) inner_family_selections: BTreeSet<FirstFinderInnerFamilySelection>,
    pub(super) performs_irreversible_side_effect: bool,
    pub(super) phase_finality_modes:
        BTreeMap<FirstFinderBootstrapPhase, FirstFinderStageFinalityMode>,
    pub(super) crash_repetition_policy: FirstFinderStageCrashRepetitionPolicy,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) refusal_can_follow_own_effect: bool,
}
