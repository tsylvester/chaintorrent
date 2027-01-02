//! Typed boundary input slot payloads, move-only fresh and key-only resume invocation envelopes, and [`FirstFinderStagePortPayload`] surface for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::capsule_and_key_forms::{
    CapsuleProduct, SidecarEntryProduct, SingleUseEncapsulatedKeyProduct,
    SingleUsePieceGroupKeyProduct, WrappedPieceGroupKeyProduct,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementProduct, DeploymentHashCardProduct, HashCardUpstreamAttestationView,
    ReleaseCompatibilitySetProduct,
};
use protocol_products::credential_forms::{
    CredentialProduct, IssuanceSecretProduct, ParameterSetProduct, ReissueWitnessProduct,
};
use protocol_products::delivery_statements::{DeliveryProofProduct, DeliveryStatementProduct};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, ContentTermsProduct, EntitlementId, IntervalIndex, ParameterSetDigest,
    PrincipalId, SettlementTierIdentifier, SingleUseDeploymentId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, WrapCoinsProduct,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, SignedIntentProduct};
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};
use protocol_products::merkle_commitment::{MerkleOutboardProduct, MerkleRootProduct};
use protocol_products::piece_geometry::{GroupIndexProduct, PieceGeometryProduct};
use protocol_products::swarm_locators::{CandidatePeerProduct, SwarmLocatorProduct};

use crate::declaration::{
    DeploymentBootstrapInputForm, EscrowKemAndDeliveryInputForm, FirstFinderBootstrapOrigin,
    FirstFinderCheckpointKind, FirstFinderRandomnessPolicy, OpaqueContentMediaType,
    RegistrationAndSeedingInputForm,
};
use crate::error::{
    NonEmptyRecoveredEncapsulatedKeys, NonEmptyRecoveredPieceGroupKeys,
    NonEmptyRecoveredSignedIntents,
};

use super::interface_error::FirstFinderStagePortValidationError;

/// Boundary constructor parameters for [`ForegroundIngestInput::try_new`] (`FF-01`, `FF-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForegroundIngestInputConstructorParams {
    /// Non-empty, non-whitespace-only opaque upstream package alias key (`1..=MAX_UPSTREAM_PACKAGE_KEY_BYTES`).
    pub upstream_package_key: String,
    /// Universal `CT-MERKLE-512-4K-V1` plaintext asset root (`MerkleRootForm::PlaintextPublic`).
    pub plaintext_root: MerkleRootProduct,
    /// Optional pre-computed `PlaintextPublic` outboard matching `plaintext_root`'s `MerkleCodecKind`.
    pub plaintext_outboard: Option<MerkleOutboardProduct>,
    /// Upstream release attestation (`SignedSourceStatement` under `EcdsaP256` or `RecordedAbsence`).
    pub upstream_attestation: HashCardUpstreamAttestationView,
    /// Logical `u64` Content Object byte length (`0`-byte objects valid; zero arbitrary core cap beyond `u64` Merkle framing).
    pub content_object_byte_length: u64,
    /// Optional bounded opaque RFC 6838 `media_type` descriptor carried strictly as pass-through metadata and never branched on.
    pub media_type: Option<OpaqueContentMediaType>,
}

/// Two-arm boundary constructor return alias for [`ForegroundIngestInput::try_new`].
pub type ForegroundIngestInputReturn =
    Result<ForegroundIngestInput, FirstFinderStagePortValidationError>;

/// Validated foreground streaming Content Object ingest and CAS commit input payload (`FF-01`, `FF-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForegroundIngestInput {
    pub(super) upstream_package_key: String,
    pub(super) plaintext_root: MerkleRootProduct,
    pub(super) plaintext_outboard: Option<MerkleOutboardProduct>,
    pub(super) upstream_attestation: HashCardUpstreamAttestationView,
    pub(super) content_object_byte_length: u64,
    pub(super) media_type: Option<OpaqueContentMediaType>,
}

/// Move-only boundary constructor parameters for [`DeploymentBootstrapInput::try_new`] (`FF-03`, `FF-04`, `FF-05`, `FF-09`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DeploymentBootstrapInputConstructorParams {
    /// Bootstrap trigger origin (`DirectOnMiss` or `ExplicitPublisherDependencyClosure`).
    pub origin: FirstFinderBootstrapOrigin,
    /// Immutable compatibility statement admitted by `admitted_release_set`.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Release compatibility set admitting `compatibility_statement`'s form descriptor.
    pub admitted_release_set: ReleaseCompatibilitySetProduct,
    /// Move-only state-locked `FF-04` registry-assigned single-use deployment ID allocation.
    pub deployment_id_allocation: SingleUseDeploymentId,
    /// Move-only `PayloadCipherIv` single-use wrapper sized to `piece_geometry`'s `CounterLayout`.
    pub payload_cipher_iv: SingleUseWrapper,
    /// Deterministic piece-geometry product governing group indexing and cipher counter layout.
    pub piece_geometry: PieceGeometryProduct,
    /// Non-empty bounded group indices (`1..=MAX_RECOVERED_PIECE_GROUP_KEYS`) matching `piece_geometry`'s wire encoding.
    pub group_indices: Vec<GroupIndexProduct>,
    /// Ciphertext Merkle root (`MerkleObjectRole::Ciphertext`).
    pub ciphertext_root: MerkleRootProduct,
    /// Sidecar Merkle root (`MerkleObjectRole::Sidecar`) sharing `ciphertext_root`'s `CommitmentSchemeId`.
    pub sidecar_root: MerkleRootProduct,
    /// Cryptographic randomness policy (`CsprngOnly`).
    pub randomness_policy: FirstFinderRandomnessPolicy,
    /// Memory-only CSPRNG entropy draw secret (`SecretMaterialKind::EntropyDraw`).
    pub entropy_draw: SecretWrapper,
    /// Memory-only symmetric cipher state secret (`SecretMaterialKind::CipherState`).
    pub cipher_state: SecretWrapper,
    /// Memory-only `[MP12]` `R_Z` trapdoor intermediate required iff `compatibility_statement` uses lattice algebra.
    pub trapdoor_intermediate: Option<SecretWrapper>,
    /// Move-only per-group ephemeral piece-group keys (`1..=MAX_RECOVERED_PIECE_GROUP_KEYS`, matching `group_indices.len()` and `counter_layout`).
    pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
    /// Dependency-closure universal `PlaintextPublic` roots (empty on `DirectOnMiss`; `1..=MAX_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS` on `ExplicitPublisherDependencyClosure`).
    pub dependency_closure_asset_roots: Vec<MerkleRootProduct>,
}

/// Two-arm boundary constructor return alias for [`DeploymentBootstrapInput::try_new`].
pub type DeploymentBootstrapInputReturn =
    Result<DeploymentBootstrapInput, FirstFinderStagePortValidationError>;

/// Move-only destructuring parts returned by [`DeploymentBootstrapInput::into_parts`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DeploymentBootstrapInputParts {
    /// Bootstrap trigger origin.
    pub origin: FirstFinderBootstrapOrigin,
    /// Validated compatibility statement.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Validated release compatibility set.
    pub admitted_release_set: ReleaseCompatibilitySetProduct,
    /// Move-only single-use deployment ID allocation.
    pub deployment_id_allocation: SingleUseDeploymentId,
    /// Move-only single-use payload cipher IV wrapper.
    pub payload_cipher_iv: SingleUseWrapper,
    /// Validated piece-geometry product.
    pub piece_geometry: PieceGeometryProduct,
    /// Validated group-index products.
    pub group_indices: Vec<GroupIndexProduct>,
    /// Validated ciphertext Merkle root.
    pub ciphertext_root: MerkleRootProduct,
    /// Validated sidecar Merkle root.
    pub sidecar_root: MerkleRootProduct,
    /// Validated randomness policy.
    pub randomness_policy: FirstFinderRandomnessPolicy,
    /// Memory-only entropy draw secret.
    pub entropy_draw: SecretWrapper,
    /// Memory-only cipher state secret.
    pub cipher_state: SecretWrapper,
    /// Optional memory-only lattice trapdoor setup intermediate.
    pub trapdoor_intermediate: Option<SecretWrapper>,
    /// Validated non-empty move-only piece-group keys.
    pub piece_group_keys: NonEmptyRecoveredPieceGroupKeys,
    /// Validated dependency-closure asset roots.
    pub dependency_closure_asset_roots: Vec<MerkleRootProduct>,
}

/// Move-only validated deployment identity, geometry, Merkle root, and transient-secret bootstrap input (`FF-03`, `FF-04`, `FF-05`, `FF-09`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DeploymentBootstrapInput {
    pub(super) origin: FirstFinderBootstrapOrigin,
    pub(super) compatibility_statement: CompatibilityStatementProduct,
    pub(super) admitted_release_set: ReleaseCompatibilitySetProduct,
    pub(super) deployment_id_allocation: SingleUseDeploymentId,
    pub(super) payload_cipher_iv: SingleUseWrapper,
    pub(super) piece_geometry: PieceGeometryProduct,
    pub(super) group_indices: Vec<GroupIndexProduct>,
    pub(super) ciphertext_root: MerkleRootProduct,
    pub(super) sidecar_root: MerkleRootProduct,
    pub(super) randomness_policy: FirstFinderRandomnessPolicy,
    pub(super) entropy_draw: SecretWrapper,
    pub(super) cipher_state: SecretWrapper,
    pub(super) trapdoor_intermediate: Option<SecretWrapper>,
    pub(super) piece_group_keys: NonEmptyRecoveredPieceGroupKeys,
    pub(super) dependency_closure_asset_roots: Vec<MerkleRootProduct>,
    pub(super) form_descriptor: DeploymentBootstrapInputForm,
}

/// Move-only boundary constructor parameters for [`EscrowKemAndDeliveryInput::try_new`] (`FF-04`, `FF-06`, `FF-07`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EscrowKemAndDeliveryInputConstructorParams {
    /// Asset-scoped escrow KEM parameter set (`IdentityScope::Asset`).
    pub parameter_set: ParameterSetProduct,
    /// Move-only escrow issuance secret matching `parameter_set`'s `CredentialForm`.
    pub issuance_secret: IssuanceSecretProduct,
    /// Finder self-grant credential matching `parameter_set`'s `CredentialForm`.
    pub self_grant_credential: CredentialProduct,
    /// Move-only mint reissue witness (`WitnessOrigin::MintIssuance`) matching `parameter_set`'s `CredentialForm`.
    pub mint_reissue_witness: ReissueWitnessProduct,
    /// Non-empty per-group KEM capsules (`1..=MAX_BOOTSTRAP_SIDECAR_ENTRIES`).
    pub capsules: Vec<CapsuleProduct>,
    /// Non-empty per-group move-only encapsulated keys (`1..=MAX_RECOVERED_ENCAPSULATED_KEYS`).
    pub encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>,
    /// Non-empty per-group wrapped piece-group keys (`1..=MAX_BOOTSTRAP_SIDECAR_ENTRIES`).
    pub wrapped_piece_group_keys: Vec<WrappedPieceGroupKeyProduct>,
    /// Non-empty per-group sidecar entries (`1..=MAX_BOOTSTRAP_SIDECAR_ENTRIES`).
    pub sidecar_entries: Vec<SidecarEntryProduct>,
    /// Finder recipient envelope public key matching `self_grant_statement`.
    pub finder_envelope_public_key: EnvelopePublicKeyProduct,
    /// Self-grant credential envelope matching `self_grant_statement`.
    pub self_grant_envelope: EnvelopeProduct,
    /// Move-only self-grant wrap coins matching `self_grant_envelope`.
    pub self_grant_wrap_coins: WrapCoinsProduct,
    /// Self-grant delivery statement admitting `DeliveryPurpose::Mint`.
    pub self_grant_statement: DeliveryStatementProduct,
    /// Self-grant delivery proof matching `self_grant_statement`'s expected proof form.
    pub self_grant_proof: DeliveryProofProduct,
    /// Self-grant genesis interval (`IntervalIndexFormDescriptor::GenesisZero`).
    pub self_grant_interval: IntervalIndex,
}

/// Two-arm boundary constructor return alias for [`EscrowKemAndDeliveryInput::try_new`].
pub type EscrowKemAndDeliveryInputReturn =
    Result<EscrowKemAndDeliveryInput, FirstFinderStagePortValidationError>;

/// Move-only destructuring parts returned by [`EscrowKemAndDeliveryInput::into_parts`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EscrowKemAndDeliveryInputParts {
    /// Asset-scoped escrow KEM parameter set.
    pub parameter_set: ParameterSetProduct,
    /// Move-only escrow issuance secret.
    pub issuance_secret: IssuanceSecretProduct,
    /// Finder self-grant credential.
    pub self_grant_credential: CredentialProduct,
    /// Move-only mint reissue witness.
    pub mint_reissue_witness: ReissueWitnessProduct,
    /// Per-group KEM capsules.
    pub capsules: Vec<CapsuleProduct>,
    /// Validated non-empty per-group move-only encapsulated keys.
    pub encapsulated_keys: NonEmptyRecoveredEncapsulatedKeys,
    /// Per-group wrapped piece-group keys.
    pub wrapped_piece_group_keys: Vec<WrappedPieceGroupKeyProduct>,
    /// Per-group sidecar entries.
    pub sidecar_entries: Vec<SidecarEntryProduct>,
    /// Finder recipient envelope public key.
    pub finder_envelope_public_key: EnvelopePublicKeyProduct,
    /// Self-grant credential envelope.
    pub self_grant_envelope: EnvelopeProduct,
    /// Move-only self-grant wrap coins.
    pub self_grant_wrap_coins: WrapCoinsProduct,
    /// Self-grant mint delivery statement.
    pub self_grant_statement: DeliveryStatementProduct,
    /// Self-grant mint delivery proof.
    pub self_grant_proof: DeliveryProofProduct,
    /// Self-grant genesis interval.
    pub self_grant_interval: IntervalIndex,
}

/// Move-only validated asset-scoped escrow KEM, sidecar wrap, and genesis self-grant delivery input (`FF-04`, `FF-06`, `FF-07`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EscrowKemAndDeliveryInput {
    pub(super) parameter_set: ParameterSetProduct,
    pub(super) issuance_secret: IssuanceSecretProduct,
    pub(super) self_grant_credential: CredentialProduct,
    pub(super) mint_reissue_witness: ReissueWitnessProduct,
    pub(super) capsules: Vec<CapsuleProduct>,
    pub(super) encapsulated_keys: NonEmptyRecoveredEncapsulatedKeys,
    pub(super) wrapped_piece_group_keys: Vec<WrappedPieceGroupKeyProduct>,
    pub(super) sidecar_entries: Vec<SidecarEntryProduct>,
    pub(super) finder_envelope_public_key: EnvelopePublicKeyProduct,
    pub(super) self_grant_envelope: EnvelopeProduct,
    pub(super) self_grant_wrap_coins: WrapCoinsProduct,
    pub(super) self_grant_statement: DeliveryStatementProduct,
    pub(super) self_grant_proof: DeliveryProofProduct,
    pub(super) self_grant_interval: IntervalIndex,
    pub(super) form_descriptor: EscrowKemAndDeliveryInputForm,
}

/// Move-only boundary constructor parameters for [`RegistrationAndSeedingInput::try_new`] (`FF-03`, `FF-05`, `FF-06`, `FF-07`, `FF-08`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RegistrationAndSeedingInputConstructorParams {
    /// Public First Finder escrow hash card (`DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic`).
    pub hash_card: DeploymentHashCardProduct,
    /// Compatibility suite identifier.
    pub suite_id: CompatibilitySuiteId,
    /// Parameter-set digest commitment.
    pub parameter_set_digest: ParameterSetDigest,
    /// First Finder principal identifier.
    pub finder_principal: PrincipalId,
    /// First Finder self-grant entitlement identifier.
    pub self_grant_entitlement: EntitlementId,
    /// Minimum settlement finality tier required for canonical registration.
    pub min_settlement_tier: SettlementTierIdentifier,
    /// Rights-holder content terms (`ContentTermsFormDescriptor::RightsHolder`).
    pub content_terms: ContentTermsProduct,
    /// Handshake key commitment for the First Finder account.
    pub handshake_key_commitment: HandshakeKeyCommitment,
    /// Initial `ML-DSA-87` post-quantum anchor (`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`).
    pub authority_pq_anchor: PqKeyCommitment,
    /// `CAIP-2` chain identifier governing signed-intent namespace parity.
    pub caip2_chain_id: Caip2ChainId,
    /// Non-empty move-only signed intents (`1..=MAX_RECOVERED_SIGNED_INTENTS`) matching `caip2_chain_id` and `finder_principal`.
    pub signed_intents: Vec<SignedIntentProduct>,
    /// Non-empty uniform `DeploymentCiphertext` swarm locators (`1..=MAX_BOOTSTRAP_SWARM_LOCATORS`).
    pub ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Non-empty uniform `DeploymentSidecar` swarm locators (`1..=MAX_BOOTSTRAP_SWARM_LOCATORS`) sharing ciphertext scheme.
    pub sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Optional bounded initial candidate peer observations (`0..=MAX_BOOTSTRAP_SWARM_LOCATORS`) sharing ciphertext scheme.
    pub initial_candidate_peers: Vec<CandidatePeerProduct>,
    /// Durable settlement outcome record version (`V1`).
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Durable execution idempotency scope (`ExecutionIdempotencyScopeKind::StageExecution`).
    pub idempotency_scope: ExecutionIdempotencyScopeKind,
    /// Durable output-slot custody mode.
    pub output_slot_custody_mode: OutputSlotCustodyMode,
}

/// Two-arm boundary constructor return alias for [`RegistrationAndSeedingInput::try_new`].
pub type RegistrationAndSeedingInputReturn =
    Result<RegistrationAndSeedingInput, FirstFinderStagePortValidationError>;

/// Move-only destructuring parts returned by [`RegistrationAndSeedingInput::into_parts`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RegistrationAndSeedingInputParts {
    /// Validated escrow deployment hash card.
    pub hash_card: DeploymentHashCardProduct,
    /// Compatibility suite identifier.
    pub suite_id: CompatibilitySuiteId,
    /// Parameter-set digest commitment.
    pub parameter_set_digest: ParameterSetDigest,
    /// First Finder principal identifier.
    pub finder_principal: PrincipalId,
    /// First Finder self-grant entitlement identifier.
    pub self_grant_entitlement: EntitlementId,
    /// Minimum settlement finality tier.
    pub min_settlement_tier: SettlementTierIdentifier,
    /// Rights-holder content terms.
    pub content_terms: ContentTermsProduct,
    /// Handshake key commitment.
    pub handshake_key_commitment: HandshakeKeyCommitment,
    /// Initial `ML-DSA-87` post-quantum anchor.
    pub authority_pq_anchor: PqKeyCommitment,
    /// `CAIP-2` chain identifier.
    pub caip2_chain_id: Caip2ChainId,
    /// Validated non-empty move-only signed intents.
    pub signed_intents: NonEmptyRecoveredSignedIntents,
    /// Validated ciphertext swarm locators.
    pub ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Validated sidecar swarm locators.
    pub sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Validated optional initial candidate peer observations.
    pub initial_candidate_peers: Vec<CandidatePeerProduct>,
    /// Durable settlement outcome record version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Durable execution idempotency scope.
    pub idempotency_scope: ExecutionIdempotencyScopeKind,
    /// Durable output-slot custody mode.
    pub output_slot_custody_mode: OutputSlotCustodyMode,
}

/// Move-only validated escrow registration, persistent seeding locator, and durable idempotency input (`FF-03`, `FF-05`, `FF-06`, `FF-07`, `FF-08`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RegistrationAndSeedingInput {
    pub(super) hash_card: DeploymentHashCardProduct,
    pub(super) suite_id: CompatibilitySuiteId,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) finder_principal: PrincipalId,
    pub(super) self_grant_entitlement: EntitlementId,
    pub(super) min_settlement_tier: SettlementTierIdentifier,
    pub(super) content_terms: ContentTermsProduct,
    pub(super) handshake_key_commitment: HandshakeKeyCommitment,
    pub(super) authority_pq_anchor: PqKeyCommitment,
    pub(super) caip2_chain_id: Caip2ChainId,
    pub(super) signed_intents: NonEmptyRecoveredSignedIntents,
    pub(super) ciphertext_locators: Vec<SwarmLocatorProduct>,
    pub(super) sidecar_locators: Vec<SwarmLocatorProduct>,
    pub(super) initial_candidate_peers: Vec<CandidatePeerProduct>,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) idempotency_scope: ExecutionIdempotencyScopeKind,
    pub(super) output_slot_custody_mode: OutputSlotCustodyMode,
    pub(super) form_descriptor: RegistrationAndSeedingInputForm,
}

/// Move-only boundary constructor parameters for [`FirstFinderDurableBootstrapInput::try_new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirstFinderDurableBootstrapInputConstructorParams {
    /// Validated foreground ingest slot input.
    pub foreground_ingest: ForegroundIngestInput,
    /// Validated move-only deployment bootstrap slot input.
    pub deployment_bootstrap: DeploymentBootstrapInput,
    /// Validated move-only escrow KEM and self-grant delivery slot input.
    pub escrow_kem_and_delivery: EscrowKemAndDeliveryInput,
    /// Validated move-only registration and persistent seeding slot input.
    pub registration_and_seeding: RegistrationAndSeedingInput,
}

/// Two-arm boundary constructor return alias for [`FirstFinderDurableBootstrapInput::try_new`].
pub type FirstFinderDurableBootstrapInputReturn =
    Result<FirstFinderDurableBootstrapInput, FirstFinderStagePortValidationError>;

/// Move-only destructuring parts returned by [`FirstFinderDurableBootstrapInput::into_parts`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirstFinderDurableBootstrapInputParts {
    /// Validated foreground ingest slot input.
    pub foreground_ingest: ForegroundIngestInput,
    /// Validated move-only deployment bootstrap slot input.
    pub deployment_bootstrap: DeploymentBootstrapInput,
    /// Validated move-only escrow KEM and self-grant delivery slot input.
    pub escrow_kem_and_delivery: EscrowKemAndDeliveryInput,
    /// Validated move-only registration and persistent seeding slot input.
    pub registration_and_seeding: RegistrationAndSeedingInput,
}

/// Move-only cross-slot-validated durable First Finder bootstrap input bundle carrying all eight recoverable single-use inputs (`FF-03` to `FF-09`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirstFinderDurableBootstrapInput {
    pub(super) foreground_ingest: ForegroundIngestInput,
    pub(super) deployment_bootstrap: DeploymentBootstrapInput,
    pub(super) escrow_kem_and_delivery: EscrowKemAndDeliveryInput,
    pub(super) registration_and_seeding: RegistrationAndSeedingInput,
}

/// Closed move-only fresh invocation input sum separating synchronous foreground ingest from durable background bootstrap.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum FirstFinderStageFreshInput {
    /// Synchronous `FF-01`/`FF-02` foreground CAS serve requiring zero background single-use inputs.
    ForegroundIngest(Box<ForegroundIngestInput>),
    /// Asynchronous durable `FF-03`–`FF-09`, `CR-05` bootstrap carrying all four validated slots.
    DurableBootstrap(Box<FirstFinderDurableBootstrapInput>),
}

/// Validated constructor parameters for infallible [`FirstFinderStageResumeByKeyInput::from_validated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStageResumeByKeyInputParams {
    /// Optional replacement [`FencingToken`] acquired by `reconcile` after a lapsed lease.
    pub fencing_token: Option<FencingToken>,
    /// Optional store-recorded [`InputFingerprint`] verifying retry payload identity.
    pub expected_input_fingerprint: Option<InputFingerprint>,
    /// Optional last observed [`FirstFinderCheckpointKind`] recorded prior to crash or retry.
    pub last_observed_checkpoint: Option<FirstFinderCheckpointKind>,
}

/// Validated key-only resume metadata for idempotent caller retry or `reconcile` lapsed-lease recovery (`FF-03`, `FF-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStageResumeByKeyInput {
    pub(super) fencing_token: Option<FencingToken>,
    pub(super) expected_input_fingerprint: Option<InputFingerprint>,
    pub(super) last_observed_checkpoint: Option<FirstFinderCheckpointKind>,
}

/// Closed move-only stage invocation envelope selecting fresh submission vs key-only resume.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum FirstFinderStageInvocationEnvelope {
    /// Fresh invocation carrying typed boundary input slots.
    Fresh(FirstFinderStageFreshInput),
    /// Key-only resume invocation carrying optional lease/fingerprint/checkpoint metadata.
    ResumeByKey(FirstFinderStageResumeByKeyInput),
}

/// Move-only constructor parameters for infallible [`FirstFinderStagePortPayload::from_validated`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirstFinderStagePortPayloadParams {
    /// Narrowed non-`SagaRun` execution idempotency key for this stage invocation.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Move-only fresh or key-only resume invocation envelope.
    pub envelope: FirstFinderStageInvocationEnvelope,
}

/// Move-only destructuring parts returned by [`FirstFinderStagePortPayload::into_parts`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirstFinderStagePortPayloadParts {
    /// Narrowed non-`SagaRun` execution idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Move-only invocation envelope.
    pub envelope: FirstFinderStageInvocationEnvelope,
}

/// Move-only per-run execution payload handed to [`super::IFirstFinderStagePort::invoke`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirstFinderStagePortPayload {
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) envelope: FirstFinderStageInvocationEnvelope,
}
