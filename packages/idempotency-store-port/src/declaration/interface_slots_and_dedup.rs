//! Keyed-digest input fingerprint slot declarations, move-only and at-rest-encrypted single-use custody slot declarations, and signature-byte-independent service deduplication identity types for [`super`].

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::credential_forms::{IssuanceSecretFormDescriptor, IssuanceSecretProduct};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdFormDescriptor, EntitlementId,
    IntervalIndex, PrincipalId, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    SingleUseDeploymentId,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ClaimVoucherFormDescriptor, ClaimVoucherProduct, IntentActionKind, IntentNonce,
    SignedIntentFormDescriptor, SignedIntentProduct, VoucherNonce,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use super::interface_error::IdempotencyStoreDeclarationError;
use super::interface_identifiers::IdempotencyNamespace;
use super::interface_keys_and_leases::NamespacedStageKey;

/// Closed input-fingerprint slot-source form descriptor governing how an input slot enters [`super::InputFingerprintRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InputFingerprintSlotForm {
    /// Canonical public product encoding bounded to `1..=MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`.
    PublicProductEncoding {
        /// Declared maximum encoded byte length of the public product slot.
        declared_max_encoded_bytes: usize,
    },
    /// Secret-wrapped input fingerprinted via [`boundary_wrappers::secret_wrapper::SecretWrapper::keyed_digest`] without exposing raw secret bytes.
    SecretWrapperDigest {
        /// Closed secret form descriptor declaring material kind, custody class, and byte length.
        secret_form: SecretFormDescriptor,
    },
    /// Single-use-wrapped input fingerprinted via borrow-only [`SingleUseWrapper::keyed_digest`] without consuming custody.
    SingleUseWrapperDigest {
        /// Closed single-use form descriptor declaring scope, payload kind, and byte length.
        single_use_form: SingleUseFormDescriptor,
    },
}

/// Constructor parameters for [`InputFingerprintSlot::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InputFingerprintSlotConstructorParams {
    /// Zero-based canonical input slot index within the stage input object.
    pub slot_index: u16,
    /// Closed slot-source form descriptor validated against declared bounds.
    pub slot_form: InputFingerprintSlotForm,
    /// Non-zero `64`-byte `KMAC256` [`KeyedDigest`] computed over the slot input.
    pub slot_digest: KeyedDigest,
}

/// Validated per-slot keyed-digest entry within an [`InputFingerprintRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InputFingerprintSlot {
    pub(super) slot_index: u16,
    pub(super) slot_form: InputFingerprintSlotForm,
    pub(super) slot_digest: KeyedDigest,
}

/// Constructor parameters for [`InputFingerprintRecord::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputFingerprintRecordConstructorParams {
    /// Composite stage [`InputFingerprint`] binding public context and all per-slot digests.
    pub composite_fingerprint: InputFingerprint,
    /// Non-empty strictly ascending [`InputFingerprintSlot`] entries (`1..=MAX_INPUT_FINGERPRINT_SLOTS`).
    pub slots: Vec<InputFingerprintSlot>,
}

/// Aggregate stage input-fingerprint record pairing a composite [`InputFingerprint`] with ordered slot digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputFingerprintRecord {
    pub(super) composite_fingerprint: InputFingerprint,
    pub(super) slots: Vec<InputFingerprintSlot>,
}

/// Infallible constructor parameters for [`InputFingerprintRecord::from_single_slot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SingleSlotInputFingerprintParams {
    /// Composite stage [`InputFingerprint`] binding public context and the single slot digest.
    pub composite_fingerprint: InputFingerprint,
    /// Validated single [`InputFingerprintSlot`].
    pub slot: InputFingerprintSlot,
}

/// Infallible constructor parameters for [`StagePayloadComparison::from_stage_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagePayloadFromStageKeyParams {
    /// Validated [`NamespacedStageKey`] identifying the stage record.
    pub stage_key: NamespacedStageKey,
    /// Recorded stage [`InputFingerprint`].
    pub recorded_fingerprint: InputFingerprint,
    /// Presented retry [`InputFingerprint`].
    pub presented_fingerprint: InputFingerprint,
    /// Recorded optional [`ServiceDeduplicationIdentity`].
    pub recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    /// Presented retry optional [`ServiceDeduplicationIdentity`].
    pub presented_deduplication: Option<ServiceDeduplicationIdentity>,
}

/// Fallible constructor parameters for [`StagePayloadComparison::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagePayloadComparisonConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`] owning the stage record.
    pub namespace: IdempotencyNamespace,
    /// Candidate [`StageIdempotencyKey`] checked against `StageLeasesAndOutcomes`.
    pub stage_key: StageIdempotencyKey,
    /// Recorded stage [`InputFingerprint`].
    pub recorded_fingerprint: InputFingerprint,
    /// Presented retry [`InputFingerprint`].
    pub presented_fingerprint: InputFingerprint,
    /// Recorded optional [`ServiceDeduplicationIdentity`].
    pub recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    /// Presented retry optional [`ServiceDeduplicationIdentity`].
    pub presented_deduplication: Option<ServiceDeduplicationIdentity>,
}

/// Validated stage-payload comparison candidate narrowed via [`StagePayloadMismatchWitness::classify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagePayloadComparison {
    pub(super) stage_key: NamespacedStageKey,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) presented_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) presented_deduplication: Option<ServiceDeduplicationIdentity>,
}

/// Closed two-arm stage-payload comparison classification returned by [`StagePayloadMismatchWitness::classify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassifiedStagePayload {
    /// Recorded and presented fingerprints and optional deduplication identities matched identically.
    Matched {
        /// Validated [`NamespacedStageKey`] boxed to keep enum variants balanced under `clippy::large_enum_variant`.
        stage_key: Box<NamespacedStageKey>,
        /// Matched [`InputFingerprint`].
        input_fingerprint: InputFingerprint,
        /// Matched optional boxed [`ServiceDeduplicationIdentity`].
        deduplication_identity: Option<Box<ServiceDeduplicationIdentity>>,
    },
    /// Either `InputFingerprint` or `Option<ServiceDeduplicationIdentity>` diverged under the same key.
    Mismatched(Box<StagePayloadMismatchWitness>),
}

/// Constructor parameters (and `into_parts` projection) for [`StagePayloadMismatchWitness`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagePayloadMismatchWitnessConstructorParams {
    /// Validated [`NamespacedStageKey`] under which payload divergence was observed.
    pub stage_key: NamespacedStageKey,
    /// Recorded stage [`InputFingerprint`].
    pub recorded_fingerprint: InputFingerprint,
    /// Presented retry [`InputFingerprint`].
    pub presented_fingerprint: InputFingerprint,
    /// Recorded optional [`ServiceDeduplicationIdentity`].
    pub recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    /// Presented retry optional [`ServiceDeduplicationIdentity`].
    pub presented_deduplication: Option<ServiceDeduplicationIdentity>,
}

/// Validated protocol witness proving `KeyPayloadMismatch` divergence on fingerprint or deduplication identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagePayloadMismatchWitness {
    pub(super) stage_key: NamespacedStageKey,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) presented_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) presented_deduplication: Option<ServiceDeduplicationIdentity>,
}

/// Closed custody-slot form descriptor classifying every single-use product admitted into durable store custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SingleUseCustodySlotForm {
    /// Raw [`SingleUseWrapper`] carrying a `CustodyProtected` secret or `PublicUnscoped` artifact.
    RawWrapper(SingleUseFormDescriptor),
    /// Registry-assigned single-use deployment identifier allocation ([`SingleUseDeploymentId`]).
    DeploymentAllocation(DeploymentIdFormDescriptor),
    /// Custody-protected single-use credential issuance secret ([`IssuanceSecretProduct`]).
    IssuanceSecret(IssuanceSecretFormDescriptor),
    /// Single-use external-wallet signed intent frame ([`SignedIntentProduct`]).
    SignedIntent(SignedIntentFormDescriptor),
    /// Single-use claim-verifier voucher frame ([`ClaimVoucherProduct`]).
    ClaimVoucher(ClaimVoucherFormDescriptor),
}

/// Move-only live single-use custody value transferred into or out of [`SingleUseCustodySlot`].
pub enum SingleUseCustodyValue {
    /// Move-only raw [`SingleUseWrapper`].
    RawWrapper(SingleUseWrapper),
    /// Move-only [`SingleUseDeploymentId`] allocation.
    DeploymentAllocation(SingleUseDeploymentId),
    /// Move-only secret-bearing [`IssuanceSecretProduct`].
    IssuanceSecret(IssuanceSecretProduct),
    /// Move-only [`SignedIntentProduct`].
    SignedIntent(SignedIntentProduct),
    /// Move-only [`ClaimVoucherProduct`].
    ClaimVoucher(ClaimVoucherProduct),
}

/// Move-only custody-eligible protocol-product subset admitted infallibly by [`SingleUseCustodySlot::from_protocol_product`].
pub enum CustodyEligibleProtocolProduct {
    /// Move-only [`SingleUseDeploymentId`] allocation.
    DeploymentAllocation(SingleUseDeploymentId),
    /// Move-only secret-bearing [`IssuanceSecretProduct`].
    IssuanceSecret(IssuanceSecretProduct),
    /// Move-only [`SignedIntentProduct`].
    SignedIntent(SignedIntentProduct),
    /// Move-only [`ClaimVoucherProduct`].
    ClaimVoucher(ClaimVoucherProduct),
}

/// Move-only infallible constructor parameters for [`SingleUseCustodySlot::from_protocol_product`].
pub struct ProtocolProductCustodySlotParams {
    /// Zero-based canonical input or output custody slot index.
    pub slot_index: u16,
    /// Custody-eligible move-only protocol product.
    pub product: CustodyEligibleProtocolProduct,
}

/// Move-only constructor parameters for [`SingleUseCustodySlot::try_new`].
pub struct SingleUseCustodySlotConstructorParams {
    /// Zero-based canonical input or output custody slot index.
    pub slot_index: u16,
    /// Expected [`SingleUseCustodySlotForm`] checked before taking custody.
    pub slot_form: SingleUseCustodySlotForm,
    /// Move-only [`SingleUseCustodyValue`] preserved unconsumed on validation failure.
    pub value: SingleUseCustodyValue,
}

/// Move-only indexed single-use custody slot encapsulating a custody-eligible [`SingleUseCustodyValue`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-CUSTODY-SLOT-INELIGIBLE-FORM-RECOVERED, BRANCH-CUSTODY-SLOT-VALID-AND-CONSUME
/// // Contract: SingleUseCustodySlot::try_new refuses MemoryOnly secrets while recovering the unconsumed value by move, and admits CustodyProtected single-use wrappers.
/// // Arrange: one MemoryOnly DecryptedCredential SingleUseWrapper and one CustodyProtected IdentitySigningKey SingleUseWrapper.
/// // Act: attempt SingleUseCustodySlot::try_new on both values, recovering the rejected unconsumed value via into_unconsumed().
/// // Assert: MemoryOnly returns MemoryOnlyCustodyForbidden with intact unconsumed value, and CustodyProtected admits and extracts via into_value().
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use idempotency_store_port::declaration::{
///     IdempotencyStoreDeclarationError, SingleUseCustodySlot,
///     SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
/// };
///
/// // Arrange
/// let mem_secret_form = SecretFormDescriptor::DecryptedCredential { declared_byte_length: 4 };
/// let mem_su_form = SingleUseFormDescriptor::AssetScoped { secret_form: mem_secret_form };
/// let mem_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: mem_su_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: mem_secret_form,
///             secret_bytes: vec![1, 2, 3, 4],
///         },
///     )?),
/// })?;
/// let ok_secret_form = SecretFormDescriptor::IdentitySigningKey { declared_byte_length: 4 };
/// let ok_su_form = SingleUseFormDescriptor::AssetScoped { secret_form: ok_secret_form };
/// let ok_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: ok_su_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: ok_secret_form,
///             secret_bytes: vec![5, 6, 7, 8],
///         },
///     )?),
/// })?;
///
/// // Act
/// let rejected = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
///     slot_index: 0,
///     slot_form: SingleUseCustodySlotForm::RawWrapper(mem_su_form),
///     value: SingleUseCustodyValue::RawWrapper(mem_wrapper),
/// })
/// .expect_err("MemoryOnly secret is refused durable custody");
/// let reason = rejected.reason().clone();
/// let recovered = rejected.into_unconsumed();
/// let admitted = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
///     slot_index: 1,
///     slot_form: SingleUseCustodySlotForm::RawWrapper(ok_su_form),
///     value: SingleUseCustodyValue::RawWrapper(ok_wrapper),
/// })
/// .map_err(|err| err.reason().clone())?;
///
/// // Assert
/// assert_eq!(
///     reason,
///     IdempotencyStoreDeclarationError::MemoryOnlyCustodyForbidden {
///         material_kind: SecretMaterialKind::DecryptedCredential,
///     }
/// );
/// assert_eq!(recovered.slot_form(), SingleUseCustodySlotForm::RawWrapper(mem_su_form));
/// assert_eq!(admitted.slot_index(), 1);
/// assert_eq!(admitted.into_value().slot_form(), SingleUseCustodySlotForm::RawWrapper(ok_su_form));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SingleUseCustodySlot {
    pub(super) slot_index: u16,
    pub(super) slot_form: SingleUseCustodySlotForm,
    pub(super) value: SingleUseCustodyValue,
}

/// Move-only pre-custody refusal pairing [`IdempotencyStoreDeclarationError`] with the unconsumed [`SingleUseCustodyValue`].
pub struct SingleUseCustodySlotRejectedError {
    pub(super) reason: IdempotencyStoreDeclarationError,
    pub(super) unconsumed: Box<SingleUseCustodyValue>,
}

/// Closed persistence envelope distinguishing authenticated at-rest ciphertexts from canonical public bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyStorageEnvelope {
    /// Authenticated AEAD ciphertext (`MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES..=MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES`) required for secret-bearing custody slots.
    AtRestEncryptedCiphertext {
        /// Authenticated ciphertext payload including header, nonce, and AEAD tag bytes.
        ciphertext_bytes: Vec<u8>,
    },
    /// Canonical non-secret single-use encoding (`MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH`) for public single-use slots.
    CanonicalPublicBytes {
        /// Plain canonical public product encoding bytes.
        encoded_bytes: Vec<u8>,
    },
}

/// Constructor parameters for [`EncryptedCustodySlotRecord::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedCustodySlotRecordConstructorParams {
    /// Zero-based custody slot index.
    pub slot_index: u16,
    /// Custody-eligible [`SingleUseCustodySlotForm`] governing encryption requirements.
    pub slot_form: SingleUseCustodySlotForm,
    /// Non-zero `64`-byte `KMAC256` [`KeyedDigest`] of the custodied payload.
    pub payload_digest: KeyedDigest,
    /// Persistence envelope aligned with `slot_form.requires_at_rest_encryption()`.
    pub storage_envelope: CustodyStorageEnvelope,
}

/// Validated durable persistence record for an in-flight or claim-once single-use custody slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedCustodySlotRecord {
    pub(super) slot_index: u16,
    pub(super) slot_form: SingleUseCustodySlotForm,
    pub(super) payload_digest: KeyedDigest,
    pub(super) storage_envelope: CustodyStorageEnvelope,
}

/// Closed form descriptor classifying signature-byte-independent external-service deduplication identities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceDeduplicationForm {
    /// Chain-scoped explicit account intent nonce (`(chain_id, acting_principal, action_kind, intent_nonce)`).
    ChainIntentNonce {
        /// Expected principal width (`EvmBytes20` on `eip155`, `ProtocolBytes64` on `chainpq`).
        principal_form: PrincipalIdFormDescriptor,
    },
    /// Chain-scoped claim-voucher spend tuple (`(chain_id, verifier_key_id, voucher_nonce)`).
    ClaimVoucherIdentifier,
    /// Post-quantum anchor key-commitment rotation sequence counter (`ML-DSA-87` authority required).
    KeyRotationCounter {
        /// Acting principal width (`EvmBytes20` or `ProtocolBytes64`).
        principal_form: PrincipalIdFormDescriptor,
        /// Initial or rotation-guarded post-quantum key-commitment form descriptor.
        pq_commitment_form: PqKeyCommitmentFormDescriptor,
        /// Authorizing signature scheme (must hold `has_pq_rotation_and_migration_authority()`).
        signer_scheme: SignatureSchemeId,
    },
    /// Settlement-registry deployment, optional entitlement, and optional interval allocation identity.
    RegistryDeploymentAllocation {
        /// Deployment identifier form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Minimum required settlement finality tier.
        minimum_tier: SettlementTierIdentifier,
    },
    /// Content-addressed Merkle artifact root commitment identity.
    MerkleArtifactRoot {
        /// Verified-streaming Merkle commitment scheme.
        commitment_scheme: CommitmentSchemeId,
    },
    /// Host-scoped local filesystem or OS-service resource deduplication label.
    HostScopedLabel,
}

/// Constructor input enumerating candidate external-service deduplication identities validated by [`ServiceDeduplicationIdentity::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ServiceDeduplicationIdentityConstructorParams {
    /// Chain-scoped explicit account intent nonce candidate.
    ChainIntent {
        /// Validated `CAIP-2` chain identifier (`eip155:<id>` or `chainpq:<id>`).
        chain_id: Caip2ChainId,
        /// Acting account principal whose form must match `chain_id.namespace()`.
        acting_principal: PrincipalId,
        /// Closed signed-intent action kind.
        action_kind: IntentActionKind,
        /// Explicit monotonic signed account sequence counter.
        intent_nonce: IntentNonce,
    },
    /// Chain-scoped claim-voucher spend tuple candidate.
    ClaimVoucher {
        /// Validated `CAIP-2` chain identifier.
        chain_id: Caip2ChainId,
        /// Non-zero `64`-byte claim-verifier logical key identifier.
        verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
        /// Explicit non-zero claim-voucher identifier.
        voucher_nonce: VoucherNonce,
    },
    /// Post-quantum anchor key-commitment rotation counter candidate.
    KeyRotation {
        /// Acting account principal.
        acting_principal: PrincipalId,
        /// Post-quantum key-commitment form descriptor.
        pq_commitment_form: PqKeyCommitmentFormDescriptor,
        /// Authorizing signature scheme (`SignatureSchemeId::MlDsa87` required).
        signer_scheme: SignatureSchemeId,
        /// Explicit replay-keying mode (`ReplayKeyingModeIdentifier::RotationCounter` required).
        replay_mode: ReplayKeyingModeIdentifier,
        /// Non-zero monotonic rotation counter (`>= 1`).
        rotation_counter: u64,
    },
    /// Settlement-registry deployment allocation candidate.
    RegistryDeployment {
        /// Validated non-zero deployment identifier.
        deployment_id: DeploymentId,
        /// Optional entitlement identifier scoped under `deployment_id`.
        entitlement_id: Option<EntitlementId>,
        /// Optional interval index scoped under `deployment_id`.
        interval_index: Option<IntervalIndex>,
        /// Minimum settlement finality tier required before treating the allocation as settled.
        minimum_tier: SettlementTierIdentifier,
    },
    /// Content-addressed Merkle artifact root candidate.
    MerkleArtifact {
        /// Validated non-zero `64`-byte Merkle root commitment.
        artifact_root: MerkleRoot,
    },
    /// Host-scoped local resource deduplication label candidate.
    HostResource {
        /// Non-empty trimmed printable resource label (`MIN_LOCAL_DEDUPLICATION_LABEL_BYTES..=MAX_LOCAL_DEDUPLICATION_LABEL_BYTES`, zero control/NUL bytes).
        resource_label: String,
    },
}

/// Validated signature-byte-independent external-service deduplication identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ServiceDeduplicationIdentity {
    /// Chain-scoped explicit account intent nonce identity.
    ChainIntent {
        /// Validated `CAIP-2` chain identifier (`eip155:<id>` or `chainpq:<id>`).
        chain_id: Caip2ChainId,
        /// Acting account principal aligned with `chain_id.namespace()`.
        acting_principal: PrincipalId,
        /// Closed signed-intent action kind.
        action_kind: IntentActionKind,
        /// Explicit monotonic signed account sequence counter.
        intent_nonce: IntentNonce,
    },
    /// Chain-scoped claim-voucher spend tuple identity.
    ClaimVoucher {
        /// Validated `CAIP-2` chain identifier.
        chain_id: Caip2ChainId,
        /// Non-zero `64`-byte claim-verifier logical key identifier.
        verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
        /// Explicit non-zero claim-voucher identifier.
        voucher_nonce: VoucherNonce,
    },
    /// Post-quantum anchor key-commitment rotation counter identity.
    KeyRotation {
        /// Acting account principal.
        acting_principal: PrincipalId,
        /// Post-quantum key-commitment form descriptor.
        pq_commitment_form: PqKeyCommitmentFormDescriptor,
        /// Authoritative post-quantum rotation signer scheme (`MlDsa87`).
        signer_scheme: SignatureSchemeId,
        /// Validated rotation replay-keying mode (`RotationCounter`).
        replay_mode: ReplayKeyingModeIdentifier,
        /// Non-zero monotonic rotation sequence counter.
        rotation_counter: u64,
    },
    /// Settlement-registry deployment allocation identity.
    RegistryDeployment {
        /// Validated non-zero deployment identifier.
        deployment_id: DeploymentId,
        /// Optional entitlement identifier.
        entitlement_id: Option<EntitlementId>,
        /// Optional interval index.
        interval_index: Option<IntervalIndex>,
        /// Minimum settlement finality tier.
        minimum_tier: SettlementTierIdentifier,
    },
    /// Content-addressed Merkle artifact root identity.
    MerkleArtifact {
        /// Validated non-zero `64`-byte Merkle root commitment.
        artifact_root: MerkleRoot,
    },
    /// Host-scoped local resource deduplication label identity.
    HostResource {
        /// Validated trimmed printable resource label.
        resource_label: String,
    },
}

/// Validated protocol-product deduplication sum admitted infallibly via [`ServiceDeduplicationIdentity::from_validated_product`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ValidatedDeduplicationProduct {
    /// Settlement-registry deployment allocation backed by validated protocol products.
    RegistryDeployment {
        /// Validated non-zero deployment identifier.
        deployment_id: DeploymentId,
        /// Optional entitlement identifier.
        entitlement_id: Option<EntitlementId>,
        /// Optional interval index.
        interval_index: Option<IntervalIndex>,
        /// Minimum settlement finality tier.
        minimum_tier: SettlementTierIdentifier,
    },
    /// Content-addressed Merkle artifact root backed by a validated [`MerkleRoot`].
    MerkleArtifact {
        /// Validated non-zero `64`-byte Merkle root commitment.
        artifact_root: MerkleRoot,
    },
    /// Authoritative `ML-DSA-87` post-quantum key-commitment rotation backed by `NonZeroU64`.
    MlDsa87KeyRotation {
        /// Validated acting account principal.
        acting_principal: PrincipalId,
        /// Post-quantum key-commitment form descriptor.
        pq_commitment_form: PqKeyCommitmentFormDescriptor,
        /// Non-zero monotonic rotation counter (`>= 1`).
        rotation_counter: std::num::NonZeroU64,
    },
}

/// Infallible constructor parameters for [`ServiceDeduplicationIdentity::from_validated_product`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidatedDeduplicationIdentityParams {
    /// Validated deduplication product mapped directly into [`ServiceDeduplicationIdentity`].
    pub product: ValidatedDeduplicationProduct,
}
