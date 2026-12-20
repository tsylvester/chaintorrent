//! Owned custody blob header, upgrade verification descriptor, input/output form descriptors, stage plan parameters, and member declaration structures for [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::InputFingerprint;
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface_identifiers::{
    AdmittedHandshakeSchemePair, CustodyBlobVersion, CustodyBlobVersionProgression,
    CustodyDerivationBranch, CustodyIdentifier, CustodyInheritedProperty, CustodyInputSlot,
    CustodyKdfProfile, CustodyOutputSlot, CustodyRecordKind, CustodyRecoveryMode, DeviceRole,
    IssuanceCustodyOrigin, RecipientEnvelopeAlgebra, RoleScopedRecordAndBranch,
    WrappingKeyProtectionKind,
};

/// Infallible typed-state constructor input for [`CustodyBlobHeader::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyBlobHeaderInfallibleParams {
    /// Additive custody-blob format version.
    pub blob_version: CustodyBlobVersion,
    /// Owning custody adapter member identifier.
    pub adapter_identifier: CustodyIdentifier,
    /// Role-scoped record kind and derivation branch pair.
    pub role_scoped: RoleScopedRecordAndBranch,
    /// Backing wrapping-key protection class.
    pub wrapping_key_protection: WrappingKeyProtectionKind,
    /// Key-derivation profile.
    pub kdf_profile: CustodyKdfProfile,
    /// Bound principal identifier form descriptor.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Nonzero wrapping-key generation counter (`>= 1`).
    pub wrapping_key_generation: NonZeroU64,
    /// Nonzero derivation generation counter (`>= 1`).
    pub derivation_generation: NonZeroU64,
    /// Validated non-zero `64`-byte wrapping-key reference digest.
    pub wrapping_key_reference_digest: InputFingerprint,
    /// Validated non-zero `64`-byte derivation salt digest.
    pub derivation_salt_digest: InputFingerprint,
}

/// Boundary constructor input validated by [`CustodyBlobHeader::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyBlobHeaderConstructorParams {
    /// Additive custody-blob format version.
    pub blob_version: CustodyBlobVersion,
    /// Owning custody adapter member identifier.
    pub adapter_identifier: CustodyIdentifier,
    /// Owning device custody role.
    pub device_role: DeviceRole,
    /// Stored custody record classification.
    pub record_kind: CustodyRecordKind,
    /// Backing wrapping-key protection class.
    pub wrapping_key_protection: WrappingKeyProtectionKind,
    /// Key-derivation profile.
    pub kdf_profile: CustodyKdfProfile,
    /// Key-derivation hierarchy branch.
    pub derivation_branch: CustodyDerivationBranch,
    /// Bound principal identifier form descriptor.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Wrapping-key generation counter (`>= MIN_CUSTODY_KEY_GENERATION`).
    pub wrapping_key_generation: u64,
    /// Derivation generation counter (`>= MIN_CUSTODY_KEY_GENERATION`).
    pub derivation_generation: u64,
    /// Non-zero `64`-byte wrapping-key reference digest.
    pub wrapping_key_reference_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte derivation salt digest.
    pub derivation_salt_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Validated canonical `152`-byte additive version-headed custody blob header (`IW-02`, `IW-04`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02, IW-04, IW-05, BRANCH-BLOB-HEADER-TRY-NEW-VALID, BRANCH-BLOB-HEADER-ENCODE-WIRE, BRANCH-BLOB-HEADER-DECODE-VALID
/// // Contract: CustodyBlobHeader encodes to 152 canonical bytes and decodes back identically via decode_wire.
/// // Arrange: valid V1 Keyring Root HolderSeed CustodyBlobHeaderConstructorParams.
/// // Act: construct via try_new, serialize via encode_wire, and parse via decode_wire.
/// // Assert: encoded slice has length 152 and decode_wire returns the identical CustodyBlobHeader.
/// use custody_port::declaration::{
///     CUSTODY_BLOB_HEADER_WIRE_BYTES, CustodyBlobHeader, CustodyBlobHeaderConstructorParams,
///     CustodyBlobVersion, CustodyDeclarationError, CustodyDerivationBranch, CustodyIdentifier,
///     CustodyKdfProfile, CustodyRecordKind, DeviceRole, MIN_CUSTODY_KEY_GENERATION,
///     WrappingKeyProtectionKind,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor,
/// };
///
/// // Arrange
/// let params = CustodyBlobHeaderConstructorParams {
///     blob_version: CustodyBlobVersion::V1,
///     adapter_identifier: CustodyIdentifier::Keyring,
///     device_role: DeviceRole::Root,
///     record_kind: CustodyRecordKind::HolderSeed,
///     wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///     kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///     derivation_branch: CustodyDerivationBranch::ControlAuthority,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     wrapping_key_generation: MIN_CUSTODY_KEY_GENERATION,
///     derivation_generation: MIN_CUSTODY_KEY_GENERATION,
///     wrapping_key_reference_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     derivation_salt_digest: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
/// };
///
/// // Act
/// let header = CustodyBlobHeader::try_new(params)?;
/// let wire = header.encode_wire();
/// let decoded = CustodyBlobHeader::decode_wire(&wire)?;
///
/// // Assert
/// assert_eq!(wire.len(), CUSTODY_BLOB_HEADER_WIRE_BYTES);
/// assert_eq!(decoded, header);
/// # Ok::<(), CustodyDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyBlobHeader {
    pub(super) blob_version: CustodyBlobVersion,
    pub(super) adapter_identifier: CustodyIdentifier,
    pub(super) device_role: DeviceRole,
    pub(super) record_kind: CustodyRecordKind,
    pub(super) wrapping_key_protection: WrappingKeyProtectionKind,
    pub(super) kdf_profile: CustodyKdfProfile,
    pub(super) derivation_branch: CustodyDerivationBranch,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) wrapping_key_generation: u64,
    pub(super) derivation_generation: u64,
    pub(super) wrapping_key_reference_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) derivation_salt_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Projected per-suite verification forms returned by [`UpgradeVerificationFormDescriptor::held_suite_verification_forms`] (`IW-04`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HeldEnvelopeSuiteForms {
    /// Held entitlement credential-KEM suite.
    pub credential_form: CredentialForm,
    /// Narrowed `CustodyProtected` recipient delivery envelope algebra.
    pub recipient_algebra: RecipientEnvelopeAlgebra,
    /// Corresponding recipient envelope public-key form descriptor.
    pub public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Corresponding recipient envelope secret-key form descriptor.
    pub secret_key_form: EnvelopeSecretKeyFormDescriptor,
    /// Corresponding credential-delivery envelope product form descriptor.
    pub envelope_form: EnvelopeProductFormDescriptor,
    /// Corresponding transient memory-only decrypted credential product form descriptor.
    pub transient_memory_only_credential_form: CredentialProductFormDescriptor,
}

/// Closed role-scoped handshake and PQ-anchor bindings for infallible [`UpgradeVerificationFormDescriptor::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerifiedUpgradeRoleBindings {
    /// `Root` upgrade verification binding an admitted handshake scheme pair and Day-1 `ML-DSA-87` PQ anchor commitment form.
    Root {
        /// Validated handshake commitment form and signing scheme pair.
        handshake_scheme: AdmittedHandshakeSchemePair,
        /// Required `Root` post-quantum anchor commitment form.
        pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor,
    },
    /// `Reader` upgrade verification binding per-device `ML-DSA-87` handshake commitment form with zero `Root` PQ anchor.
    Reader {
        /// Handshake commitment form admitting per-device `ML-DSA-87`.
        handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    },
}

/// Infallible typed-state constructor input for [`UpgradeVerificationFormDescriptor::new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpgradeVerificationFormInfallibleParams {
    /// Non-downgrading custody-blob version progression.
    pub version_progression: CustodyBlobVersionProgression,
    /// Role-scoped handshake and PQ-anchor bindings.
    pub role_bindings: VerifiedUpgradeRoleBindings,
    /// Wrapping-key protection backing the upgraded blobs.
    pub wrapping_key_protection: WrappingKeyProtectionKind,
    /// KDF profile backing the upgraded hierarchy.
    pub kdf_profile: CustodyKdfProfile,
    /// Bound principal identifier form descriptor.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Mandatory primary recipient envelope algebra guaranteeing a non-empty algebra set.
    pub primary_envelope_algebra: RecipientEnvelopeAlgebra,
    /// Additional registered or synced recipient envelope algebras.
    pub additional_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>,
    /// Held entitlement credential suites whose decryption must succeed transiently in memory before retiring old blobs.
    pub held_envelope_suites: BTreeSet<CredentialForm>,
}

/// Boundary constructor input validated by [`UpgradeVerificationFormDescriptor::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpgradeVerificationFormConstructorParams {
    /// Source custody-blob version being upgraded.
    pub source_blob_version: CustodyBlobVersion,
    /// Target custody-blob version (`source_blob_version.supports_upgrade_to(target_blob_version)`).
    pub target_blob_version: CustodyBlobVersion,
    /// Device custody role executing the upgrade check.
    pub device_role: DeviceRole,
    /// Wrapping-key protection backing the upgraded blobs.
    pub wrapping_key_protection: WrappingKeyProtectionKind,
    /// KDF profile backing the upgraded hierarchy.
    pub kdf_profile: CustodyKdfProfile,
    /// Bound principal identifier form descriptor.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Handshake key-commitment form descriptor.
    pub handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Signing scheme re-derived and verified during upgrade.
    pub signing_scheme: SignatureSchemeId,
    /// Required `Some` on `Root` and `None` on `Reader`.
    pub pq_anchor_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Boundary envelope algebras narrowed to non-empty `CustodyProtected` recipient algebras.
    pub envelope_algebras: BTreeSet<EnvelopeAlgebraIdentifier>,
    /// Held entitlement credential suites requiring memory-only decryption verification.
    pub held_envelope_suites: BTreeSet<CredentialForm>,
}

/// Validated `IW-02` / `IW-04` held-envelope upgrade-verification form descriptor.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpgradeVerificationFormDescriptor {
    pub(super) source_blob_version: CustodyBlobVersion,
    pub(super) target_blob_version: CustodyBlobVersion,
    pub(super) device_role: DeviceRole,
    pub(super) wrapping_key_protection: WrappingKeyProtectionKind,
    pub(super) kdf_profile: CustodyKdfProfile,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    pub(super) signing_scheme: SignatureSchemeId,
    pub(super) pq_anchor_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    pub(super) registered_or_synced_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>,
    pub(super) held_envelope_suites: BTreeSet<CredentialForm>,
}

/// Closed inheritance mapping naming which [`CustodyInputSlot`] supplies a [`CustodyInheritedProperty`] on a [`CustodyOutputSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyOutputInheritanceRule {
    /// Emitted output slot carrying the inherited property.
    pub output_slot: CustodyOutputSlot,
    /// Form property inherited from input to output.
    pub inherited_property: CustodyInheritedProperty,
    /// Source input slot supplying `inherited_property`.
    pub source_input_slot: CustodyInputSlot,
}

/// Closed input form descriptor declaring one variant per [`super::CustodyOperationKind`] (`IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyInputFormDescriptor {
    /// Input form for [`super::CustodyOperationKind::ProvisionRootAuthority`].
    ProvisionRootAuthority {
        /// Emitted custody-blob version.
        blob_version: CustodyBlobVersion,
        /// Bound principal identifier form.
        principal_id_form: PrincipalIdFormDescriptor,
        /// Handshake key-commitment form.
        handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
        /// Root identity signing scheme.
        signing_scheme: SignatureSchemeId,
        /// Day-1 `ML-DSA-87` PQ anchor commitment form.
        pq_anchor_form: PqKeyCommitmentFormDescriptor,
    },
    /// Input form for [`super::CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets`].
    ProvisionDeviceAndEnvelopeSecrets {
        /// Target device custody role (`Root` or `Reader`).
        device_role: DeviceRole,
        /// Emitted custody-blob version.
        blob_version: CustodyBlobVersion,
        /// Bound principal identifier form.
        principal_id_form: PrincipalIdFormDescriptor,
        /// Handshake key-commitment form admitting per-device `ML-DSA-87`.
        handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
        /// Recipient credential-delivery envelope algebra.
        recipient_envelope_algebra: RecipientEnvelopeAlgebra,
    },
    /// Input form for [`super::CustodyOperationKind::StoreErasedRzIssuanceSecret`].
    StoreErasedRzIssuanceSecret {
        /// Emitted custody-blob version.
        blob_version: CustodyBlobVersion,
        /// Issuance-secret custody provenance.
        issuance_origin: IssuanceCustodyOrigin,
        /// `R_Z`-erased credential-KEM issuance-secret form descriptor.
        issuance_secret_form: IssuanceSecretFormDescriptor,
    },
    /// Input form for [`super::CustodyOperationKind::PersistEntitlementEnvelope`].
    PersistEntitlementEnvelope {
        /// Target device custody role (`Root` or `Reader`).
        device_role: DeviceRole,
        /// Emitted custody-blob version.
        blob_version: CustodyBlobVersion,
        /// Bound entitlement identifier form descriptor.
        entitlement_id_form: EntitlementIdFormDescriptor,
        /// Bound interval index form descriptor.
        interval_index_form: IntervalIndexFormDescriptor,
        /// Candidate envelope product form descriptor (refusing `Q17g` pairwise sync forms).
        envelope_form: EnvelopeProductFormDescriptor,
    },
    /// Input form for [`super::CustodyOperationKind::VerifyAndStageInPlaceUpgrade`].
    VerifyAndStageInPlaceUpgrade(UpgradeVerificationFormDescriptor),
    /// Input form for [`super::CustodyOperationKind::FinalizeVerifiedUpgrade`].
    FinalizeVerifiedUpgrade {
        /// Target device custody role.
        device_role: DeviceRole,
        /// Superseded source custody-blob version.
        source_blob_version: CustodyBlobVersion,
        /// Verified target custody-blob version.
        target_blob_version: CustodyBlobVersion,
        /// Bound principal identifier form descriptor.
        principal_id_form: PrincipalIdFormDescriptor,
    },
    /// Input form for [`super::CustodyOperationKind::RecoverRootFromHolderSeed`].
    RecoverRootFromHolderSeed {
        /// Emitted custody-blob version.
        blob_version: CustodyBlobVersion,
        /// Bound principal identifier form descriptor.
        principal_id_form: PrincipalIdFormDescriptor,
        /// Preserve-bindings vs explicit-rotation recovery mode.
        recovery_mode: CustodyRecoveryMode,
        /// Handshake key-commitment form descriptor.
        handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
        /// Recovered identity signing scheme.
        signing_scheme: SignatureSchemeId,
        /// Recovered PQ anchor commitment form descriptor.
        pq_anchor_form: PqKeyCommitmentFormDescriptor,
    },
    /// Input form for [`super::CustodyOperationKind::PurgeRevokedDeviceCustody`].
    PurgeRevokedDeviceCustody {
        /// Target device custody role.
        device_role: DeviceRole,
        /// Blob version under purge.
        blob_version: CustodyBlobVersion,
        /// Bound principal identifier form descriptor.
        principal_id_form: PrincipalIdFormDescriptor,
    },
    /// Input form for [`super::CustodyOperationKind::ReadCustodiedMaterial`].
    ReadCustodiedMaterial {
        /// Requesting device custody role.
        device_role: DeviceRole,
        /// Expected custody-blob version.
        blob_version: CustodyBlobVersion,
        /// Target custody record kind (validated against `device_role`).
        record_kind: CustodyRecordKind,
        /// Bound principal identifier form descriptor.
        principal_id_form: PrincipalIdFormDescriptor,
    },
}

/// Closed output form descriptor declaring one variant per [`super::CustodyOperationKind`] (`IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyOutputFormDescriptor {
    /// Output form for [`super::CustodyOperationKind::ProvisionRootAuthority`].
    ProvisionRootAuthority {
        /// Emitted custody-blob version.
        blob_version: CustodyBlobVersion,
        /// Bound principal identifier form.
        principal_id_form: PrincipalIdFormDescriptor,
        /// Emitted handshake key-commitment form.
        handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
        /// Emitted Day-1 `ML-DSA-87` PQ anchor commitment form.
        pq_anchor_form: PqKeyCommitmentFormDescriptor,
    },
    /// Output form for [`super::CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets`].
    ProvisionDeviceAndEnvelopeSecrets {
        /// Owning device custody role.
        device_role: DeviceRole,
        /// Emitted custody-blob version.
        blob_version: CustodyBlobVersion,
        /// Bound principal identifier form.
        principal_id_form: PrincipalIdFormDescriptor,
        /// Emitted handshake key-commitment form.
        handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
        /// Emitted recipient envelope public-key algebra.
        recipient_envelope_algebra: RecipientEnvelopeAlgebra,
    },
    /// Output form for [`super::CustodyOperationKind::StoreErasedRzIssuanceSecret`].
    StoreErasedRzIssuanceSecret {
        /// Emitted custody-blob version.
        blob_version: CustodyBlobVersion,
        /// Stored `R_Z`-erased issuance-secret form descriptor.
        issuance_secret_form: IssuanceSecretFormDescriptor,
    },
    /// Output form for [`super::CustodyOperationKind::PersistEntitlementEnvelope`].
    PersistEntitlementEnvelope {
        /// Owning device custody role.
        device_role: DeviceRole,
        /// Emitted custody-blob version.
        blob_version: CustodyBlobVersion,
        /// Persisted entitlement identifier form descriptor.
        entitlement_id_form: EntitlementIdFormDescriptor,
        /// Persisted interval index form descriptor.
        interval_index_form: IntervalIndexFormDescriptor,
        /// Narrowed recipient credential-KEM suite form.
        credential_form: CredentialForm,
    },
    /// Output form for [`super::CustodyOperationKind::VerifyAndStageInPlaceUpgrade`].
    VerifyAndStageInPlaceUpgrade {
        /// Owning device custody role.
        device_role: DeviceRole,
        /// Staged target custody-blob version.
        target_blob_version: CustodyBlobVersion,
        /// Bound principal identifier form descriptor.
        principal_id_form: PrincipalIdFormDescriptor,
        /// Held entitlement suites verified transiently in memory.
        verified_suites: BTreeSet<CredentialForm>,
    },
    /// Output form for [`super::CustodyOperationKind::FinalizeVerifiedUpgrade`].
    FinalizeVerifiedUpgrade {
        /// Owning device custody role.
        device_role: DeviceRole,
        /// Finalized custody-blob version.
        target_blob_version: CustodyBlobVersion,
        /// Bound principal identifier form descriptor.
        principal_id_form: PrincipalIdFormDescriptor,
    },
    /// Output form for [`super::CustodyOperationKind::RecoverRootFromHolderSeed`].
    RecoverRootFromHolderSeed {
        /// Emitted custody-blob version.
        blob_version: CustodyBlobVersion,
        /// Bound principal identifier form descriptor.
        principal_id_form: PrincipalIdFormDescriptor,
        /// Re-derived handshake commitment form descriptor.
        handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
        /// Re-derived PQ anchor commitment form descriptor.
        pq_anchor_form: PqKeyCommitmentFormDescriptor,
    },
    /// Output form for [`super::CustodyOperationKind::PurgeRevokedDeviceCustody`].
    PurgeRevokedDeviceCustody {
        /// Purged device custody role.
        device_role: DeviceRole,
        /// Bound principal identifier form descriptor.
        principal_id_form: PrincipalIdFormDescriptor,
    },
    /// Output form for [`super::CustodyOperationKind::ReadCustodiedMaterial`].
    ReadCustodiedMaterial {
        /// Requesting device custody role.
        device_role: DeviceRole,
        /// Read custody record kind.
        record_kind: CustodyRecordKind,
        /// Bound principal identifier form descriptor.
        principal_id_form: PrincipalIdFormDescriptor,
    },
}
