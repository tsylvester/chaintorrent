//! Implementations of parameterized closed form descriptors, validated bounded value primitives, and single-use input slot validation for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};

use super::interface::{
    CasCommitArtifactFormsCheckParams, CasCommitProvenanceForm, CasCommitProvenanceKind,
    CasDeclarationError, CasInputSlotForms, CasNonZeroQuotaBytesParams,
    CasProjectPinFromFingerprintParams, CasProjectPinId, CasProjectPinIdConstructorParams,
    CasProjectPinIdTryNewReturn, CasQuotaBytes, CasQuotaBytesConstructorParams,
    CasQuotaBytesTryNewReturn, CasQuotaFormDescriptor, CasQuotaMode, CasRootFormAdmissionReturn,
    CasRootFormDescriptor, CasSingleUseSlotCheckReturn, CasTarballByteLimit,
    CasTarballByteLimitConstructorParams, CasTarballByteLimitTryNewReturn, CasTarballLimitPreset,
    CasTarballLimitPresetParams, MAX_CAS_TARBALL_BYTE_LENGTH, MIN_CAS_TARBALL_BYTE_LENGTH,
};

const STANDARD_PACKAGE_64_MIB_BYTES: u64 = 67_108_864;
const LARGE_SDK_256_MIB_BYTES: u64 = 268_435_456;

impl CasRootFormDescriptor {
    /// Complete ordered slice of both Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root forms (`FieldFrame` then `EvmAbi`).
    pub const ALL: [Self; 2] = [
        Self::CtMerkle512PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::CtMerkle512PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    ];

    /// Projects the canonical wire framing codec carried by this root form.
    #[must_use]
    pub const fn codec_kind(self) -> MerkleCodecKind {
        match self {
            Self::CtMerkle512PlaintextPublic { codec_kind } => codec_kind,
        }
    }

    /// Projects the fixed Option C1 commitment scheme (`CommitmentSchemeId::CtMerkle512_4kV1`).
    #[must_use]
    pub const fn scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::CtMerkle512PlaintextPublic { .. } => CommitmentSchemeId::CtMerkle512_4kV1,
        }
    }

    /// Projects the fixed object role (`MerkleObjectRole::Plaintext`).
    #[must_use]
    pub const fn object_role(self) -> MerkleObjectRole {
        match self {
            Self::CtMerkle512PlaintextPublic { .. } => MerkleObjectRole::Plaintext,
        }
    }

    /// Projects the fixed plaintext-root disclosure mode (`PlaintextRootDisclosureMode::Public`).
    #[must_use]
    pub const fn disclosure_mode(self) -> PlaintextRootDisclosureMode {
        match self {
            Self::CtMerkle512PlaintextPublic { .. } => PlaintextRootDisclosureMode::Public,
        }
    }

    /// Widens this CAS root form into [`MerkleRootForm::PlaintextPublic`].
    #[must_use]
    pub const fn into_merkle_root_form(self) -> MerkleRootForm {
        MerkleRootForm::PlaintextPublic {
            codec_kind: self.codec_kind(),
        }
    }

    /// Projects the aligned [`MerkleOutboardForm::PlaintextPublic`] for commit verification.
    #[must_use]
    pub const fn into_merkle_outboard_form(self) -> MerkleOutboardForm {
        MerkleOutboardForm::PlaintextPublic {
            codec_kind: self.codec_kind(),
        }
    }

    /// Projects the aligned [`MerkleVerifiedSliceForm::PlaintextPublic`] for commit verification.
    #[must_use]
    pub const fn into_merkle_verified_slice_form(self) -> MerkleVerifiedSliceForm {
        MerkleVerifiedSliceForm::PlaintextPublic {
            codec_kind: self.codec_kind(),
        }
    }

    /// Admits `MerkleRootForm::PlaintextPublic` into [`CasRootFormDescriptor`] and refuses all other variants (`PR-04`).
    pub const fn try_from_merkle_root_form(form: MerkleRootForm) -> CasRootFormAdmissionReturn {
        match form {
            MerkleRootForm::PlaintextPublic { codec_kind } => {
                Ok(Self::CtMerkle512PlaintextPublic { codec_kind })
            }
            MerkleRootForm::PlaintextKeyed { .. }
            | MerkleRootForm::PlaintextAbsent { .. }
            | MerkleRootForm::Ciphertext { .. }
            | MerkleRootForm::Sidecar { .. }
            | MerkleRootForm::ClaimSet { .. } => {
                Err(CasDeclarationError::NonPlaintextPublicCtMerkle512RootForm {
                    actual_form: form,
                })
            }
        }
    }

    /// Verifies that `outboard_form` and `verified_slice_form` are both `PlaintextPublic` with identical [`MerkleCodecKind`].
    #[must_use]
    pub const fn matches_commit_artifact_forms(
        self,
        params: CasCommitArtifactFormsCheckParams,
    ) -> bool {
        let expected_codec = self.codec_kind();
        let outboard_matches = match params.outboard_form {
            MerkleOutboardForm::PlaintextPublic { codec_kind } => {
                codec_kind.wire_code() == expected_codec.wire_code()
            }
            MerkleOutboardForm::PlaintextKeyed { .. }
            | MerkleOutboardForm::Ciphertext { .. }
            | MerkleOutboardForm::Sidecar { .. } => false,
        };
        let slice_matches = match params.verified_slice_form {
            MerkleVerifiedSliceForm::PlaintextPublic { codec_kind } => {
                codec_kind.wire_code() == expected_codec.wire_code()
            }
            MerkleVerifiedSliceForm::PlaintextKeyed { .. }
            | MerkleVerifiedSliceForm::Ciphertext { .. }
            | MerkleVerifiedSliceForm::Sidecar { .. } => false,
        };
        outboard_matches && slice_matches
    }
}

impl CasQuotaFormDescriptor {
    /// Projects the closed [`CasQuotaMode`] for this quota descriptor.
    #[must_use]
    pub const fn mode(self) -> CasQuotaMode {
        match self {
            Self::UnboundedRetention => CasQuotaMode::UnboundedRetention,
            Self::BoundedBytes { .. } => CasQuotaMode::BoundedBytes,
        }
    }

    /// Projects the optional positive [`CasQuotaBytes`] ceiling (`None` on `UnboundedRetention`).
    #[must_use]
    pub const fn max_retained_bytes(self) -> Option<CasQuotaBytes> {
        match self {
            Self::UnboundedRetention => None,
            Self::BoundedBytes { max_retained_bytes } => Some(max_retained_bytes),
        }
    }
}

impl CasCommitProvenanceForm {
    /// Projects the closed [`CasCommitProvenanceKind`].
    #[must_use]
    pub const fn kind(self) -> CasCommitProvenanceKind {
        match self {
            Self::PublicUpstreamIngest => CasCommitProvenanceKind::PublicUpstreamIngest,
            Self::AuthorizedCiphertextDecryption { .. } => {
                CasCommitProvenanceKind::AuthorizedCiphertextDecryption
            }
        }
    }

    /// Projects the optional [`DeploymentIdFormDescriptor`] (`Some` on `AuthorizedCiphertextDecryption`).
    #[must_use]
    pub const fn deployment_id_form(self) -> Option<DeploymentIdFormDescriptor> {
        match self {
            Self::PublicUpstreamIngest => None,
            Self::AuthorizedCiphertextDecryption {
                deployment_id_form, ..
            } => Some(deployment_id_form),
        }
    }

    /// Returns `true` exclusively when eviction of unpinned plaintext requires a `NonReauthorizablePlaintextEvicted` warning (`PR-05`).
    #[must_use]
    pub const fn requires_non_reauthorizable_eviction_warning(self) -> bool {
        match self {
            Self::PublicUpstreamIngest => false,
            Self::AuthorizedCiphertextDecryption {
                reauthorizable_after_eviction,
                ..
            } => !reauthorizable_after_eviction,
        }
    }
}

impl CasProjectPinId {
    /// Validates a non-zero `64`-byte live-project pin identifier, refusing `[0_u8; BYTES64_IDENTIFIER_BYTES]`.
    pub fn try_new(params: CasProjectPinIdConstructorParams) -> CasProjectPinIdTryNewReturn {
        if params.bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(CasDeclarationError::AllZeroProjectPinId);
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Infallibly derives a [`CasProjectPinId`] from a validated non-zero `64`-byte `InputFingerprint`.
    #[must_use]
    pub const fn from_input_fingerprint(params: CasProjectPinFromFingerprintParams) -> Self {
        Self {
            bytes: *params.fingerprint.as_bytes(),
        }
    }

    /// Borrows the validated `64`-byte live-project pin identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.bytes
    }

    /// Copies out the validated `64`-byte live-project pin identifier.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; BYTES64_IDENTIFIER_BYTES] {
        self.bytes
    }
}

impl CasQuotaBytes {
    /// Validates a positive bounded plaintext CAS quota ceiling (`>= MIN_CAS_QUOTA_BYTES`).
    pub const fn try_new(params: CasQuotaBytesConstructorParams) -> CasQuotaBytesTryNewReturn {
        match NonZeroU64::new(params.max_retained_bytes) {
            Some(bytes) => Ok(Self { bytes }),
            None => Err(CasDeclarationError::ZeroQuotaByteCeiling),
        }
    }

    /// Infallibly wraps a [`NonZeroU64`] positive quota ceiling.
    #[must_use]
    pub const fn from_non_zero(params: CasNonZeroQuotaBytesParams) -> Self {
        Self {
            bytes: params.max_retained_bytes,
        }
    }

    /// Returns the positive quota ceiling as `u64`.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.bytes.get()
    }

    /// Returns the positive quota ceiling as [`NonZeroU64`].
    #[must_use]
    pub const fn as_non_zero(self) -> NonZeroU64 {
        self.bytes
    }
}

impl CasTarballByteLimit {
    /// Validates a per-tarball byte ceiling within `[MIN_CAS_TARBALL_BYTE_LENGTH, MAX_CAS_TARBALL_BYTE_LENGTH]`.
    pub const fn try_new(
        params: CasTarballByteLimitConstructorParams,
    ) -> CasTarballByteLimitTryNewReturn {
        if params.max_tarball_bytes < MIN_CAS_TARBALL_BYTE_LENGTH {
            return Err(CasDeclarationError::ZeroMaxTarballByteLength);
        }
        if params.max_tarball_bytes > MAX_CAS_TARBALL_BYTE_LENGTH {
            return Err(CasDeclarationError::MaxTarballByteLengthExceedsCeiling {
                declared_bytes: params.max_tarball_bytes,
                max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH,
            });
        }
        Ok(Self {
            bytes: params.max_tarball_bytes,
        })
    }

    /// Infallibly maps a closed [`CasTarballLimitPreset`] onto its bounded byte ceiling.
    #[must_use]
    pub const fn from_preset(params: CasTarballLimitPresetParams) -> Self {
        let bytes = match params.preset {
            CasTarballLimitPreset::StandardPackage64MiB => STANDARD_PACKAGE_64_MIB_BYTES,
            CasTarballLimitPreset::LargeSdk256MiB => LARGE_SDK_256_MIB_BYTES,
            CasTarballLimitPreset::Maximum1GiB => MAX_CAS_TARBALL_BYTE_LENGTH,
        };
        Self { bytes }
    }

    /// Returns the validated per-tarball byte ceiling.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.bytes
    }
}

impl CasInputSlotForms {
    /// Validates `self.single_use_ticket_form`, refusing secret-backed wrappers (`PR-04`) and out-of-bounds `PublicUnscoped` lengths.
    pub const fn validate_single_use_slot(&self) -> CasSingleUseSlotCheckReturn {
        match self.single_use_ticket_form {
            None => Ok(None),
            Some(
                actual_form @ (SingleUseFormDescriptor::Unscoped { .. }
                | SingleUseFormDescriptor::AssetScoped { .. }
                | SingleUseFormDescriptor::EntitlementScoped { .. }),
            ) => Err(CasDeclarationError::SecretSingleUseFormForbiddenInCas { actual_form }),
            Some(
                form @ SingleUseFormDescriptor::PublicUnscoped {
                    declared_byte_length,
                    ..
                },
            ) => {
                if declared_byte_length < MIN_SINGLE_USE_BYTE_LENGTH
                    || declared_byte_length > MAX_SINGLE_USE_BYTE_LENGTH
                {
                    return Err(CasDeclarationError::SingleUseByteLengthOutOfBounds {
                        declared_byte_length,
                        min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
                        max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
                    });
                }
                Ok(Some(form))
            }
        }
    }
}
