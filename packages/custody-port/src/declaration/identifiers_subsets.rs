//! Non-wire-coded closed subset tables and infallible widening projections for [`super`].

use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};

use super::interface::{
    AdmittedHandshakeSchemePair, CustodyBlobVersion, CustodyBlobVersionProgression,
    CustodyOperationKind, LaunchStageHandshakeScheme, PqOrHybridHandshakeScheme,
    RootOnlyCompensableOperation, SharedCompensableOperation, SharedResumableOperation,
};

impl PqOrHybridHandshakeScheme {
    /// Complete ordered array of all four post-quantum or `P-384` hybrid handshake signing schemes.
    pub const ALL: [Self; 4] = [
        Self::MlDsa87,
        Self::MlDsa65,
        Self::CompositeMlDsa87EcdsaP384Sha512,
        Self::CompositeMlDsa65EcdsaP384Sha512,
    ];

    /// Widens this scheme infallibly into [`SignatureSchemeId`].
    #[must_use]
    pub const fn into_signature_scheme(self) -> SignatureSchemeId {
        match self {
            Self::MlDsa87 => SignatureSchemeId::MlDsa87,
            Self::MlDsa65 => SignatureSchemeId::MlDsa65,
            Self::CompositeMlDsa87EcdsaP384Sha512 => {
                SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
            }
            Self::CompositeMlDsa65EcdsaP384Sha512 => {
                SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
            }
        }
    }

    /// Canonical snake-case spelling matching [`SignatureSchemeId::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_signature_scheme().name()
    }
}

impl LaunchStageHandshakeScheme {
    /// Complete ordered array of all five launch-stage handshake signing schemes.
    pub const ALL: [Self; 5] = [
        Self::MlDsa87,
        Self::MlDsa65,
        Self::CompositeMlDsa87EcdsaP384Sha512,
        Self::CompositeMlDsa65EcdsaP384Sha512,
        Self::Ed25519,
    ];

    /// Widens this scheme infallibly into [`SignatureSchemeId`].
    #[must_use]
    pub const fn into_signature_scheme(self) -> SignatureSchemeId {
        match self {
            Self::MlDsa87 => SignatureSchemeId::MlDsa87,
            Self::MlDsa65 => SignatureSchemeId::MlDsa65,
            Self::CompositeMlDsa87EcdsaP384Sha512 => {
                SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
            }
            Self::CompositeMlDsa65EcdsaP384Sha512 => {
                SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
            }
            Self::Ed25519 => SignatureSchemeId::Ed25519,
        }
    }

    /// Canonical snake-case spelling matching [`SignatureSchemeId::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_signature_scheme().name()
    }
}

impl AdmittedHandshakeSchemePair {
    /// Projects the owning [`HandshakeKeyCommitmentFormDescriptor`].
    #[must_use]
    pub const fn commitment_form(self) -> HandshakeKeyCommitmentFormDescriptor {
        match self {
            Self::PostQuantumOrHybrid(_) => {
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            }
            Self::LaunchStage(_) => HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            Self::AnySigner(_) => HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        }
    }

    /// Projects the unconditionally admitted [`SignatureSchemeId`].
    #[must_use]
    pub const fn signing_scheme(self) -> SignatureSchemeId {
        match self {
            Self::PostQuantumOrHybrid(scheme) => scheme.into_signature_scheme(),
            Self::LaunchStage(scheme) => scheme.into_signature_scheme(),
            Self::AnySigner(scheme) => scheme,
        }
    }
}

impl RootOnlyCompensableOperation {
    /// Complete ordered array of all three `Root`-only compensable operations.
    pub const ALL: [Self; 3] = [
        Self::ProvisionRootAuthority,
        Self::StoreErasedRzIssuanceSecret,
        Self::RecoverRootFromHolderSeed,
    ];

    /// Widens infallibly into [`CustodyOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> CustodyOperationKind {
        match self {
            Self::ProvisionRootAuthority => CustodyOperationKind::ProvisionRootAuthority,
            Self::StoreErasedRzIssuanceSecret => CustodyOperationKind::StoreErasedRzIssuanceSecret,
            Self::RecoverRootFromHolderSeed => CustodyOperationKind::RecoverRootFromHolderSeed,
        }
    }

    /// Canonical snake-case spelling matching [`CustodyOperationKind::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_operation_kind().name()
    }
}

impl SharedCompensableOperation {
    /// Complete ordered array of all three role-shared compensable operations.
    pub const ALL: [Self; 3] = [
        Self::ProvisionDeviceAndEnvelopeSecrets,
        Self::PersistEntitlementEnvelope,
        Self::VerifyAndStageInPlaceUpgrade,
    ];

    /// Widens infallibly into [`CustodyOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> CustodyOperationKind {
        match self {
            Self::ProvisionDeviceAndEnvelopeSecrets => {
                CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets
            }
            Self::PersistEntitlementEnvelope => CustodyOperationKind::PersistEntitlementEnvelope,
            Self::VerifyAndStageInPlaceUpgrade => {
                CustodyOperationKind::VerifyAndStageInPlaceUpgrade
            }
        }
    }

    /// Canonical snake-case spelling matching [`CustodyOperationKind::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_operation_kind().name()
    }
}

impl SharedResumableOperation {
    /// Complete ordered array of both role-shared resumable operations.
    pub const ALL: [Self; 2] = [
        Self::FinalizeVerifiedUpgrade,
        Self::PurgeRevokedDeviceCustody,
    ];

    /// Widens infallibly into [`CustodyOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> CustodyOperationKind {
        match self {
            Self::FinalizeVerifiedUpgrade => CustodyOperationKind::FinalizeVerifiedUpgrade,
            Self::PurgeRevokedDeviceCustody => CustodyOperationKind::PurgeRevokedDeviceCustody,
        }
    }

    /// Canonical snake-case spelling matching [`CustodyOperationKind::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_operation_kind().name()
    }
}

impl CustodyBlobVersionProgression {
    /// Complete ordered array of all closed non-downgrading custody-blob version progressions.
    pub const ALL: [Self; 1] = [Self::V1ToV1];

    /// Projects the source [`CustodyBlobVersion`].
    #[must_use]
    pub const fn source_blob_version(self) -> CustodyBlobVersion {
        match self {
            Self::V1ToV1 => CustodyBlobVersion::V1,
        }
    }

    /// Projects the target [`CustodyBlobVersion`].
    #[must_use]
    pub const fn target_blob_version(self) -> CustodyBlobVersion {
        match self {
            Self::V1ToV1 => CustodyBlobVersion::V1,
        }
    }

    /// Canonical snake-case spelling for this version progression.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1ToV1 => "v1_to_v1",
        }
    }
}
