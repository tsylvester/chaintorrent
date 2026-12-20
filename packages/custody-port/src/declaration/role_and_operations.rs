//! Role confinement, secret-form and `R_Z`-erased issuance gating, recipient envelope-algebra narrowing, and version/recovery/finality predicates for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor,
};

use super::interface::{
    CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyDeclarationError,
    CustodyDerivationBranch, CustodyDerivationBranchRoleNarrowing, CustodyFinalityMode,
    CustodyRecordKind, CustodyRecordKindRoleNarrowing, CustodyRecoveryMode, DeviceRole,
    EntitlementEnvelopeSuiteAdmissionReturn, ReaderCustodyRecordKind, ReaderDerivationBranch,
    RecipientEnvelopeAlgebra, RecipientEnvelopeAlgebraAdmissionReturn,
    SecretFormRoleAdmissionReturn, SingleUseIssuanceAdmissionReturn,
};

impl DeviceRole {
    /// Returns `true` strictly for [`Self::Root`], confining `holder_seed` and root authority away from `Reader`.
    #[must_use]
    pub const fn admits_holder_seed_and_root_authority(self) -> bool {
        match self {
            Self::Root => true,
            Self::Reader => false,
        }
    }

    /// Returns `true` when `self` is permitted to store or read `record_kind`.
    #[must_use]
    pub const fn admits_record_kind(self, record_kind: CustodyRecordKind) -> bool {
        match self {
            Self::Root => true,
            Self::Reader => !record_kind.requires_root_role(),
        }
    }

    /// Admits a [`SecretFormDescriptor`] for persistent custody under `self`, refusing all `MemoryOnly` secrets, keystore-managed wrapping keys, and `Root`-only material on `Reader`.
    pub fn admit_secret_form(
        self,
        secret_form: SecretFormDescriptor,
    ) -> SecretFormRoleAdmissionReturn {
        let material_kind = secret_form.material_kind();
        match (self, material_kind) {
            (
                _,
                SecretMaterialKind::DecryptedCredential
                | SecretMaterialKind::PieceGroupKey
                | SecretMaterialKind::VerificationSecret
                | SecretMaterialKind::CipherState
                | SecretMaterialKind::EphemeralPairingSecret
                | SecretMaterialKind::TrapdoorSetupIntermediate
                | SecretMaterialKind::ProtocolWitness
                | SecretMaterialKind::DerivedKeyMaterial
                | SecretMaterialKind::EntropyDraw,
            ) => {
                Err(CustodyDeclarationError::MemoryOnlySecretPersistenceForbidden { material_kind })
            }
            (_, SecretMaterialKind::WrappingKey) => {
                Err(CustodyDeclarationError::WrappingKeyManagedByCredentialStore)
            }
            (Self::Root, SecretMaterialKind::HolderSeed) => Ok(CustodyRecordKind::HolderSeed),
            (Self::Root, SecretMaterialKind::IdentitySigningKey) => {
                Ok(CustodyRecordKind::RootIdentitySigningKey)
            }
            (Self::Root, SecretMaterialKind::PostQuantumAnchorKey) => {
                Ok(CustodyRecordKind::RootPqAnchorKey)
            }
            (Self::Root, SecretMaterialKind::PublisherDerivationSeed) => {
                Ok(CustodyRecordKind::PublisherDerivationSeed)
            }
            (Self::Root, SecretMaterialKind::IssuanceSecret) => {
                Ok(CustodyRecordKind::ErasedRzIssuanceSecret)
            }
            (Self::Root | Self::Reader, SecretMaterialKind::RecipientEnvelopeSecret) => {
                Ok(CustodyRecordKind::RecipientEnvelopeSecret)
            }
            (Self::Reader, SecretMaterialKind::PostQuantumAnchorKey) => {
                Ok(CustodyRecordKind::DeviceMlDsa87SignerKey)
            }
            (
                Self::Reader,
                SecretMaterialKind::HolderSeed
                | SecretMaterialKind::IdentitySigningKey
                | SecretMaterialKind::PublisherDerivationSeed
                | SecretMaterialKind::IssuanceSecret,
            ) => Err(CustodyDeclarationError::RootOnlyMaterialRefusedOnReader { material_kind }),
        }
    }
}

impl CustodyBlobVersion {
    /// Returns `true` when `self` may rewrap in place or upgrade forward to `target_version` without version downgrade (`IW-02`).
    #[must_use]
    pub const fn supports_upgrade_to(self, target_version: Self) -> bool {
        self.wire_code() <= target_version.wire_code()
    }
}

impl CustodyRecordKind {
    /// Returns `true` for the five `Root`-confined custody record kinds (`1..=5`).
    #[must_use]
    pub const fn requires_root_role(self) -> bool {
        match self {
            Self::HolderSeed
            | Self::RootIdentitySigningKey
            | Self::RootPqAnchorKey
            | Self::PublisherDerivationSeed
            | Self::ErasedRzIssuanceSecret => true,
            Self::DeviceMlDsa87SignerKey
            | Self::RecipientEnvelopeSecret
            | Self::EntitlementEnvelopeRecord => false,
        }
    }

    /// Projects the owning [`SecretMaterialKind`], or `None` solely for non-secret [`Self::EntitlementEnvelopeRecord`].
    #[must_use]
    pub const fn secret_material_kind(self) -> Option<SecretMaterialKind> {
        match self {
            Self::HolderSeed => Some(SecretMaterialKind::HolderSeed),
            Self::RootIdentitySigningKey => Some(SecretMaterialKind::IdentitySigningKey),
            Self::RootPqAnchorKey | Self::DeviceMlDsa87SignerKey => {
                Some(SecretMaterialKind::PostQuantumAnchorKey)
            }
            Self::PublisherDerivationSeed => Some(SecretMaterialKind::PublisherDerivationSeed),
            Self::ErasedRzIssuanceSecret => Some(SecretMaterialKind::IssuanceSecret),
            Self::RecipientEnvelopeSecret => Some(SecretMaterialKind::RecipientEnvelopeSecret),
            Self::EntitlementEnvelopeRecord => None,
        }
    }

    /// Returns `true` solely for move-only single-use [`Self::ErasedRzIssuanceSecret`].
    #[must_use]
    pub const fn is_single_use_material(self) -> bool {
        match self {
            Self::ErasedRzIssuanceSecret => true,
            Self::HolderSeed
            | Self::RootIdentitySigningKey
            | Self::RootPqAnchorKey
            | Self::PublisherDerivationSeed
            | Self::DeviceMlDsa87SignerKey
            | Self::RecipientEnvelopeSecret
            | Self::EntitlementEnvelopeRecord => false,
        }
    }

    /// Partitions `self` infallibly into [`CustodyRecordKindRoleNarrowing`].
    #[must_use]
    pub const fn into_role_narrowing(self) -> CustodyRecordKindRoleNarrowing {
        match self {
            Self::HolderSeed
            | Self::RootIdentitySigningKey
            | Self::RootPqAnchorKey
            | Self::PublisherDerivationSeed
            | Self::ErasedRzIssuanceSecret => CustodyRecordKindRoleNarrowing::RootOnly(self),
            Self::DeviceMlDsa87SignerKey => CustodyRecordKindRoleNarrowing::SharedWithReader(
                ReaderCustodyRecordKind::DeviceMlDsa87Signer,
            ),
            Self::RecipientEnvelopeSecret => CustodyRecordKindRoleNarrowing::SharedWithReader(
                ReaderCustodyRecordKind::RecipientEnvelopeSecret,
            ),
            Self::EntitlementEnvelopeRecord => CustodyRecordKindRoleNarrowing::SharedWithReader(
                ReaderCustodyRecordKind::EntitlementEnvelope,
            ),
        }
    }

    /// Admits a single-use `R_Z`-erased issuance secret form on [`DeviceRole::Root`], enforcing secret backing, exact identity-scope parity, and `SecretMaterialKind::IssuanceSecret` (`CR-07`, `IW-04`, `IW-05`).
    pub fn admit_erased_rz_single_use_issuance(
        device_role: DeviceRole,
        single_use_form: SingleUseFormDescriptor,
        issuance_secret_form: IssuanceSecretFormDescriptor,
    ) -> SingleUseIssuanceAdmissionReturn {
        match device_role {
            DeviceRole::Reader => {
                return Err(CustodyDeclarationError::RootOnlyRecordRefusedOnReader {
                    record_kind: Self::ErasedRzIssuanceSecret,
                });
            }
            DeviceRole::Root => {}
        }
        let Some(secret_form) = single_use_form.secret_form() else {
            return Err(CustodyDeclarationError::NonSecretSingleUseIssuanceRefused);
        };
        let expected_scope = issuance_secret_form.identity_scope().to_single_use_scope();
        let actual_scope = single_use_form.scope();
        if actual_scope != expected_scope {
            return Err(CustodyDeclarationError::IssuanceSingleUseScopeMismatch {
                expected_scope,
                actual_scope,
            });
        }
        let actual_kind = secret_form.material_kind();
        if actual_kind != SecretMaterialKind::IssuanceSecret {
            return Err(
                CustodyDeclarationError::NonIssuanceSecretMaterialInIssuanceSlot { actual_kind },
            );
        }
        Ok(secret_form)
    }
}

impl ReaderCustodyRecordKind {
    /// Widens `self` infallibly into [`CustodyRecordKind`].
    #[must_use]
    pub const fn into_record_kind(self) -> CustodyRecordKind {
        match self {
            Self::DeviceMlDsa87Signer => CustodyRecordKind::DeviceMlDsa87SignerKey,
            Self::RecipientEnvelopeSecret => CustodyRecordKind::RecipientEnvelopeSecret,
            Self::EntitlementEnvelope => CustodyRecordKind::EntitlementEnvelopeRecord,
        }
    }
}

impl CustodyDerivationBranch {
    /// Returns `true` for `Root`-confined derivation branches (`ControlAuthority` and `PublisherIssuance`).
    #[must_use]
    pub const fn requires_root_role(self) -> bool {
        match self {
            Self::ControlAuthority | Self::PublisherIssuance => true,
            Self::EnvelopeSecrets | Self::DirectWrap => false,
        }
    }

    /// Partitions `self` infallibly into [`CustodyDerivationBranchRoleNarrowing`].
    #[must_use]
    pub const fn into_role_narrowing(self) -> CustodyDerivationBranchRoleNarrowing {
        match self {
            Self::ControlAuthority | Self::PublisherIssuance => {
                CustodyDerivationBranchRoleNarrowing::RootOnly(self)
            }
            Self::EnvelopeSecrets => CustodyDerivationBranchRoleNarrowing::SharedWithReader(
                ReaderDerivationBranch::EnvelopeSecrets,
            ),
            Self::DirectWrap => CustodyDerivationBranchRoleNarrowing::SharedWithReader(
                ReaderDerivationBranch::DirectWrap,
            ),
        }
    }
}

impl ReaderDerivationBranch {
    /// Widens `self` infallibly into [`CustodyDerivationBranch`].
    #[must_use]
    pub const fn into_derivation_branch(self) -> CustodyDerivationBranch {
        match self {
            Self::EnvelopeSecrets => CustodyDerivationBranch::EnvelopeSecrets,
            Self::DirectWrap => CustodyDerivationBranch::DirectWrap,
        }
    }
}

impl RecipientEnvelopeAlgebra {
    /// Widens `self` infallibly into [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn into_envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        match self {
            Self::ModuleLweCat5 => EnvelopeAlgebraIdentifier::ModuleLweCat5,
            Self::ElGamalBls12_381 => EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            Self::ElGamalBn254 => EnvelopeAlgebraIdentifier::ElGamalBn254,
            Self::DualModuleLweBls12_381 => EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            Self::ModuleLweCat3 => EnvelopeAlgebraIdentifier::ModuleLweCat3,
        }
    }

    /// Projects the corresponding recipient [`EnvelopePublicKeyFormDescriptor`].
    #[must_use]
    pub const fn public_key_form(self) -> EnvelopePublicKeyFormDescriptor {
        EnvelopePublicKeyFormDescriptor::from_algebra(self.into_envelope_algebra())
    }

    /// Projects the corresponding recipient [`EnvelopeSecretKeyFormDescriptor`].
    #[must_use]
    pub const fn secret_key_form(self) -> EnvelopeSecretKeyFormDescriptor {
        EnvelopeSecretKeyFormDescriptor::from_algebra(self.into_envelope_algebra())
    }

    /// Maps every [`CredentialForm`] suite exhaustively onto its owning [`RecipientEnvelopeAlgebra`].
    #[must_use]
    pub const fn for_credential_form(credential_form: CredentialForm) -> Self {
        match credential_form {
            CredentialForm::C12MpCat5Asset => Self::ModuleLweCat5,
            CredentialForm::BonehBoyenBls12_381Asset
            | CredentialForm::BonehBoyenBls12_381Entitlement => Self::ElGamalBls12_381,
            CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement => {
                Self::ElGamalBn254
            }
            CredentialForm::AlternativeDDualEntitlement => Self::DualModuleLweBls12_381,
            CredentialForm::C12MpCat3Asset => Self::ModuleLweCat3,
        }
    }

    /// Narrows a boundary [`EnvelopeAlgebraIdentifier`], refusing ephemeral `Q17g` pairwise pairing algebras (`IW-04`, `IW-05`, `CR-07`).
    pub fn try_from_envelope_algebra(
        algebra: EnvelopeAlgebraIdentifier,
    ) -> RecipientEnvelopeAlgebraAdmissionReturn {
        match algebra {
            EnvelopeAlgebraIdentifier::ModuleLweCat5 => Ok(Self::ModuleLweCat5),
            EnvelopeAlgebraIdentifier::ElGamalBls12_381 => Ok(Self::ElGamalBls12_381),
            EnvelopeAlgebraIdentifier::ElGamalBn254 => Ok(Self::ElGamalBn254),
            EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => Ok(Self::DualModuleLweBls12_381),
            EnvelopeAlgebraIdentifier::ModuleLweCat3 => Ok(Self::ModuleLweCat3),
            EnvelopeAlgebraIdentifier::MlKem1024Pairwise
            | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
                Err(CustodyDeclarationError::PairwisePairingAlgebraPersistenceForbidden { algebra })
            }
        }
    }

    /// Narrows an [`EnvelopeSecretKeyFormDescriptor`] via its owning [`EnvelopeAlgebraIdentifier`].
    pub fn try_from_secret_key_form(
        secret_key_form: EnvelopeSecretKeyFormDescriptor,
    ) -> RecipientEnvelopeAlgebraAdmissionReturn {
        Self::try_from_envelope_algebra(secret_key_form.envelope_algebra())
    }

    /// Admits a credential-delivery [`EnvelopeProductFormDescriptor`] for persisted entitlement records, refusing transient `Q17g` pairwise sync envelopes.
    pub fn admit_entitlement_envelope_form(
        envelope_form: EnvelopeProductFormDescriptor,
    ) -> EntitlementEnvelopeSuiteAdmissionReturn {
        match envelope_form.credential_form() {
            Some(credential_form) => Ok(credential_form),
            None => Err(
                CustodyDeclarationError::PairwiseSyncEnvelopeForbiddenInEntitlementRecord {
                    envelope_form,
                },
            ),
        }
    }
}

impl CustodyRecoveryMode {
    /// Returns `true` strictly for [`Self::ExplicitRotation`].
    #[must_use]
    pub const fn requires_rotation_guarded_pq_anchor(self) -> bool {
        match self {
            Self::PreserveBindings => false,
            Self::ExplicitRotation => true,
        }
    }
}

impl CustodyFinalityMode {
    /// Returns `true` strictly for [`Self::Compensable`].
    #[must_use]
    pub const fn requires_finalizer_and_compensation(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Resumable => false,
        }
    }
}

impl CustodyCrashRepetitionBehavior {
    /// Returns `true` strictly for [`Self::MayRepeatRequiresPlanAdmission`].
    #[must_use]
    pub const fn requires_explicit_plan_repetition_admission(self) -> bool {
        match self {
            Self::DeduplicatedByKeyAndBlobIdentity => false,
            Self::MayRepeatRequiresPlanAdmission => true,
        }
    }
}
