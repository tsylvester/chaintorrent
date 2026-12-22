//! Closed bounded pre-decapsulation, piece-acquisition, and Option C1 output form descriptor constructors, getters, and projections for [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleObjectRole, MerkleOutboardForm, MerkleRootForm,
    MerkleVerificationSecretForm, MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{GroupIndexForm, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorScope};

use super::interface::{
    AcquisitionSourceKind, ConsumptionDeclarationError, DecryptedPlaintextOutputForm,
    PieceAcquisitionReceiptFormDescriptor, PieceAcquisitionReceiptFormParams,
    PieceAcquisitionReceiptFormReturn, PreDecapsulationReceiptFormDescriptor,
    PreDecapsulationReceiptFormParams, PreDecapsulationReceiptFormReturn,
};

pub(super) const fn is_memory_only_decrypt_single_use_form(form: SingleUseFormDescriptor) -> bool {
    let is_memory_only = match form.custody_class() {
        Some(SecretCustodyClass::MemoryOnly) => true,
        Some(SecretCustodyClass::CustodyProtected) | None => false,
    };
    if !is_memory_only {
        return false;
    }
    match form.material_kind() {
        Some(SecretMaterialKind::PieceGroupKey | SecretMaterialKind::DerivedKeyMaterial) => true,
        Some(
            SecretMaterialKind::IdentitySigningKey
            | SecretMaterialKind::PostQuantumAnchorKey
            | SecretMaterialKind::RecipientEnvelopeSecret
            | SecretMaterialKind::IssuanceSecret
            | SecretMaterialKind::HolderSeed
            | SecretMaterialKind::PublisherDerivationSeed
            | SecretMaterialKind::WrappingKey
            | SecretMaterialKind::DecryptedCredential
            | SecretMaterialKind::VerificationSecret
            | SecretMaterialKind::CipherState
            | SecretMaterialKind::EphemeralPairingSecret
            | SecretMaterialKind::TrapdoorSetupIntermediate
            | SecretMaterialKind::ProtocolWitness
            | SecretMaterialKind::EntropyDraw,
        )
        | None => false,
    }
}

const fn is_sidecar_root_form(form: MerkleRootForm) -> bool {
    match form {
        MerkleRootForm::Sidecar { .. } => true,
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::ClaimSet { .. } => false,
    }
}

impl PreDecapsulationReceiptFormDescriptor {
    /// Validates release-set, statement, chain-form, sidecar-root, and piece/group geometry wire-encoding alignment (`EC-01`, `CR-01`, `CR-08`).
    pub fn try_new(params: PreDecapsulationReceiptFormParams) -> PreDecapsulationReceiptFormReturn {
        let capability_choice = params.sidecar_entry_form.capability_choice();
        let aligned = params
            .release_set_form
            .admits_statement_form(params.statement_form)
            && CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice)
                == params.statement_form
            && params
                .chain_forms
                .admits_capability_choice(capability_choice)
            && is_sidecar_root_form(params.sidecar_root_form)
            && params.piece_geometry_form.wire_encoding()
                == params.group_index_form.wire_encoding();
        if !aligned {
            return Err(ConsumptionDeclarationError::PreDecapsulationFormInconsistent);
        }
        Ok(Self {
            hash_card_form: params.hash_card_form,
            statement_form: params.statement_form,
            release_set_form: params.release_set_form,
            piece_geometry_form: params.piece_geometry_form,
            group_index_form: params.group_index_form,
            sidecar_entry_form: params.sidecar_entry_form,
            sidecar_root_form: params.sidecar_root_form,
            chain_forms: params.chain_forms,
        })
    }

    /// Returns the deployment hash-card form descriptor.
    #[must_use]
    pub const fn hash_card_form(&self) -> DeploymentHashCardFormDescriptor {
        self.hash_card_form
    }

    /// Returns the compatibility-statement form descriptor.
    #[must_use]
    pub const fn statement_form(&self) -> CompatibilityStatementFormDescriptor {
        self.statement_form
    }

    /// Returns the release compatibility-set form descriptor.
    #[must_use]
    pub const fn release_set_form(&self) -> ReleaseCompatibilitySetFormDescriptor {
        self.release_set_form
    }

    /// Returns the piece-geometry form descriptor.
    #[must_use]
    pub const fn piece_geometry_form(&self) -> PieceGeometryForm {
        self.piece_geometry_form
    }

    /// Returns the group-index form descriptor.
    #[must_use]
    pub const fn group_index_form(&self) -> GroupIndexForm {
        self.group_index_form
    }

    /// Returns the header-sidecar entry form descriptor.
    #[must_use]
    pub const fn sidecar_entry_form(&self) -> SidecarEntryFormDescriptor {
        self.sidecar_entry_form
    }

    /// Returns the sidecar Merkle root form descriptor.
    #[must_use]
    pub const fn sidecar_root_form(&self) -> MerkleRootForm {
        self.sidecar_root_form
    }

    /// Returns the settlement chain-forms profile identifier.
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }
}

impl PieceAcquisitionReceiptFormDescriptor {
    /// Validates ciphertext/sidecar slice forms, swarm-locator forms, and Option C1 plaintext-root, outboard, and verification-secret alignment (`EC-02`, `EC-07`).
    pub fn try_new(params: PieceAcquisitionReceiptFormParams) -> PieceAcquisitionReceiptFormReturn {
        let slices_and_locators_aligned = params.ciphertext_slice_form.role()
            == MerkleObjectRole::Ciphertext
            && params.ciphertext_slice_form.scheme_id() == params.commitment_scheme
            && params.sidecar_slice_form.role() == MerkleObjectRole::Sidecar
            && params.sidecar_slice_form.scheme_id() == params.commitment_scheme
            && params.ciphertext_locator_form.scope() == SwarmLocatorScope::DeploymentCiphertext
            && params.ciphertext_locator_form.scheme_id() == params.commitment_scheme
            && params.sidecar_locator_form.scope() == SwarmLocatorScope::DeploymentSidecar
            && params.sidecar_locator_form.scheme_id() == params.commitment_scheme;
        if !slices_and_locators_aligned {
            return Err(ConsumptionDeclarationError::AcquisitionFormInconsistent);
        }
        let option_c1_aligned = match params.plaintext_disclosure_mode {
            PlaintextRootDisclosureMode::Public => {
                let root_codec = match params.plaintext_root_form {
                    MerkleRootForm::PlaintextPublic { codec_kind } => {
                        if params.plaintext_root_form.scheme_id()
                            == Some(CommitmentSchemeId::CtMerkle512_4kV1)
                        {
                            Some(codec_kind)
                        } else {
                            None
                        }
                    }
                    MerkleRootForm::PlaintextKeyed { .. }
                    | MerkleRootForm::PlaintextAbsent { .. }
                    | MerkleRootForm::Ciphertext { .. }
                    | MerkleRootForm::Sidecar { .. }
                    | MerkleRootForm::ClaimSet { .. } => None,
                };
                let outboard_ok = match (root_codec, params.plaintext_outboard_form) {
                    (
                        Some(expected_codec),
                        Some(MerkleOutboardForm::PlaintextPublic { codec_kind }),
                    ) => codec_kind == expected_codec,
                    (
                        Some(_),
                        Some(
                            MerkleOutboardForm::PlaintextKeyed { .. }
                            | MerkleOutboardForm::Ciphertext { .. }
                            | MerkleOutboardForm::Sidecar { .. },
                        )
                        | None,
                    )
                    | (None, _) => false,
                };
                outboard_ok && params.verification_secret_form.is_none()
            }
            PlaintextRootDisclosureMode::Keyed => {
                let root_codec = match params.plaintext_root_form {
                    MerkleRootForm::PlaintextKeyed {
                        scheme_id,
                        codec_kind,
                    } if scheme_id == params.commitment_scheme => Some(codec_kind),
                    MerkleRootForm::PlaintextKeyed { .. }
                    | MerkleRootForm::PlaintextPublic { .. }
                    | MerkleRootForm::PlaintextAbsent { .. }
                    | MerkleRootForm::Ciphertext { .. }
                    | MerkleRootForm::Sidecar { .. }
                    | MerkleRootForm::ClaimSet { .. } => None,
                };
                let outboard_ok = match (root_codec, params.plaintext_outboard_form) {
                    (
                        Some(expected_codec),
                        Some(MerkleOutboardForm::PlaintextKeyed {
                            scheme_id,
                            codec_kind,
                        }),
                    ) => scheme_id == params.commitment_scheme && codec_kind == expected_codec,
                    (
                        Some(_),
                        Some(
                            MerkleOutboardForm::PlaintextPublic { .. }
                            | MerkleOutboardForm::Ciphertext { .. }
                            | MerkleOutboardForm::Sidecar { .. },
                        )
                        | None,
                    )
                    | (None, _) => false,
                };
                let secret_ok = match params.verification_secret_form {
                    Some(secret_form) => secret_form.scheme_id == params.commitment_scheme,
                    None => false,
                };
                outboard_ok && secret_ok
            }
            PlaintextRootDisclosureMode::Absent => {
                let root_ok = match params.plaintext_root_form {
                    MerkleRootForm::PlaintextAbsent { .. } => true,
                    MerkleRootForm::PlaintextPublic { .. }
                    | MerkleRootForm::PlaintextKeyed { .. }
                    | MerkleRootForm::Ciphertext { .. }
                    | MerkleRootForm::Sidecar { .. }
                    | MerkleRootForm::ClaimSet { .. } => false,
                };
                root_ok
                    && params.plaintext_outboard_form.is_none()
                    && params.verification_secret_form.is_none()
            }
        };
        if !option_c1_aligned {
            return Err(ConsumptionDeclarationError::AcquisitionFormInconsistent);
        }
        Ok(Self {
            commitment_scheme: params.commitment_scheme,
            plaintext_disclosure_mode: params.plaintext_disclosure_mode,
            ciphertext_slice_form: params.ciphertext_slice_form,
            sidecar_slice_form: params.sidecar_slice_form,
            plaintext_root_form: params.plaintext_root_form,
            plaintext_outboard_form: params.plaintext_outboard_form,
            verification_secret_form: params.verification_secret_form,
            ciphertext_locator_form: params.ciphertext_locator_form,
            sidecar_locator_form: params.sidecar_locator_form,
            source_kind: params.source_kind,
        })
    }

    /// Returns the active deployment commitment scheme.
    #[must_use]
    pub const fn commitment_scheme(&self) -> CommitmentSchemeId {
        self.commitment_scheme
    }

    /// Returns the Option C1 plaintext-root disclosure mode.
    #[must_use]
    pub const fn plaintext_disclosure_mode(&self) -> PlaintextRootDisclosureMode {
        self.plaintext_disclosure_mode
    }

    /// Returns the ciphertext Merkle verified-slice form descriptor.
    #[must_use]
    pub const fn ciphertext_slice_form(&self) -> MerkleVerifiedSliceForm {
        self.ciphertext_slice_form
    }

    /// Returns the sidecar Merkle verified-slice form descriptor.
    #[must_use]
    pub const fn sidecar_slice_form(&self) -> MerkleVerifiedSliceForm {
        self.sidecar_slice_form
    }

    /// Returns the Option C1 plaintext Merkle root form descriptor.
    #[must_use]
    pub const fn plaintext_root_form(&self) -> MerkleRootForm {
        self.plaintext_root_form
    }

    /// Returns the optional Option C1 plaintext Bao outboard form descriptor.
    #[must_use]
    pub const fn plaintext_outboard_form(&self) -> Option<MerkleOutboardForm> {
        self.plaintext_outboard_form
    }

    /// Returns the optional keyed-disclosure verification-secret form descriptor.
    #[must_use]
    pub const fn verification_secret_form(&self) -> Option<MerkleVerificationSecretForm> {
        self.verification_secret_form
    }

    /// Returns the deployment ciphertext swarm-locator form descriptor.
    #[must_use]
    pub const fn ciphertext_locator_form(&self) -> SwarmLocatorForm {
        self.ciphertext_locator_form
    }

    /// Returns the deployment sidecar swarm-locator form descriptor.
    #[must_use]
    pub const fn sidecar_locator_form(&self) -> SwarmLocatorForm {
        self.sidecar_locator_form
    }

    /// Returns the ciphertext/sidecar acquisition source classification.
    #[must_use]
    pub const fn source_kind(&self) -> AcquisitionSourceKind {
        self.source_kind
    }

    /// Projects the closed [`DecryptedPlaintextOutputForm`] strictly from declarations and plan parameters (`EC-07`).
    #[must_use]
    pub const fn emitted_plaintext_output_form(&self) -> DecryptedPlaintextOutputForm {
        match self.plaintext_disclosure_mode {
            PlaintextRootDisclosureMode::Public => DecryptedPlaintextOutputForm::VerifiedPublic {
                codec_kind: self.plaintext_root_form.codec_kind(),
            },
            PlaintextRootDisclosureMode::Keyed => DecryptedPlaintextOutputForm::VerifiedKeyed {
                scheme_id: self.commitment_scheme,
                codec_kind: self.plaintext_root_form.codec_kind(),
            },
            PlaintextRootDisclosureMode::Absent => DecryptedPlaintextOutputForm::UnverifiedAbsent,
        }
    }
}

impl DecryptedPlaintextOutputForm {
    /// Returns the Option C1 plaintext-root disclosure mode for this output form.
    #[must_use]
    pub const fn disclosure_mode(self) -> PlaintextRootDisclosureMode {
        match self {
            Self::VerifiedPublic { .. } => PlaintextRootDisclosureMode::Public,
            Self::VerifiedKeyed { .. } => PlaintextRootDisclosureMode::Keyed,
            Self::UnverifiedAbsent => PlaintextRootDisclosureMode::Absent,
        }
    }

    /// Returns `true` when decrypted plaintext is verified against a Merkle root (`Public` or `Keyed`).
    #[must_use]
    pub const fn is_merkle_verified(self) -> bool {
        match self {
            Self::VerifiedPublic { .. } | Self::VerifiedKeyed { .. } => true,
            Self::UnverifiedAbsent => false,
        }
    }

    /// Returns `true` solely when decrypted plaintext is eligible for unkeyed public CAS commit (`VerifiedPublic`).
    #[must_use]
    pub const fn is_cas_committable(self) -> bool {
        match self {
            Self::VerifiedPublic { .. } => true,
            Self::VerifiedKeyed { .. } | Self::UnverifiedAbsent => false,
        }
    }

    /// Returns the expected plaintext [`MerkleRootForm`], or `None` on `UnverifiedAbsent`.
    #[must_use]
    pub const fn plaintext_root_form(self) -> Option<MerkleRootForm> {
        match self {
            Self::VerifiedPublic { codec_kind } => {
                Some(MerkleRootForm::PlaintextPublic { codec_kind })
            }
            Self::VerifiedKeyed {
                scheme_id,
                codec_kind,
            } => Some(MerkleRootForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            }),
            Self::UnverifiedAbsent => None,
        }
    }

    /// Returns the expected plaintext [`MerkleVerifiedSliceForm`], or `None` on `UnverifiedAbsent`.
    #[must_use]
    pub const fn plaintext_slice_form(self) -> Option<MerkleVerifiedSliceForm> {
        match self {
            Self::VerifiedPublic { codec_kind } => {
                Some(MerkleVerifiedSliceForm::PlaintextPublic { codec_kind })
            }
            Self::VerifiedKeyed {
                scheme_id,
                codec_kind,
            } => Some(MerkleVerifiedSliceForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            }),
            Self::UnverifiedAbsent => None,
        }
    }
}
