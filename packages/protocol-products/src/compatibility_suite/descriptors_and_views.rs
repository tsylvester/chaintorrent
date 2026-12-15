//! Closed bounded `*FormDescriptor` implementations and schema builders for [`super`].

use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
};

use crate::credential_forms::AlgebraicCapabilityChoice;
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, EVM_PRINCIPAL_ID_BYTES,
};
use crate::merkle_commitment::PlaintextRootDisclosureMode;
use crate::piece_geometry::PIECE_GEOMETRY_MAX_ENCODED_BYTES;

use super::identifiers::{admit_by_name, admit_by_u8_wire_code};
use super::interface::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, CompatibilityStatementFormDescriptor,
    CompatibilityStatementFormDescriptorAdmissionReturn, CompatibilitySuiteDomain,
    CompatibilitySuiteSchemaReturn, DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    DeploymentHashCardFormDescriptorAdmissionReturn, DeploymentHashCardFormResolveReturn,
    MAX_DEPLOYMENT_HASH_CARD_ABI_BYTES, MAX_EXTENSIONS_AND_BINDINGS_BUNDLE_ENCODED_BYTES,
    MAX_RELEASE_COMPATIBILITY_SET_ABI_BYTES, MAX_RELEASE_STATEMENTS_BUNDLE_BYTES,
    MIN_EXTENSIONS_AND_BINDINGS_BUNDLE_ENCODED_BYTES, MIN_RELEASE_STATEMENTS_BUNDLE_BYTES,
    PAIRING_COMPATIBILITY_STATEMENT_ABI_BYTES, PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
    PURE_PQ_COMPATIBILITY_STATEMENT_ABI_BYTES, PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
    ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetFormDescriptorAdmissionReturn,
};
use super::interface_error::CompatibilitySuiteError;

pub(super) fn build_schema(
    descriptors: Vec<FieldDescriptor>,
    max_encoded_bytes: usize,
) -> CompatibilitySuiteSchemaReturn {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(CompatibilitySuiteError::CanonicalCodec)
}

impl CompatibilityStatementFormDescriptor {
    /// Complete ordered array of all `3` closed [`CompatibilityStatementFormDescriptor`] variants.
    pub const ALL: [Self; 3] = [
        Self::PurePostQuantumLattice,
        Self::HybridDualCombiner,
        Self::ClassicalPairingLaunch,
    ];

    /// Total canonical lowercase snake-case spelling for this statement form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PurePostQuantumLattice => "compatibility_statement_pure_pq_lattice",
            Self::HybridDualCombiner => "compatibility_statement_hybrid_dual_combiner",
            Self::ClassicalPairingLaunch => "compatibility_statement_classical_pairing_launch",
        }
    }

    /// Admits boundary text into [`CompatibilityStatementFormDescriptor`].
    pub fn try_from_name(name: &str) -> CompatibilityStatementFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::CompatibilityStatementForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PurePostQuantumLattice => 1,
            Self::HybridDualCombiner => 2,
            Self::ClassicalPairingLaunch => 3,
        }
    }

    /// Admits a boundary `u8` wire code into [`CompatibilityStatementFormDescriptor`].
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> CompatibilityStatementFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::CompatibilityStatementForm,
            wire_code,
        )
    }

    /// Returns `true` when this statement form incorporates post-quantum `Module-LWE` lattice algebra.
    #[must_use]
    pub const fn uses_lattice_algebra(self) -> bool {
        match self {
            Self::PurePostQuantumLattice | Self::HybridDualCombiner => true,
            Self::ClassicalPairingLaunch => false,
        }
    }

    /// Returns `true` when this statement form carries pairing hash-to-scalar and `Fp12` target-group collaborator slots.
    #[must_use]
    pub const fn uses_pairing_collaborators(self) -> bool {
        match self {
            Self::HybridDualCombiner | Self::ClassicalPairingLaunch => true,
            Self::PurePostQuantumLattice => false,
        }
    }

    /// Projects the unique [`CompatibilityStatementFormDescriptor`] owning `capability_choice`.
    #[must_use]
    pub const fn from_capability_choice(capability_choice: AlgebraicCapabilityChoice) -> Self {
        match capability_choice {
            AlgebraicCapabilityChoice::ModuleLweCat5 | AlgebraicCapabilityChoice::ModuleLweCat3 => {
                Self::PurePostQuantumLattice
            }
            AlgebraicCapabilityChoice::DualModuleLweBls12_381 => Self::HybridDualCombiner,
            AlgebraicCapabilityChoice::Bls12_381 | AlgebraicCapabilityChoice::Bn254 => {
                Self::ClassicalPairingLaunch
            }
        }
    }

    /// Constructs the validated `16`-field (`544` B) or `18`-field (`608` B) [`FieldFrameSchema`] for this statement form.
    pub fn schema(self) -> CompatibilitySuiteSchemaReturn {
        let mut descriptors = vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
        ];
        match self {
            Self::PurePostQuantumLattice => {
                build_schema(descriptors, PURE_PQ_COMPATIBILITY_STATEMENT_ABI_BYTES)
            }
            Self::HybridDualCombiner | Self::ClassicalPairingLaunch => {
                descriptors.push(FieldDescriptor::Uint8);
                descriptors.push(FieldDescriptor::Uint8);
                build_schema(descriptors, PAIRING_COMPATIBILITY_STATEMENT_ABI_BYTES)
            }
        }
    }
}

impl TryFrom<&str> for CompatibilityStatementFormDescriptor {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> CompatibilityStatementFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CompatibilityStatementFormDescriptor {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> CompatibilityStatementFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ReleaseCompatibilitySetFormDescriptor {
    /// Complete ordered array of both closed [`ReleaseCompatibilitySetFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::DualStage, Self::PostQuantumOnly];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DualStage => "release_compatibility_set_dual_stage",
            Self::PostQuantumOnly => "release_compatibility_set_pq_only",
        }
    }

    pub fn try_from_name(name: &str) -> ReleaseCompatibilitySetFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::ReleaseCompatibilitySetForm,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DualStage => 1,
            Self::PostQuantumOnly => 2,
        }
    }

    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> ReleaseCompatibilitySetFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::ReleaseCompatibilitySetForm,
            wire_code,
        )
    }

    /// Returns `true` solely on [`ReleaseCompatibilitySetFormDescriptor::DualStage`], which requires both classical `Evm` and post-quantum `ChainPq` stage coverage (`IC-09@v2`).
    #[must_use]
    pub const fn requires_classical_and_pq_stage_coverage(self) -> bool {
        match self {
            Self::DualStage => true,
            Self::PostQuantumOnly => false,
        }
    }

    /// Checks whether `statement_form` may appear inside this release compatibility-set form (`IC-09@v2`).
    #[must_use]
    pub const fn admits_statement_form(
        self,
        statement_form: CompatibilityStatementFormDescriptor,
    ) -> bool {
        match self {
            Self::DualStage => true,
            Self::PostQuantumOnly => statement_form.uses_lattice_algebra(),
        }
    }

    /// Constructs the validated `4`-field [`FieldFrameSchema`] (`51_392` B ABI ceiling) for [`super::ReleaseCompatibilitySetProduct`].
    pub fn schema(self) -> CompatibilitySuiteSchemaReturn {
        match self {
            Self::DualStage | Self::PostQuantumOnly => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: MIN_RELEASE_STATEMENTS_BUNDLE_BYTES,
                        max_bytes: MAX_RELEASE_STATEMENTS_BUNDLE_BYTES,
                    }),
                ],
                MAX_RELEASE_COMPATIBILITY_SET_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for ReleaseCompatibilitySetFormDescriptor {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> ReleaseCompatibilitySetFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ReleaseCompatibilitySetFormDescriptor {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> ReleaseCompatibilitySetFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DeploymentHashCardFormDescriptor {
    /// Complete ordered array of all `4` closed [`DeploymentHashCardFormDescriptor`] variants.
    pub const ALL: [Self; 4] = [
        Self::FirstFinderEscrowPublic,
        Self::ExplicitPublisherPublicRightsHolder,
        Self::ExplicitPublisherPublicProjectPackage,
        Self::ExplicitPublisherConfidential,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FirstFinderEscrowPublic => "deployment_hash_card_first_finder_escrow_public",
            Self::ExplicitPublisherPublicRightsHolder => {
                "deployment_hash_card_explicit_publisher_public_rights_holder"
            }
            Self::ExplicitPublisherPublicProjectPackage => {
                "deployment_hash_card_explicit_publisher_public_project_package"
            }
            Self::ExplicitPublisherConfidential => {
                "deployment_hash_card_explicit_publisher_confidential"
            }
        }
    }

    pub fn try_from_name(name: &str) -> DeploymentHashCardFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::DeploymentHashCardForm,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FirstFinderEscrowPublic => 1,
            Self::ExplicitPublisherPublicRightsHolder => 2,
            Self::ExplicitPublisherPublicProjectPackage => 3,
            Self::ExplicitPublisherConfidential => 4,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> DeploymentHashCardFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::DeploymentHashCardForm,
            wire_code,
        )
    }

    /// Projects the [`DeploymentAuthorityPosture`] required by this hash-card form.
    #[must_use]
    pub const fn authority_posture(self) -> DeploymentAuthorityPosture {
        match self {
            Self::FirstFinderEscrowPublic => DeploymentAuthorityPosture::FirstFinderEscrow,
            Self::ExplicitPublisherPublicRightsHolder
            | Self::ExplicitPublisherPublicProjectPackage
            | Self::ExplicitPublisherConfidential => DeploymentAuthorityPosture::ExplicitPublisher,
        }
    }

    /// Checks whether Option C1 `mode` is admitted by this hash-card form.
    #[must_use]
    pub const fn admits_disclosure_mode(self, mode: PlaintextRootDisclosureMode) -> bool {
        match self {
            Self::FirstFinderEscrowPublic
            | Self::ExplicitPublisherPublicRightsHolder
            | Self::ExplicitPublisherPublicProjectPackage => match mode {
                PlaintextRootDisclosureMode::Public => true,
                PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent => false,
            },
            Self::ExplicitPublisherConfidential => match mode {
                PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent => true,
                PlaintextRootDisclosureMode::Public => false,
            },
        }
    }

    /// Checks whether `LI-01@v2` `terms_form` is admitted by this hash-card form.
    #[must_use]
    pub const fn admits_content_terms_form(self, terms_form: ContentTermsFormDescriptor) -> bool {
        match self {
            Self::FirstFinderEscrowPublic | Self::ExplicitPublisherPublicRightsHolder => {
                match terms_form {
                    ContentTermsFormDescriptor::RightsHolder => true,
                    ContentTermsFormDescriptor::ProjectPackage => false,
                }
            }
            Self::ExplicitPublisherPublicProjectPackage => match terms_form {
                ContentTermsFormDescriptor::ProjectPackage => true,
                ContentTermsFormDescriptor::RightsHolder => false,
            },
            Self::ExplicitPublisherConfidential => true,
        }
    }

    /// Resolves the unique [`DeploymentHashCardFormDescriptor`] for `(authority_posture, disclosure_mode, content_terms_form)` (`LI-01@v2`, `XA-01@v2`).
    pub const fn resolve(
        authority_posture: DeploymentAuthorityPosture,
        disclosure_mode: PlaintextRootDisclosureMode,
        content_terms_form: ContentTermsFormDescriptor,
    ) -> DeploymentHashCardFormResolveReturn {
        match (authority_posture, disclosure_mode, content_terms_form) {
            (
                DeploymentAuthorityPosture::FirstFinderEscrow,
                PlaintextRootDisclosureMode::Public,
                ContentTermsFormDescriptor::RightsHolder,
            ) => Ok(Self::FirstFinderEscrowPublic),
            (
                DeploymentAuthorityPosture::FirstFinderEscrow,
                PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent,
                ContentTermsFormDescriptor::RightsHolder
                | ContentTermsFormDescriptor::ProjectPackage,
            ) => Err(
                CompatibilitySuiteError::DisclosureModeDisallowedForHashCardForm {
                    form_descriptor: Self::FirstFinderEscrowPublic,
                    actual_mode: disclosure_mode,
                },
            ),
            (
                DeploymentAuthorityPosture::FirstFinderEscrow,
                PlaintextRootDisclosureMode::Public,
                ContentTermsFormDescriptor::ProjectPackage,
            ) => Err(
                CompatibilitySuiteError::ContentTermsFormDisallowedForHashCardForm {
                    hash_card_form: Self::FirstFinderEscrowPublic,
                    content_terms_form,
                },
            ),
            (
                DeploymentAuthorityPosture::ExplicitPublisher,
                PlaintextRootDisclosureMode::Public,
                ContentTermsFormDescriptor::RightsHolder,
            ) => Ok(Self::ExplicitPublisherPublicRightsHolder),
            (
                DeploymentAuthorityPosture::ExplicitPublisher,
                PlaintextRootDisclosureMode::Public,
                ContentTermsFormDescriptor::ProjectPackage,
            ) => Ok(Self::ExplicitPublisherPublicProjectPackage),
            (
                DeploymentAuthorityPosture::ExplicitPublisher,
                PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent,
                ContentTermsFormDescriptor::RightsHolder
                | ContentTermsFormDescriptor::ProjectPackage,
            ) => Ok(Self::ExplicitPublisherConfidential),
        }
    }

    /// Constructs the validated `24`-field outer [`FieldFrameSchema`] (`1_245_184` B ceiling) for [`super::DeploymentHashCardProduct`].
    pub fn schema(self) -> CompatibilitySuiteSchemaReturn {
        let principal_bounds = ByteLengthBounds {
            min_bytes: EVM_PRINCIPAL_ID_BYTES,
            max_bytes: BYTES64_IDENTIFIER_BYTES,
        };
        match self {
            Self::FirstFinderEscrowPublic
            | Self::ExplicitPublisherPublicRightsHolder
            | Self::ExplicitPublisherPublicProjectPackage
            | Self::ExplicitPublisherConfidential => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
                        max_bytes: PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
                    }),
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: AES_CTR_64_IV_BYTES,
                        max_bytes: AES_CTR_96_IV_BYTES,
                    }),
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: PIECE_GEOMETRY_MAX_ENCODED_BYTES,
                        max_bytes: PIECE_GEOMETRY_MAX_ENCODED_BYTES,
                    }),
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint32,
                    FieldDescriptor::Uint32,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes(principal_bounds),
                    FieldDescriptor::Bytes(principal_bounds),
                    FieldDescriptor::Bytes(principal_bounds),
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: MIN_EXTENSIONS_AND_BINDINGS_BUNDLE_ENCODED_BYTES,
                        max_bytes: MAX_EXTENSIONS_AND_BINDINGS_BUNDLE_ENCODED_BYTES,
                    }),
                ],
                MAX_DEPLOYMENT_HASH_CARD_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for DeploymentHashCardFormDescriptor {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> DeploymentHashCardFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeploymentHashCardFormDescriptor {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> DeploymentHashCardFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
