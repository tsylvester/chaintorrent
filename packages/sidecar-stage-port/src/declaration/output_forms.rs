//! Closed output form projections, explicit slot-inheritance tables, and `validate` implementations for [`HeaderSidecarBundleForm`], [`ValidatedSidecarGateForm`], and [`SidecarStageOutputForm`].

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    MerkleOutboardForm, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::CounterLayout;
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorKind};

use super::forms_and_plans::{
    validate_common_posture_and_option_h1, validate_hash_card_and_release_policy,
};
use super::interface::{
    HeaderSidecarBundleForm, HeaderSidecarBundleFormValidateReturn, SidecarInheritedProperty,
    SidecarInputSlot, SidecarOutputFieldInheritance, SidecarStageDeclarationError,
    SidecarStageOperationKind, SidecarStageOutputForm, SidecarStageOutputFormValidateReturn,
    SidecarValidationPhase, ValidatedSidecarGateForm, ValidatedSidecarGateFormValidateReturn,
};

const WRAP_INHERITED_SLOTS: [SidecarOutputFieldInheritance; 3] = [
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::CredentialForm,
        source_slot: SidecarInputSlot::EncapsulatedKey,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::WrapSuite,
        source_slot: SidecarInputSlot::WrapContext,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::CounterLayout,
        source_slot: SidecarInputSlot::PieceGroupKey,
    },
];

const UNWRAP_INHERITED_SLOTS: [SidecarOutputFieldInheritance; 2] = [
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::CounterLayout,
        source_slot: SidecarInputSlot::WrapContext,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::PieceGroupKeyCustody,
        source_slot: SidecarInputSlot::PlanParameters,
    },
];

const BUILD_INHERITED_SLOTS: [SidecarOutputFieldInheritance; 9] = [
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::AuthorityPosture,
        source_slot: SidecarInputSlot::WrapContext,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::CredentialForm,
        source_slot: SidecarInputSlot::ParameterSet,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::WrapSuite,
        source_slot: SidecarInputSlot::WrapContext,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::CounterLayout,
        source_slot: SidecarInputSlot::PieceGeometry,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::GeometryWireEncoding,
        source_slot: SidecarInputSlot::PieceGeometry,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::ExtentWireWidth,
        source_slot: SidecarInputSlot::PieceGeometry,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::DeploymentCommitmentScheme,
        source_slot: SidecarInputSlot::CiphertextRoot,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::MerkleCodec,
        source_slot: SidecarInputSlot::CiphertextRoot,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::PlaintextDisclosure,
        source_slot: SidecarInputSlot::PlaintextCommitment,
    },
];

const VALIDATE_INHERITED_SLOTS: [SidecarOutputFieldInheritance; 13] = [
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::AuthorityPosture,
        source_slot: SidecarInputSlot::HashCard,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::ReleaseAdmission,
        source_slot: SidecarInputSlot::PlanParameters,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::CredentialForm,
        source_slot: SidecarInputSlot::ParameterSet,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::WrapSuite,
        source_slot: SidecarInputSlot::VerificationCarrier,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::CounterLayout,
        source_slot: SidecarInputSlot::PieceGeometry,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::GeometryWireEncoding,
        source_slot: SidecarInputSlot::PieceGeometry,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::ExtentWireWidth,
        source_slot: SidecarInputSlot::PieceGeometry,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::DeploymentCommitmentScheme,
        source_slot: SidecarInputSlot::SidecarRoot,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::MerkleCodec,
        source_slot: SidecarInputSlot::SidecarRoot,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::SwarmCodec,
        source_slot: SidecarInputSlot::SidecarLocator,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::PlaintextDisclosure,
        source_slot: SidecarInputSlot::PlanParameters,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::LocatorSetKind,
        source_slot: SidecarInputSlot::SidecarLocator,
    },
    SidecarOutputFieldInheritance {
        property: SidecarInheritedProperty::ValidationScope,
        source_slot: SidecarInputSlot::VerificationCarrier,
    },
];

impl HeaderSidecarBundleForm {
    /// Projects the governing [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        self.entry_form.credential_form()
    }

    /// Projects the Option H1 [`SidecarWrapSuiteIdentifier`].
    #[must_use]
    pub const fn wrap_suite(self) -> SidecarWrapSuiteIdentifier {
        self.entry_form.wrap_suite()
    }

    /// Projects the [`CounterLayout`] fixed by `self.piece_geometry_form`.
    #[must_use]
    pub const fn counter_layout(self) -> CounterLayout {
        self.piece_geometry_form.counter_layout()
    }

    /// Projects the expected `MerkleRootForm::Sidecar` descriptor.
    #[must_use]
    pub const fn sidecar_root_form(self) -> MerkleRootForm {
        MerkleRootForm::Sidecar {
            scheme_id: self.deployment_commitment_scheme,
            codec_kind: self.merkle_codec_kind,
        }
    }

    /// Projects the expected `MerkleOutboardForm::Sidecar` descriptor.
    #[must_use]
    pub const fn sidecar_outboard_form(self) -> MerkleOutboardForm {
        MerkleOutboardForm::Sidecar {
            scheme_id: self.deployment_commitment_scheme,
            codec_kind: self.merkle_codec_kind,
        }
    }

    /// Returns `true` iff `self.plaintext_disclosure_mode` is `PlaintextRootDisclosureMode::Keyed`.
    #[must_use]
    pub const fn requires_keyed_verification_entry(self) -> bool {
        match self.plaintext_disclosure_mode {
            PlaintextRootDisclosureMode::Keyed => true,
            PlaintextRootDisclosureMode::Public | PlaintextRootDisclosureMode::Absent => false,
        }
    }

    /// Validates First Finder posture, Option C1 disclosure, and Option H1 capability invariants on `self`.
    pub fn validate(self) -> HeaderSidecarBundleFormValidateReturn {
        validate_common_posture_and_option_h1(
            self.authority_posture,
            self.credential_form(),
            self.wrap_suite(),
            self.deployment_commitment_scheme,
            self.plaintext_disclosure_mode,
        )?;
        Ok(self)
    }
}

impl ValidatedSidecarGateForm {
    /// Projects the [`DeploymentAuthorityPosture`] fixed by `self.hash_card_form`.
    #[must_use]
    pub const fn authority_posture(self) -> DeploymentAuthorityPosture {
        self.hash_card_form.authority_posture()
    }

    /// Projects the governing [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        self.entry_form.credential_form()
    }

    /// Projects the Option H1 [`SidecarWrapSuiteIdentifier`].
    #[must_use]
    pub const fn wrap_suite(self) -> SidecarWrapSuiteIdentifier {
        self.entry_form.wrap_suite()
    }

    /// Projects the [`CounterLayout`] fixed by `self.piece_geometry_form`.
    #[must_use]
    pub const fn counter_layout(self) -> CounterLayout {
        self.piece_geometry_form.counter_layout()
    }

    /// Projects the expected `MerkleRootForm::Sidecar` descriptor.
    #[must_use]
    pub const fn sidecar_root_form(self) -> MerkleRootForm {
        MerkleRootForm::Sidecar {
            scheme_id: self.deployment_commitment_scheme,
            codec_kind: self.merkle_codec_kind,
        }
    }

    /// Projects `Some(SwarmLocatorForm)` when `self.locator_set_kind` admits `kind`, or `None` otherwise.
    #[must_use]
    pub const fn locator_form_for_kind(self, kind: SwarmLocatorKind) -> Option<SwarmLocatorForm> {
        if !self.locator_set_kind.admits_locator_kind(kind) {
            return None;
        }
        match kind {
            SwarmLocatorKind::BitTorrentV1 => {
                Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id: self.deployment_commitment_scheme,
                    codec_kind: self.swarm_codec_kind,
                })
            }
            SwarmLocatorKind::MerkleStreamNative => {
                Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id: self.deployment_commitment_scheme,
                    codec_kind: self.swarm_codec_kind,
                })
            }
        }
    }

    /// Returns all four pre-decapsulation [`SidecarValidationPhase`] phases completed by this gate form.
    #[must_use]
    pub const fn completed_validation_phases(self) -> [SidecarValidationPhase; 4] {
        SidecarValidationPhase::ALL
    }

    /// Validates First Finder posture, Option C1 disclosure, Option H1 capability, and hash-card / release-set compatibility on `self`.
    pub fn validate(self) -> ValidatedSidecarGateFormValidateReturn {
        validate_common_posture_and_option_h1(
            self.authority_posture(),
            self.credential_form(),
            self.wrap_suite(),
            self.deployment_commitment_scheme,
            self.plaintext_disclosure_mode,
        )?;
        validate_hash_card_and_release_policy(
            self.hash_card_form,
            self.release_admission_policy,
            self.credential_form(),
            self.plaintext_disclosure_mode,
        )?;
        Ok(self)
    }
}

impl SidecarStageOutputForm {
    /// Projects the [`SidecarStageOperationKind`] of this output form descriptor.
    #[must_use]
    pub const fn operation_kind(self) -> SidecarStageOperationKind {
        match self {
            Self::WrapPieceGroupKey(_) => SidecarStageOperationKind::WrapPieceGroupKey,
            Self::UnwrapPieceGroupKey(_) => SidecarStageOperationKind::UnwrapPieceGroupKey,
            Self::BuildHeaderSidecar(_) => SidecarStageOperationKind::BuildHeaderSidecar,
            Self::ValidateManifestAndSidecar(_) => {
                SidecarStageOperationKind::ValidateManifestAndSidecar
            }
        }
    }

    /// Returns the static explicit [`SidecarOutputFieldInheritance`] table declaring which named [`SidecarInputSlot`] fixes each output property.
    #[must_use]
    pub const fn inherited_slot_bindings(self) -> &'static [SidecarOutputFieldInheritance] {
        match self {
            Self::WrapPieceGroupKey(_) => &WRAP_INHERITED_SLOTS,
            Self::UnwrapPieceGroupKey(_) => &UNWRAP_INHERITED_SLOTS,
            Self::BuildHeaderSidecar(_) => &BUILD_INHERITED_SLOTS,
            Self::ValidateManifestAndSidecar(_) => &VALIDATE_INHERITED_SLOTS,
        }
    }

    /// Validates posture, Option H1, Option C1, and output-slot alignment on `self`.
    pub fn validate(self) -> SidecarStageOutputFormValidateReturn {
        match self {
            Self::WrapPieceGroupKey(out) => {
                if out.wrapped_piece_group_key_form.wrap_suite()
                    != out.sidecar_entry_form.wrap_suite()
                {
                    return Err(
                        SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                            left_slot: SidecarInputSlot::PieceGroupKey,
                            right_slot: SidecarInputSlot::WrapContext,
                        },
                    );
                }
                Ok(Self::WrapPieceGroupKey(out))
            }
            Self::UnwrapPieceGroupKey(out) => Ok(Self::UnwrapPieceGroupKey(out)),
            Self::BuildHeaderSidecar(out) => out.validate().map(Self::BuildHeaderSidecar),
            Self::ValidateManifestAndSidecar(out) => {
                out.validate().map(Self::ValidateManifestAndSidecar)
            }
        }
    }
}
