//! Exhaustive closed-set pre-dispatch acceptance refusal slot attribution and emitted output-form mismatch error builders for [`super::call_methods`].

use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, PieceGroupKeyFormDescriptor,
};

use crate::acceptance::{SidecarStageCompositionRefusal, SidecarUnmetDeclarationConstraint};
use crate::declaration::{
    SidecarInputSlot, SidecarStageDeclarationError, SidecarStageIdentifier,
    SidecarStageOperationKind, SidecarStageOutputForm,
};
use crate::error::{
    RefusalWithoutRecoveryErrorParams, SidecarStageDisposition, SidecarStageError,
    SidecarStageRefusalDetail,
};

const fn map_declaration_error_to_slot(
    operation: SidecarStageOperationKind,
    err: &SidecarStageDeclarationError,
) -> SidecarInputSlot {
    match err {
        SidecarStageDeclarationError::InputSlotDescriptorDisagreement { right_slot, .. } => {
            *right_slot
        }
        SidecarStageDeclarationError::InvalidWrapContextRole { .. }
        | SidecarStageDeclarationError::DerivationContext(_) => SidecarInputSlot::WrapContext,
        SidecarStageDeclarationError::KeyedVerificationReceiptFormDisagreement { .. }
        | SidecarStageDeclarationError::ZeroKeyedVerificationWrappedMask
        | SidecarStageDeclarationError::KeyedVerificationParameterSetDisagreement
        | SidecarStageDeclarationError::KeyedVerificationPresenceDisagreement { .. } => {
            SidecarInputSlot::KeyedVerificationSecret
        }
        SidecarStageDeclarationError::PieceGeometry(_)
        | SidecarStageDeclarationError::GroupEntryCountExceedsBuildCeiling { .. }
        | SidecarStageDeclarationError::GroupEntryCountDisagreesWithGeometry { .. }
        | SidecarStageDeclarationError::NonContiguousOrMismatchedGroupEntry { .. }
        | SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow
        | SidecarStageDeclarationError::SidecarCanonicalBytesExceedCeiling { .. }
        | SidecarStageDeclarationError::OutboardRootOrLengthDisagreement { .. } => {
            SidecarInputSlot::PieceGeometry
        }
        SidecarStageDeclarationError::DeploymentIdentity(_) => SidecarInputSlot::DeploymentIdentity,
        SidecarStageDeclarationError::SwarmLocators(_) => SidecarInputSlot::SidecarLocator,
        SidecarStageDeclarationError::CredentialForms(_) => match operation {
            SidecarStageOperationKind::WrapPieceGroupKey
            | SidecarStageOperationKind::UnwrapPieceGroupKey => SidecarInputSlot::EncapsulatedKey,
            SidecarStageOperationKind::BuildHeaderSidecar
            | SidecarStageOperationKind::ValidateManifestAndSidecar => {
                SidecarInputSlot::ParameterSet
            }
        },
        SidecarStageDeclarationError::CapsuleAndKeyForms(_) => match operation {
            SidecarStageOperationKind::WrapPieceGroupKey
            | SidecarStageOperationKind::BuildHeaderSidecar => SidecarInputSlot::Capsule,
            SidecarStageOperationKind::UnwrapPieceGroupKey => SidecarInputSlot::UnwrapSource,
            SidecarStageOperationKind::ValidateManifestAndSidecar => {
                SidecarInputSlot::VerificationCarrier
            }
        },
        SidecarStageDeclarationError::CompatibilitySuite(_) => match operation {
            SidecarStageOperationKind::ValidateManifestAndSidecar => SidecarInputSlot::HashCard,
            SidecarStageOperationKind::BuildHeaderSidecar => {
                SidecarInputSlot::CompatibilityStatement
            }
            SidecarStageOperationKind::WrapPieceGroupKey
            | SidecarStageOperationKind::UnwrapPieceGroupKey => SidecarInputSlot::PlanParameters,
        },
        SidecarStageDeclarationError::MerkleCommitment(_) => match operation {
            SidecarStageOperationKind::BuildHeaderSidecar => SidecarInputSlot::CiphertextRoot,
            SidecarStageOperationKind::ValidateManifestAndSidecar => SidecarInputSlot::SidecarRoot,
            SidecarStageOperationKind::WrapPieceGroupKey
            | SidecarStageOperationKind::UnwrapPieceGroupKey => SidecarInputSlot::PlanParameters,
        },
        SidecarStageDeclarationError::BundleReceiptFormDisagreement { .. }
        | SidecarStageDeclarationError::GateReceiptFormDisagreement { .. } => {
            SidecarInputSlot::VerificationCarrier
        }
        SidecarStageDeclarationError::SecretWrapper(_)
        | SidecarStageDeclarationError::SingleUseWrapper(_) => match operation {
            SidecarStageOperationKind::WrapPieceGroupKey
            | SidecarStageOperationKind::BuildHeaderSidecar => SidecarInputSlot::PieceGroupKey,
            SidecarStageOperationKind::UnwrapPieceGroupKey => SidecarInputSlot::EncapsulatedKey,
            SidecarStageOperationKind::ValidateManifestAndSidecar => {
                SidecarInputSlot::PlanParameters
            }
        },
        SidecarStageDeclarationError::UnknownMemberIdentifierName { .. }
        | SidecarStageDeclarationError::UnknownMemberIdentifierWireCode { .. }
        | SidecarStageDeclarationError::UnknownEncodingVersionName { .. }
        | SidecarStageDeclarationError::EmptyCanonicalEncoding
        | SidecarStageDeclarationError::UnsupportedEncodingVersion { .. }
        | SidecarStageDeclarationError::MalformedCanonicalFrame
        | SidecarStageDeclarationError::NonCanonicalReencoding
        | SidecarStageDeclarationError::EmptyAcceptedDeclarationSet { .. }
        | SidecarStageDeclarationError::MaxGroupsPerBuildOutOfBounds { .. }
        | SidecarStageDeclarationError::DeclarationAdmitsDisallowedOptionH1Combination { .. }
        | SidecarStageDeclarationError::PublisherCapsuleDerivationForbiddenUnderEscrow
        | SidecarStageDeclarationError::FirstFinderEscrowRequiresAssetScopeAndPublicDisclosure {
            ..
        }
        | SidecarStageDeclarationError::ConfidentialDisclosureRequiresLatticeCapability {
            ..
        }
        | SidecarStageDeclarationError::DisallowedOptionH1WrapSuite { .. }
        | SidecarStageDeclarationError::DisallowedCommitmentSchemeForCapability { .. }
        | SidecarStageDeclarationError::OperationKindMismatch { .. }
        | SidecarStageDeclarationError::EntryBindingDisagreesWithSidecarHeader { .. }
        | SidecarStageDeclarationError::ValidationPhaseInvariantFailed { .. } => {
            SidecarInputSlot::PlanParameters
        }
    }
}

const fn map_unmet_constraint_to_slot(
    operation: SidecarStageOperationKind,
    unmet: SidecarUnmetDeclarationConstraint,
) -> SidecarInputSlot {
    match unmet {
        SidecarUnmetDeclarationConstraint::Operation(_)
        | SidecarUnmetDeclarationConstraint::CrossSlotRelation(_) => {
            SidecarInputSlot::PlanParameters
        }
        SidecarUnmetDeclarationConstraint::CredentialForm(_) => match operation {
            SidecarStageOperationKind::WrapPieceGroupKey
            | SidecarStageOperationKind::UnwrapPieceGroupKey => SidecarInputSlot::EncapsulatedKey,
            SidecarStageOperationKind::BuildHeaderSidecar
            | SidecarStageOperationKind::ValidateManifestAndSidecar => {
                SidecarInputSlot::ParameterSet
            }
        },
        SidecarUnmetDeclarationConstraint::WrapSuite(_) => match operation {
            SidecarStageOperationKind::WrapPieceGroupKey
            | SidecarStageOperationKind::UnwrapPieceGroupKey
            | SidecarStageOperationKind::BuildHeaderSidecar => SidecarInputSlot::WrapContext,
            SidecarStageOperationKind::ValidateManifestAndSidecar => {
                SidecarInputSlot::VerificationCarrier
            }
        },
        SidecarUnmetDeclarationConstraint::CounterLayout(_) => match operation {
            SidecarStageOperationKind::WrapPieceGroupKey => SidecarInputSlot::PieceGroupKey,
            SidecarStageOperationKind::UnwrapPieceGroupKey => SidecarInputSlot::UnwrapSource,
            SidecarStageOperationKind::BuildHeaderSidecar
            | SidecarStageOperationKind::ValidateManifestAndSidecar => {
                SidecarInputSlot::PieceGeometry
            }
        },
        SidecarUnmetDeclarationConstraint::CommitmentScheme(_) => match operation {
            SidecarStageOperationKind::WrapPieceGroupKey
            | SidecarStageOperationKind::UnwrapPieceGroupKey => SidecarInputSlot::WrapContext,
            SidecarStageOperationKind::BuildHeaderSidecar => SidecarInputSlot::CiphertextRoot,
            SidecarStageOperationKind::ValidateManifestAndSidecar => SidecarInputSlot::SidecarRoot,
        },
        SidecarUnmetDeclarationConstraint::PlaintextDisclosure(_) => match operation {
            SidecarStageOperationKind::WrapPieceGroupKey
            | SidecarStageOperationKind::UnwrapPieceGroupKey => SidecarInputSlot::WrapContext,
            SidecarStageOperationKind::BuildHeaderSidecar => SidecarInputSlot::PlaintextCommitment,
            SidecarStageOperationKind::ValidateManifestAndSidecar => SidecarInputSlot::HashCard,
        },
        SidecarUnmetDeclarationConstraint::AuthorityPosture(_) => match operation {
            SidecarStageOperationKind::WrapPieceGroupKey
            | SidecarStageOperationKind::UnwrapPieceGroupKey => SidecarInputSlot::WrapContext,
            SidecarStageOperationKind::BuildHeaderSidecar => {
                SidecarInputSlot::CompatibilityStatement
            }
            SidecarStageOperationKind::ValidateManifestAndSidecar => SidecarInputSlot::HashCard,
        },
        SidecarUnmetDeclarationConstraint::HashCardForm(_) => SidecarInputSlot::HashCard,
        SidecarUnmetDeclarationConstraint::ReleaseSetForm(_) => {
            SidecarInputSlot::ReleaseCompatibilitySet
        }
        SidecarUnmetDeclarationConstraint::MerkleCodec(_) => match operation {
            SidecarStageOperationKind::BuildHeaderSidecar => SidecarInputSlot::CiphertextRoot,
            SidecarStageOperationKind::ValidateManifestAndSidecar => SidecarInputSlot::SidecarRoot,
            SidecarStageOperationKind::WrapPieceGroupKey
            | SidecarStageOperationKind::UnwrapPieceGroupKey => SidecarInputSlot::PlanParameters,
        },
        SidecarUnmetDeclarationConstraint::GeometryWireEncoding(_)
        | SidecarUnmetDeclarationConstraint::ExtentWireWidth(_) => SidecarInputSlot::PieceGeometry,
        SidecarUnmetDeclarationConstraint::SwarmLocatorKind(_) => SidecarInputSlot::SidecarLocator,
    }
}

pub(super) const fn map_acceptance_refusal_to_slot(
    operation: SidecarStageOperationKind,
    refusal: &SidecarStageCompositionRefusal,
) -> SidecarInputSlot {
    match refusal {
        SidecarStageCompositionRefusal::Declaration(decl_err) => {
            map_declaration_error_to_slot(operation, decl_err)
        }
        SidecarStageCompositionRefusal::PieceGeometry(_)
        | SidecarStageCompositionRefusal::PlannedExtentExceedsUint64WireWidth { .. }
        | SidecarStageCompositionRefusal::PlannedGroupCountExceedsMemberCeiling { .. }
        | SidecarStageCompositionRefusal::PlannedSidecarObjectExceedsByteCeiling { .. }
        | SidecarStageCompositionRefusal::PlannedSidecarOutboardExceedsByteCeiling { .. } => {
            SidecarInputSlot::PieceGeometry
        }
        SidecarStageCompositionRefusal::TargetGroupIndexPresenceMismatch { .. } => {
            SidecarInputSlot::GroupIndex
        }
        SidecarStageCompositionRefusal::UnacceptedMemberConstraint { unmet, .. } => {
            map_unmet_constraint_to_slot(operation, *unmet)
        }
        SidecarStageCompositionRefusal::UnsupportedInnerCapability { .. }
        | SidecarStageCompositionRefusal::ParameterSetRosterCountOutOfBounds { .. }
        | SidecarStageCompositionRefusal::ZeroLiveParameterSetsInRoster
        | SidecarStageCompositionRefusal::ParameterSetSlotOrdinalOutOfRange { .. }
        | SidecarStageCompositionRefusal::DuplicateParameterSetSlotOrdinal { .. }
        | SidecarStageCompositionRefusal::UnregisteredParameterSetInRoster { .. }
        | SidecarStageCompositionRefusal::RetiredParameterSetRetainsLiveEntitlements { .. }
        | SidecarStageCompositionRefusal::DisallowedLiveSlotOptionH1Suite { .. }
        | SidecarStageCompositionRefusal::LiveSlotIncompatibleWithDeploymentCommitment { .. }
        | SidecarStageCompositionRefusal::MissingLiveParameterSetSidecarCoverage { .. }
        | SidecarStageCompositionRefusal::NonLiveOrUnknownCoveredParameterSetSlot { .. }
        | SidecarStageCompositionRefusal::TargetParameterSetNotLiveOrMismatched { .. } => {
            SidecarInputSlot::PlanParameters
        }
    }
}

pub(super) fn build_output_form_mismatch_error(
    identifier: SidecarStageIdentifier,
    expected_form: SidecarStageOutputForm,
    actual_form: SidecarStageOutputForm,
) -> SidecarStageError {
    let operation = expected_form.operation_kind();
    let detail = match (expected_form, actual_form) {
        (
            SidecarStageOutputForm::WrapPieceGroupKey(expected),
            SidecarStageOutputForm::WrapPieceGroupKey(actual),
        ) => {
            if expected.wrapped_piece_group_key_form != actual.wrapped_piece_group_key_form {
                SidecarStageRefusalDetail::CapsuleAndKeyForms(
                    CapsuleAndKeyFormsError::WrappedPieceGroupKeyFormMismatch {
                        expected_form: expected.wrapped_piece_group_key_form,
                        actual_form: actual.wrapped_piece_group_key_form,
                    },
                )
            } else {
                SidecarStageRefusalDetail::CapsuleAndKeyForms(
                    CapsuleAndKeyFormsError::SidecarEntryFormMismatch {
                        expected_form: expected.sidecar_entry_form,
                        actual_form: actual.sidecar_entry_form,
                    },
                )
            }
        }
        (
            SidecarStageOutputForm::UnwrapPieceGroupKey(expected),
            SidecarStageOutputForm::UnwrapPieceGroupKey(actual),
        ) => {
            let expected_pgk = PieceGroupKeyFormDescriptor::from_counter_layout(
                expected.emitted_piece_group_key_slot.counter_layout,
            );
            let actual_pgk = PieceGroupKeyFormDescriptor::from_counter_layout(
                actual.emitted_piece_group_key_slot.counter_layout,
            );
            if expected_pgk != actual_pgk {
                SidecarStageRefusalDetail::CapsuleAndKeyForms(
                    CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
                        expected_form: expected_pgk,
                        actual_form: actual_pgk,
                    },
                )
            } else {
                SidecarStageRefusalDetail::Declaration(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::PlanParameters,
                        right_slot: SidecarInputSlot::PieceGroupKey,
                    },
                )
            }
        }
        (
            SidecarStageOutputForm::BuildHeaderSidecar(expected),
            SidecarStageOutputForm::BuildHeaderSidecar(actual),
        ) => SidecarStageRefusalDetail::Declaration(
            SidecarStageDeclarationError::BundleReceiptFormDisagreement {
                expected_form: expected,
                actual_form: actual,
            },
        ),
        (
            SidecarStageOutputForm::ValidateManifestAndSidecar(expected),
            SidecarStageOutputForm::ValidateManifestAndSidecar(actual),
        ) => SidecarStageRefusalDetail::Declaration(
            SidecarStageDeclarationError::GateReceiptFormDisagreement {
                expected_form: expected,
                actual_form: actual,
            },
        ),
        (
            SidecarStageOutputForm::WrapPieceGroupKey(_),
            SidecarStageOutputForm::UnwrapPieceGroupKey(_)
            | SidecarStageOutputForm::BuildHeaderSidecar(_)
            | SidecarStageOutputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStageOutputForm::UnwrapPieceGroupKey(_),
            SidecarStageOutputForm::WrapPieceGroupKey(_)
            | SidecarStageOutputForm::BuildHeaderSidecar(_)
            | SidecarStageOutputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStageOutputForm::BuildHeaderSidecar(_),
            SidecarStageOutputForm::WrapPieceGroupKey(_)
            | SidecarStageOutputForm::UnwrapPieceGroupKey(_)
            | SidecarStageOutputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStageOutputForm::ValidateManifestAndSidecar(_),
            SidecarStageOutputForm::WrapPieceGroupKey(_)
            | SidecarStageOutputForm::UnwrapPieceGroupKey(_)
            | SidecarStageOutputForm::BuildHeaderSidecar(_),
        ) => SidecarStageRefusalDetail::Declaration(
            SidecarStageDeclarationError::OperationKindMismatch {
                expected_operation: expected_form.operation_kind(),
                actual_operation: actual_form.operation_kind(),
            },
        ),
    };
    SidecarStageError::from_refusal_without_recovery(RefusalWithoutRecoveryErrorParams {
        disposition: SidecarStageDisposition::PreEffectFailure,
        operation: Some(operation),
        member_identifier: Some(identifier),
        detail,
    })
}
