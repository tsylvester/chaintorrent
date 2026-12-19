//! Cross-slot [`SidecarStageInputForm::validate`] implementation across wrap, unwrap, build, and pre-decapsulation validation operations for [`super`].

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleObjectRole, MerkleRootForm, MerkleVerifiedSliceForm,
    PlaintextRootDisclosureMode,
};

use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::forms_and_plans::validate_common_posture_and_option_h1;
use super::interface::{
    SidecarBuildInputForm, SidecarBuildSourceSlotForm, SidecarInputSlot,
    SidecarStageDeclarationError, SidecarStageInputForm, SidecarStageInputFormValidateReturn,
    SidecarStageOperationKind, SidecarUnwrapInputForm, SidecarValidateInputForm,
    SidecarVerificationCarrierForm, SidecarWrapInputForm,
};
use super::interface_error::InternalUnitCheckReturn;

fn validate_sidecar_wrap_context(form: DerivationContextForm) -> InternalUnitCheckReturn {
    form.validate()
        .map_err(SidecarStageDeclarationError::DerivationContext)?;
    if form.role() != DerivationRole::SidecarKeyWrap {
        return Err(SidecarStageDeclarationError::InvalidWrapContextRole {
            expected_role: DerivationRole::SidecarKeyWrap,
            actual_role: form.role(),
        });
    }
    Ok(())
}

fn validate_wrap_input(inp: SidecarWrapInputForm) -> InternalUnitCheckReturn {
    validate_sidecar_wrap_context(inp.wrap_context_form)?;
    if inp.encapsulated_key_slot.credential_form != inp.wrap_context_form.credential_form() {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::EncapsulatedKey,
                right_slot: SidecarInputSlot::WrapContext,
            },
        );
    }
    if Some(inp.piece_group_key_slot.counter_layout) != inp.wrap_context_form.counter_layout() {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::PieceGroupKey,
                right_slot: SidecarInputSlot::WrapContext,
            },
        );
    }
    if inp.capsule_form.credential_form() != inp.encapsulated_key_slot.credential_form {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::Capsule,
                right_slot: SidecarInputSlot::EncapsulatedKey,
            },
        );
    }
    Ok(())
}

fn validate_unwrap_input(inp: SidecarUnwrapInputForm) -> InternalUnitCheckReturn {
    validate_sidecar_wrap_context(inp.wrap_context_form)?;
    if inp.encapsulated_key_slot.credential_form != inp.wrap_context_form.credential_form() {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::EncapsulatedKey,
                right_slot: SidecarInputSlot::WrapContext,
            },
        );
    }
    let src_cred = inp.unwrap_source_slot.credential_form();
    let src_suite = inp.unwrap_source_slot.wrap_suite();
    if !src_suite.admits_credential_form(src_cred) {
        return Err(SidecarStageDeclarationError::DisallowedOptionH1WrapSuite {
            credential_form: src_cred,
            wrap_suite: src_suite,
        });
    }
    if src_cred != inp.encapsulated_key_slot.credential_form {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::UnwrapSource,
                right_slot: SidecarInputSlot::EncapsulatedKey,
            },
        );
    }
    if Some(src_suite) != inp.wrap_context_form.wrap_suite() {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::UnwrapSource,
                right_slot: SidecarInputSlot::WrapContext,
            },
        );
    }
    if let Some(src_layout) = inp.unwrap_source_slot.counter_layout()
        && Some(src_layout) != inp.wrap_context_form.counter_layout()
    {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::UnwrapSource,
                right_slot: SidecarInputSlot::WrapContext,
            },
        );
    }
    Ok(())
}

fn validate_build_input(inp: SidecarBuildInputForm) -> InternalUnitCheckReturn {
    validate_sidecar_wrap_context(inp.wrap_context_form)?;
    let posture = inp.wrap_context_form.authority_posture();
    let cred_form = inp.wrap_context_form.credential_form();
    let wrap_suite = inp.wrap_context_form.wrap_suite();
    let layout = inp.wrap_context_form.counter_layout();
    let scheme = inp.wrap_context_form.deployment_commitment_scheme();
    let disclosure = inp.wrap_context_form.plaintext_disclosure_mode();

    if inp.parameter_set_form.credential_form() != cred_form {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::ParameterSet,
                right_slot: SidecarInputSlot::WrapContext,
            },
        );
    }
    let expected_stmt =
        CompatibilityStatementFormDescriptor::from_capability_choice(cred_form.capability_choice());
    if inp.compatibility_statement_form != expected_stmt {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::CompatibilityStatement,
                right_slot: SidecarInputSlot::ParameterSet,
            },
        );
    }
    if Some(inp.piece_geometry_form.counter_layout()) != layout {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::PieceGeometry,
                right_slot: SidecarInputSlot::WrapContext,
            },
        );
    }
    if inp.group_index_form.wire_encoding() != inp.piece_geometry_form.wire_encoding() {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::GroupIndex,
                right_slot: SidecarInputSlot::PieceGeometry,
            },
        );
    }
    if inp.ciphertext_root_form.role() != MerkleObjectRole::Ciphertext
        || inp.ciphertext_root_form.scheme_id() != scheme
    {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::CiphertextRoot,
                right_slot: SidecarInputSlot::WrapContext,
            },
        );
    }
    let merkle_codec = inp.ciphertext_root_form.codec_kind();
    let plaintext_matches = inp.plaintext_commitment_form.role() == MerkleObjectRole::Plaintext
        && inp.plaintext_commitment_form.codec_kind() == merkle_codec
        && inp.plaintext_commitment_form.disclosure_mode() == disclosure
        && (disclosure != Some(PlaintextRootDisclosureMode::Keyed)
            || inp.plaintext_commitment_form.scheme_id() == scheme);
    if !plaintext_matches {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::PlaintextCommitment,
                right_slot: SidecarInputSlot::CiphertextRoot,
            },
        );
    }
    match (disclosure, inp.keyed_verification_secret_form) {
        (Some(PlaintextRootDisclosureMode::Keyed), Some(sec_form)) => {
            if Some(sec_form.scheme_id) != scheme || sec_form.codec_kind != merkle_codec {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::KeyedVerificationSecret,
                        right_slot: SidecarInputSlot::PlaintextCommitment,
                    },
                );
            }
        }
        (
            Some(PlaintextRootDisclosureMode::Public | PlaintextRootDisclosureMode::Absent) | None,
            None,
        ) => {}
        (Some(PlaintextRootDisclosureMode::Keyed), None)
        | (
            Some(PlaintextRootDisclosureMode::Public | PlaintextRootDisclosureMode::Absent) | None,
            Some(_),
        ) => {
            return Err(
                SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                    left_slot: SidecarInputSlot::KeyedVerificationSecret,
                    right_slot: SidecarInputSlot::PlaintextCommitment,
                },
            );
        }
    }

    match inp.build_source_slot {
        SidecarBuildSourceSlotForm::EncapsulateAndWrap {
            piece_group_key_slot,
        } => {
            if Some(piece_group_key_slot.counter_layout) != layout {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::PieceGroupKey,
                        right_slot: SidecarInputSlot::PieceGeometry,
                    },
                );
            }
            let Some(kem_ctx) = inp.kem_encapsulation_context_form else {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::KemEncapsulationContext,
                        right_slot: SidecarInputSlot::WrapContext,
                    },
                );
            };
            kem_ctx
                .validate()
                .map_err(SidecarStageDeclarationError::DerivationContext)?;
            match kem_ctx.role() {
                DerivationRole::PublisherCapsuleCoins | DerivationRole::KemEncapsulation => {}
                DerivationRole::PublisherRoot
                | DerivationRole::AssetSeed
                | DerivationRole::IssuanceSecretSeed
                | DerivationRole::ParameterSetPublicCoins
                | DerivationRole::PublisherPieceGroupKey
                | DerivationRole::SidecarKeyWrap
                | DerivationRole::DualKemCombine => {
                    return Err(SidecarStageDeclarationError::InvalidWrapContextRole {
                        expected_role: DerivationRole::KemEncapsulation,
                        actual_role: kem_ctx.role(),
                    });
                }
            }
            if kem_ctx.authority_posture() != posture
                || kem_ctx.credential_form() != cred_form
                || kem_ctx.wrap_suite() != wrap_suite
                || kem_ctx.counter_layout() != layout
                || kem_ctx.deployment_commitment_scheme() != scheme
                || kem_ctx.plaintext_disclosure_mode() != disclosure
            {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::KemEncapsulationContext,
                        right_slot: SidecarInputSlot::WrapContext,
                    },
                );
            }
        }
        SidecarBuildSourceSlotForm::PreWrappedEntries { entry_form } => {
            if entry_form.credential_form() != cred_form
                || Some(entry_form.wrap_suite()) != wrap_suite
            {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::Capsule,
                        right_slot: SidecarInputSlot::WrapContext,
                    },
                );
            }
            if inp.kem_encapsulation_context_form.is_some() {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::KemEncapsulationContext,
                        right_slot: SidecarInputSlot::WrapContext,
                    },
                );
            }
        }
    }
    Ok(())
}

fn validate_validate_input(inp: SidecarValidateInputForm) -> InternalUnitCheckReturn {
    let cred_form = inp.parameter_set_form.credential_form();
    let expected_stmt =
        CompatibilityStatementFormDescriptor::from_capability_choice(cred_form.capability_choice());
    if inp.compatibility_statement_form != expected_stmt {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::CompatibilityStatement,
                right_slot: SidecarInputSlot::ParameterSet,
            },
        );
    }
    if let Some(rel_form) = inp.release_compatibility_set_form
        && !rel_form.admits_statement_form(inp.compatibility_statement_form)
    {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::ReleaseCompatibilitySet,
                right_slot: SidecarInputSlot::CompatibilityStatement,
            },
        );
    }
    let MerkleRootForm::Sidecar {
        scheme_id,
        codec_kind,
    } = inp.sidecar_root_form
    else {
        return Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::SidecarRoot,
                right_slot: SidecarInputSlot::HashCard,
            },
        );
    };
    if scheme_id == CommitmentSchemeId::Blake3Bao1k
        && cred_form.capability_choice().uses_lattice_algebra()
    {
        return Err(
            SidecarStageDeclarationError::DisallowedCommitmentSchemeForCapability {
                scheme_id,
                capability_choice: cred_form.capability_choice(),
            },
        );
    }
    if inp.hash_card_form.authority_posture() == DeploymentAuthorityPosture::FirstFinderEscrow
        && cred_form.identity_scope() != IdentityScope::Asset
    {
        return Err(
            SidecarStageDeclarationError::FirstFinderEscrowRequiresAssetScopeAndPublicDisclosure {
                actual_scope: cred_form.identity_scope(),
                actual_mode: PlaintextRootDisclosureMode::Public,
            },
        );
    }

    match inp.verification_carrier_form {
        SidecarVerificationCarrierForm::FullBundle(bundle_form) => {
            bundle_form.validate()?;
            if inp.group_index_form.is_some() {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::GroupIndex,
                        right_slot: SidecarInputSlot::VerificationCarrier,
                    },
                );
            }
            if bundle_form.authority_posture != inp.hash_card_form.authority_posture()
                || !inp
                    .hash_card_form
                    .admits_disclosure_mode(bundle_form.plaintext_disclosure_mode)
            {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::VerificationCarrier,
                        right_slot: SidecarInputSlot::HashCard,
                    },
                );
            }
            if bundle_form.credential_form() != cred_form {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::VerificationCarrier,
                        right_slot: SidecarInputSlot::ParameterSet,
                    },
                );
            }
            if bundle_form.piece_geometry_form != inp.piece_geometry_form {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::VerificationCarrier,
                        right_slot: SidecarInputSlot::PieceGeometry,
                    },
                );
            }
            if bundle_form.sidecar_root_form() != inp.sidecar_root_form {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::VerificationCarrier,
                        right_slot: SidecarInputSlot::SidecarRoot,
                    },
                );
            }
        }
        SidecarVerificationCarrierForm::VerifiedGroupSlice {
            slice_form,
            entry_form,
        } => {
            let Some(g_form) = inp.group_index_form else {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::GroupIndex,
                        right_slot: SidecarInputSlot::VerificationCarrier,
                    },
                );
            };
            if g_form.wire_encoding() != inp.piece_geometry_form.wire_encoding() {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::GroupIndex,
                        right_slot: SidecarInputSlot::PieceGeometry,
                    },
                );
            }
            if entry_form.credential_form() != cred_form {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::VerificationCarrier,
                        right_slot: SidecarInputSlot::ParameterSet,
                    },
                );
            }
            let slice_matches = match slice_form {
                MerkleVerifiedSliceForm::Sidecar {
                    scheme_id: s_scheme,
                    codec_kind: s_codec,
                } => s_scheme == scheme_id && s_codec == codec_kind,
                MerkleVerifiedSliceForm::PlaintextPublic { .. }
                | MerkleVerifiedSliceForm::PlaintextKeyed { .. }
                | MerkleVerifiedSliceForm::Ciphertext { .. } => false,
            };
            if !slice_matches {
                return Err(
                    SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                        left_slot: SidecarInputSlot::VerificationCarrier,
                        right_slot: SidecarInputSlot::SidecarRoot,
                    },
                );
            }
            let inferred_disclosure = match inp.hash_card_form {
                protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
                    PlaintextRootDisclosureMode::Keyed
                }
                protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
                | protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
                | protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => {
                    PlaintextRootDisclosureMode::Public
                }
            };
            validate_common_posture_and_option_h1(
                inp.hash_card_form.authority_posture(),
                cred_form,
                entry_form.wrap_suite(),
                scheme_id,
                inferred_disclosure,
            )?;
        }
    }
    Ok(())
}

impl SidecarStageInputForm {
    /// Projects the [`SidecarStageOperationKind`] of this input form descriptor bundle.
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

    /// Validates posture, Option H1, Option C1, `DerivationContextForm`, and cross-slot descriptor alignment on `self`.
    pub fn validate(self) -> SidecarStageInputFormValidateReturn {
        match self {
            Self::WrapPieceGroupKey(inp) => {
                validate_wrap_input(inp)?;
                Ok(Self::WrapPieceGroupKey(inp))
            }
            Self::UnwrapPieceGroupKey(inp) => {
                validate_unwrap_input(inp)?;
                Ok(Self::UnwrapPieceGroupKey(inp))
            }
            Self::BuildHeaderSidecar(inp) => {
                validate_build_input(inp)?;
                Ok(Self::BuildHeaderSidecar(inp))
            }
            Self::ValidateManifestAndSidecar(inp) => {
                validate_validate_input(inp)?;
                Ok(Self::ValidateManifestAndSidecar(inp))
            }
        }
    }
}
