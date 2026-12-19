//! Reusable `test-support` slot and input-form `<Type>Overrides` and `build_<type>` builders for [`super`].

use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleVerificationSecretForm,
    PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm, PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::SwarmCodecKind;

use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::interface::{
    KeyCustodyLifecycleMode, SidecarBuildInputForm, SidecarBuildSourceSlotForm, SidecarKeySlotForm,
    SidecarLocatorSetKind, SidecarPieceGroupKeySlotForm, SidecarUnwrapInputForm,
    SidecarUnwrapSourceSlotForm, SidecarValidateInputForm, SidecarVerificationCarrierForm,
    SidecarWrapInputForm,
};
use super::mock::default_wrap_derivation_context_form;
use super::mock_member::{HeaderSidecarBundleFormOverrides, build_header_sidecar_bundle_form};

/// Optional field overrides for [`build_sidecar_key_slot_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarKeySlotFormOverrides {
    pub credential_form: Option<CredentialForm>,
    pub custody_mode: Option<KeyCustodyLifecycleMode>,
}

/// Builds a valid [`SidecarKeySlotForm`].
#[must_use]
pub fn build_sidecar_key_slot_form(overrides: SidecarKeySlotFormOverrides) -> SidecarKeySlotForm {
    SidecarKeySlotForm {
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        custody_mode: overrides
            .custody_mode
            .unwrap_or(KeyCustodyLifecycleMode::MultiUseInMemory),
    }
}

/// Optional field overrides for [`build_sidecar_piece_group_key_slot_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarPieceGroupKeySlotFormOverrides {
    pub counter_layout: Option<CounterLayout>,
    pub custody_mode: Option<KeyCustodyLifecycleMode>,
}

/// Builds a valid [`SidecarPieceGroupKeySlotForm`].
#[must_use]
pub fn build_sidecar_piece_group_key_slot_form(
    overrides: SidecarPieceGroupKeySlotFormOverrides,
) -> SidecarPieceGroupKeySlotForm {
    SidecarPieceGroupKeySlotForm {
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        custody_mode: overrides
            .custody_mode
            .unwrap_or(KeyCustodyLifecycleMode::MultiUseInMemory),
    }
}

/// Optional field overrides for [`build_sidecar_wrap_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarWrapInputFormOverrides {
    pub wrap_context_form: Option<DerivationContextForm>,
    pub encapsulated_key_slot: Option<SidecarKeySlotForm>,
    pub piece_group_key_slot: Option<SidecarPieceGroupKeySlotForm>,
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    pub group_index_form: Option<GroupIndexForm>,
    pub capsule_form: Option<CapsuleFormDescriptor>,
}

/// Builds a valid [`SidecarWrapInputForm`] aligned across all seven input slots.
#[must_use]
pub fn build_sidecar_wrap_input_form(
    overrides: SidecarWrapInputFormOverrides,
) -> SidecarWrapInputForm {
    let wrap_context_form = overrides
        .wrap_context_form
        .unwrap_or_else(default_wrap_derivation_context_form);
    let credential_form = wrap_context_form.credential_form();
    let counter_layout = wrap_context_form
        .counter_layout()
        .unwrap_or(CounterLayout::SixtyFourIvSixtyFour);
    SidecarWrapInputForm {
        wrap_context_form,
        encapsulated_key_slot: overrides.encapsulated_key_slot.unwrap_or_else(|| {
            build_sidecar_key_slot_form(SidecarKeySlotFormOverrides {
                credential_form: Some(credential_form),
                custody_mode: None,
            })
        }),
        piece_group_key_slot: overrides.piece_group_key_slot.unwrap_or_else(|| {
            build_sidecar_piece_group_key_slot_form(SidecarPieceGroupKeySlotFormOverrides {
                counter_layout: Some(counter_layout),
                custody_mode: None,
            })
        }),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        parameter_set_digest_form: overrides
            .parameter_set_digest_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        group_index_form: overrides.group_index_form.unwrap_or(GroupIndexForm::EvmAbi),
        capsule_form: overrides
            .capsule_form
            .unwrap_or_else(|| CapsuleFormDescriptor::from_credential_form(credential_form)),
    }
}

/// Optional field overrides for [`build_sidecar_unwrap_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarUnwrapInputFormOverrides {
    pub wrap_context_form: Option<DerivationContextForm>,
    pub encapsulated_key_slot: Option<SidecarKeySlotForm>,
    pub unwrap_source_slot: Option<SidecarUnwrapSourceSlotForm>,
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    pub group_index_form: Option<GroupIndexForm>,
}

/// Builds a valid [`SidecarUnwrapInputForm`] aligned across all six input slots.
#[must_use]
pub fn build_sidecar_unwrap_input_form(
    overrides: SidecarUnwrapInputFormOverrides,
) -> SidecarUnwrapInputForm {
    let wrap_context_form = overrides
        .wrap_context_form
        .unwrap_or_else(default_wrap_derivation_context_form);
    let credential_form = wrap_context_form.credential_form();
    let wrap_suite = wrap_context_form
        .wrap_suite()
        .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1);
    SidecarUnwrapInputForm {
        wrap_context_form,
        encapsulated_key_slot: overrides.encapsulated_key_slot.unwrap_or_else(|| {
            build_sidecar_key_slot_form(SidecarKeySlotFormOverrides {
                credential_form: Some(credential_form),
                custody_mode: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
            })
        }),
        unwrap_source_slot: overrides.unwrap_source_slot.unwrap_or_else(|| {
            let entry_form = SidecarEntryFormDescriptor::resolve(credential_form, wrap_suite)
                .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256);
            SidecarUnwrapSourceSlotForm::SidecarEntry(entry_form)
        }),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        parameter_set_digest_form: overrides
            .parameter_set_digest_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        group_index_form: overrides.group_index_form.unwrap_or(GroupIndexForm::EvmAbi),
    }
}

/// Optional field overrides for [`build_sidecar_build_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarBuildInputFormOverrides {
    pub wrap_context_form: Option<DerivationContextForm>,
    pub kem_encapsulation_context_form: Option<Option<DerivationContextForm>>,
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub deployment_id_custody: Option<KeyCustodyLifecycleMode>,
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    pub piece_geometry_form: Option<PieceGeometryForm>,
    pub group_index_form: Option<GroupIndexForm>,
    pub ciphertext_root_form: Option<MerkleRootForm>,
    pub plaintext_commitment_form: Option<MerkleRootForm>,
    pub build_source_slot: Option<SidecarBuildSourceSlotForm>,
    pub keyed_verification_secret_form: Option<Option<MerkleVerificationSecretForm>>,
}

/// Builds a valid [`SidecarBuildInputForm`] aligned across all twelve input slots.
#[must_use]
pub fn build_sidecar_build_input_form(
    overrides: SidecarBuildInputFormOverrides,
) -> SidecarBuildInputForm {
    let wrap_context_form = overrides
        .wrap_context_form
        .unwrap_or_else(default_wrap_derivation_context_form);
    let credential_form = wrap_context_form.credential_form();
    let counter_layout = wrap_context_form
        .counter_layout()
        .unwrap_or(CounterLayout::SixtyFourIvSixtyFour);
    let scheme_id = wrap_context_form
        .deployment_commitment_scheme()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let disclosure_mode = wrap_context_form
        .plaintext_disclosure_mode()
        .unwrap_or(PlaintextRootDisclosureMode::Public);
    let piece_geometry_form = overrides
        .piece_geometry_form
        .unwrap_or(PieceGeometryForm::EvmAbi {
            counter_layout,
            extent_width: ExtentWireWidth::SixtyFour,
        });
    let default_group_form = match piece_geometry_form.wire_encoding() {
        PieceGeometryWireEncoding::FieldFrame => GroupIndexForm::FieldFrame,
        PieceGeometryWireEncoding::EvmAbi => GroupIndexForm::EvmAbi,
    };
    let ciphertext_root_form =
        overrides
            .ciphertext_root_form
            .unwrap_or(MerkleRootForm::Ciphertext {
                scheme_id,
                codec_kind: MerkleCodecKind::EvmAbi,
            });
    let codec_kind = ciphertext_root_form.codec_kind();
    let default_plaintext_form = match disclosure_mode {
        PlaintextRootDisclosureMode::Public => MerkleRootForm::PlaintextPublic { codec_kind },
        PlaintextRootDisclosureMode::Keyed => MerkleRootForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        },
        PlaintextRootDisclosureMode::Absent => MerkleRootForm::PlaintextAbsent { codec_kind },
    };
    let build_source_slot = overrides.build_source_slot.unwrap_or_else(|| {
        SidecarBuildSourceSlotForm::EncapsulateAndWrap {
            piece_group_key_slot: build_sidecar_piece_group_key_slot_form(
                SidecarPieceGroupKeySlotFormOverrides {
                    counter_layout: Some(counter_layout),
                    custody_mode: None,
                },
            ),
        }
    });
    let default_kem_ctx = match build_source_slot {
        SidecarBuildSourceSlotForm::EncapsulateAndWrap { .. } => {
            Some(DerivationContextForm::ParameterSetGroup {
                role: match wrap_context_form.authority_posture() {
                    DeploymentAuthorityPosture::FirstFinderEscrow => {
                        DerivationRole::KemEncapsulation
                    }
                    DeploymentAuthorityPosture::ExplicitPublisher => {
                        DerivationRole::PublisherCapsuleCoins
                    }
                },
                authority_posture: wrap_context_form.authority_posture(),
                credential_form,
                wrap_suite: wrap_context_form
                    .wrap_suite()
                    .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
                counter_layout,
                deployment_commitment_scheme: scheme_id,
                plaintext_disclosure_mode: disclosure_mode,
            })
        }
        SidecarBuildSourceSlotForm::PreWrappedEntries { .. } => None,
    };
    let default_keyed_secret = match disclosure_mode {
        PlaintextRootDisclosureMode::Keyed => Some(MerkleVerificationSecretForm {
            scheme_id,
            codec_kind,
        }),
        PlaintextRootDisclosureMode::Public | PlaintextRootDisclosureMode::Absent => None,
    };
    SidecarBuildInputForm {
        wrap_context_form,
        kem_encapsulation_context_form: overrides
            .kem_encapsulation_context_form
            .unwrap_or(default_kem_ctx),
        compatibility_statement_form: overrides.compatibility_statement_form.unwrap_or_else(|| {
            CompatibilityStatementFormDescriptor::from_capability_choice(
                credential_form.capability_choice(),
            )
        }),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        deployment_id_custody: overrides
            .deployment_id_custody
            .unwrap_or(KeyCustodyLifecycleMode::MultiUseInMemory),
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or_else(|| ParameterSetFormDescriptor::from_credential_form(credential_form)),
        piece_geometry_form,
        group_index_form: overrides.group_index_form.unwrap_or(default_group_form),
        ciphertext_root_form,
        plaintext_commitment_form: overrides
            .plaintext_commitment_form
            .unwrap_or(default_plaintext_form),
        build_source_slot,
        keyed_verification_secret_form: overrides
            .keyed_verification_secret_form
            .unwrap_or(default_keyed_secret),
    }
}

/// Optional field overrides for [`build_sidecar_validate_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarValidateInputFormOverrides {
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    pub release_compatibility_set_form: Option<Option<ReleaseCompatibilitySetFormDescriptor>>,
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    pub piece_geometry_form: Option<PieceGeometryForm>,
    pub group_index_form: Option<Option<GroupIndexForm>>,
    pub sidecar_root_form: Option<MerkleRootForm>,
    pub locator_set_kind: Option<SidecarLocatorSetKind>,
    pub swarm_codec_kind: Option<SwarmCodecKind>,
    pub verification_carrier_form: Option<SidecarVerificationCarrierForm>,
}

/// Builds a valid [`SidecarValidateInputForm`] aligned across all eleven input slots.
#[must_use]
pub fn build_sidecar_validate_input_form(
    overrides: SidecarValidateInputFormOverrides,
) -> SidecarValidateInputForm {
    let hash_card_form = overrides
        .hash_card_form
        .unwrap_or(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic);
    let parameter_set_form = overrides
        .parameter_set_form
        .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset);
    let credential_form = parameter_set_form.credential_form();
    let piece_geometry_form = overrides
        .piece_geometry_form
        .unwrap_or(PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        });
    let sidecar_root_form = overrides
        .sidecar_root_form
        .unwrap_or(MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        });
    let scheme_id = sidecar_root_form
        .scheme_id()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let default_disclosure = match hash_card_form {
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
            PlaintextRootDisclosureMode::Keyed
        }
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => {
            PlaintextRootDisclosureMode::Public
        }
    };
    let default_entry_form = SidecarEntryFormDescriptor::resolve(
        credential_form,
        SidecarWrapSuiteIdentifier::Kmac256OptionH1,
    )
    .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256);
    let verification_carrier_form = overrides.verification_carrier_form.unwrap_or_else(|| {
        SidecarVerificationCarrierForm::FullBundle(build_header_sidecar_bundle_form(
            HeaderSidecarBundleFormOverrides {
                authority_posture: Some(hash_card_form.authority_posture()),
                entry_form: Some(default_entry_form),
                piece_geometry_form: Some(piece_geometry_form),
                deployment_commitment_scheme: Some(scheme_id),
                merkle_codec_kind: Some(sidecar_root_form.codec_kind()),
                plaintext_disclosure_mode: Some(default_disclosure),
            },
        ))
    });
    let default_group_index_form = match verification_carrier_form {
        SidecarVerificationCarrierForm::FullBundle(_) => None,
        SidecarVerificationCarrierForm::VerifiedGroupSlice { .. } => {
            Some(match piece_geometry_form.wire_encoding() {
                PieceGeometryWireEncoding::FieldFrame => GroupIndexForm::FieldFrame,
                PieceGeometryWireEncoding::EvmAbi => GroupIndexForm::EvmAbi,
            })
        }
    };
    SidecarValidateInputForm {
        hash_card_form,
        release_compatibility_set_form: overrides
            .release_compatibility_set_form
            .unwrap_or(Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly)),
        compatibility_statement_form: overrides.compatibility_statement_form.unwrap_or_else(|| {
            CompatibilityStatementFormDescriptor::from_capability_choice(
                credential_form.capability_choice(),
            )
        }),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        parameter_set_form,
        piece_geometry_form,
        group_index_form: overrides
            .group_index_form
            .unwrap_or(default_group_index_form),
        sidecar_root_form,
        locator_set_kind: overrides
            .locator_set_kind
            .unwrap_or(SidecarLocatorSetKind::MerkleStreamNativeOnly),
        swarm_codec_kind: overrides.swarm_codec_kind.unwrap_or(SwarmCodecKind::EvmAbi),
        verification_carrier_form,
    }
}
