//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for `BuildHeaderSidecar` and `ValidateManifestAndSidecar` boundary types in [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductConstructorParamsOverrides,
    SidecarWrapSuiteIdentifier, build_piece_group_key_product,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    CompatibilityStatementProduct, DeploymentAuthorityPosture,
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    DeploymentHashCardProduct, PayloadCipherIv, PayloadCipherIvOverrides,
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetFormDescriptor,
    ReleaseCompatibilitySetProduct, build_compatibility_statement_product,
    build_deployment_hash_card_product, build_payload_cipher_iv,
    build_release_compatibility_set_product,
};
use protocol_products::credential_forms::{
    CredentialForm, ParameterSetFormDescriptor, ParameterSetProduct,
    ParameterSetProductConstructorParamsOverrides, build_parameter_set_product,
};
use protocol_products::deployment_identity::{DeploymentId, build_deployment_id};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParamsOverrides,
    PlaintextRootDisclosureMode, build_merkle_root_product,
    build_merkle_verification_secret_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, GroupIndexProduct, GroupIndexProductOverrides,
    PieceGeometryForm, PieceGeometryProduct, PieceGeometryProductOverrides,
    build_group_index_product, build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use crate::declaration::{
    HeaderSidecarBundle, KeyCustodyLifecycleMode, SidecarBuildPlanParams, SidecarCapsuleCoinInput,
    SidecarDeploymentIdentityInput, SidecarLocatorSetKind, SidecarPieceGroupKeyInput,
    SidecarPieceGroupKeySlotForm, SidecarValidatePlanParams, ValidatedSidecarGateProduct,
    build_header_sidecar_bundle, build_sidecar_build_plan_params,
    build_sidecar_validate_plan_params, build_validated_sidecar_gate_product,
};
use crate::derivation_context::{
    DerivationContext, DerivationContextForm, DerivationContextOverrides, DerivationRole,
    build_derivation_context,
};

use super::interface::{
    BuildHeaderSidecarInput, BuildHeaderSidecarOutput, BuildHeaderSidecarParams,
    BuildHeaderSidecarPayload, SidecarBuildSourceInput, SidecarEncapsulateGroupBuildInput,
    SidecarKeyedVerificationBuildInput, SidecarVerificationCarrierInput,
    ValidateManifestAndSidecarInput, ValidateManifestAndSidecarOutput,
    ValidateManifestAndSidecarParams, ValidateManifestAndSidecarPayload,
};
use super::mock::default_stage_idempotency_key;

const DEFAULT_WRAP_CONTEXT_FORM: DerivationContextForm = DerivationContextForm::ParameterSetGroup {
    role: DerivationRole::SidecarKeyWrap,
    authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
    credential_form: CredentialForm::C12MpCat5Asset,
    wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
};

const DEFAULT_KEM_CONTEXT_FORM: DerivationContextForm = DerivationContextForm::ParameterSetGroup {
    role: DerivationRole::KemEncapsulation,
    authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
    credential_form: CredentialForm::C12MpCat5Asset,
    wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
};

/// Optional field overrides for [`build_sidecar_encapsulate_group_build_input`].
#[derive(Debug, Default)]
pub struct SidecarEncapsulateGroupBuildInputOverrides {
    /// Optional replacement [`GroupIndexProduct`].
    pub group_index: Option<GroupIndexProduct>,
    /// Optional replacement `SidecarKeyWrap` [`DerivationContext`].
    pub wrap_context: Option<DerivationContext>,
    /// Optional replacement `KemEncapsulation` or `PublisherCapsuleCoins` [`DerivationContext`].
    pub kem_encapsulation_context: Option<DerivationContext>,
    /// Optional replacement [`SidecarPieceGroupKeyInput`].
    pub piece_group_key: Option<SidecarPieceGroupKeyInput>,
    /// Optional replacement `Option<SidecarCapsuleCoinInput>`.
    pub capsule_coins: Option<Option<SidecarCapsuleCoinInput>>,
}

/// Builds a valid [`SidecarEncapsulateGroupBuildInput`] aligned to `FirstFinderEscrow` / `C12MpCat5Asset` / `EvmAbi`.
#[must_use]
pub fn build_sidecar_encapsulate_group_build_input(
    overrides: SidecarEncapsulateGroupBuildInputOverrides,
) -> SidecarEncapsulateGroupBuildInput {
    SidecarEncapsulateGroupBuildInput {
        group_index: overrides.group_index.unwrap_or_else(|| {
            build_group_index_product(GroupIndexProductOverrides {
                form: Some(GroupIndexForm::EvmAbi),
                view: None,
            })
        }),
        wrap_context: overrides.wrap_context.unwrap_or_else(|| {
            build_derivation_context(DerivationContextOverrides {
                form: Some(DEFAULT_WRAP_CONTEXT_FORM),
                scope: None,
            })
        }),
        kem_encapsulation_context: overrides.kem_encapsulation_context.unwrap_or_else(|| {
            build_derivation_context(DerivationContextOverrides {
                form: Some(DEFAULT_KEM_CONTEXT_FORM),
                scope: None,
            })
        }),
        piece_group_key: overrides.piece_group_key.unwrap_or_else(|| {
            SidecarPieceGroupKeyInput::MultiUseInMemory(build_piece_group_key_product(
                PieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                    view: None,
                },
            ))
        }),
        capsule_coins: overrides.capsule_coins.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_sidecar_keyed_verification_build_input`].
#[derive(Debug, Default)]
pub struct SidecarKeyedVerificationBuildInputOverrides {
    /// Optional replacement [`MerkleVerificationSecretProduct`].
    pub verification_secret: Option<MerkleVerificationSecretProduct>,
    /// Optional replacement `Option<SidecarCapsuleCoinInput>`.
    pub capsule_coins: Option<Option<SidecarCapsuleCoinInput>>,
}

/// Builds a valid [`SidecarKeyedVerificationBuildInput`] aligned to `CtMerkle512_4kV1` / `EvmAbi`.
#[must_use]
pub fn build_sidecar_keyed_verification_build_input(
    overrides: SidecarKeyedVerificationBuildInputOverrides,
) -> SidecarKeyedVerificationBuildInput {
    SidecarKeyedVerificationBuildInput {
        verification_secret: overrides.verification_secret.unwrap_or_else(|| {
            build_merkle_verification_secret_product(
                MerkleVerificationSecretProductConstructorParamsOverrides {
                    form: Some(MerkleVerificationSecretForm {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )
        }),
        capsule_coins: overrides.capsule_coins.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_build_header_sidecar_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BuildHeaderSidecarParamsOverrides {
    /// Optional replacement [`SidecarBuildPlanParams`].
    pub plan_params: Option<SidecarBuildPlanParams>,
}

/// Builds a valid [`BuildHeaderSidecarParams`] with default post-quantum build plan parameters.
#[must_use]
pub fn build_build_header_sidecar_params(
    overrides: BuildHeaderSidecarParamsOverrides,
) -> BuildHeaderSidecarParams {
    BuildHeaderSidecarParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_sidecar_build_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_build_header_sidecar_input`].
#[derive(Debug, Default)]
pub struct BuildHeaderSidecarInputOverrides {
    /// Optional replacement [`CompatibilityStatementProduct`].
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement [`SidecarDeploymentIdentityInput`].
    pub deployment_id: Option<SidecarDeploymentIdentityInput>,
    /// Optional replacement [`ParameterSetProduct`].
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement [`PieceGeometryProduct`].
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement [`PayloadCipherIv`].
    pub initialization_vector: Option<PayloadCipherIv>,
    /// Optional replacement ciphertext [`MerkleRootProduct`].
    pub ciphertext_root: Option<MerkleRootProduct>,
    /// Optional replacement plaintext-commitment [`MerkleRootProduct`].
    pub plaintext_commitment: Option<MerkleRootProduct>,
    /// Optional replacement [`SidecarBuildSourceInput`].
    pub build_source: Option<SidecarBuildSourceInput>,
}

/// Builds a valid [`BuildHeaderSidecarInput`] aligned across all twelve input form slots.
#[must_use]
pub fn build_build_header_sidecar_input(
    overrides: BuildHeaderSidecarInputOverrides,
) -> BuildHeaderSidecarInput {
    BuildHeaderSidecarInput {
        compatibility_statement: overrides.compatibility_statement.unwrap_or_else(|| {
            build_compatibility_statement_product(
                CompatibilityStatementConstructorParamsOverrides {
                    form_descriptor: Some(
                        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    ),
                    view: None,
                },
            )
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            SidecarDeploymentIdentityInput::MultiUseInMemory(
                build_deployment_id(Default::default()),
            )
        }),
        parameter_set: overrides.parameter_set.unwrap_or_else(|| {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        piece_geometry: overrides.piece_geometry.unwrap_or_else(|| {
            build_piece_geometry_product(PieceGeometryProductOverrides {
                form: Some(PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::SixtyFour,
                }),
                view: None,
            })
        }),
        initialization_vector: overrides.initialization_vector.unwrap_or_else(|| {
            build_payload_cipher_iv(PayloadCipherIvOverrides {
                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                bytes: None,
            })
        }),
        ciphertext_root: overrides.ciphertext_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        plaintext_commitment: overrides.plaintext_commitment.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        build_source: overrides.build_source.unwrap_or_else(|| {
            SidecarBuildSourceInput::EncapsulateAndWrap {
                wrap_context_form: DEFAULT_WRAP_CONTEXT_FORM,
                kem_encapsulation_context_form: DEFAULT_KEM_CONTEXT_FORM,
                group_index_form: GroupIndexForm::EvmAbi,
                piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
                },
                groups: vec![build_sidecar_encapsulate_group_build_input(
                    Default::default(),
                )],
                keyed_verification: None,
            }
        }),
    }
}

/// Optional field overrides for [`build_build_header_sidecar_payload`].
#[derive(Debug, Default)]
pub struct BuildHeaderSidecarPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`BuildHeaderSidecarInput`].
    pub input: Option<BuildHeaderSidecarInput>,
}

/// Builds a valid [`BuildHeaderSidecarPayload`] with execution-scoped idempotency key defaults.
#[must_use]
pub fn build_build_header_sidecar_payload(
    overrides: BuildHeaderSidecarPayloadOverrides,
) -> BuildHeaderSidecarPayload {
    BuildHeaderSidecarPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(default_stage_idempotency_key),
        input: overrides
            .input
            .unwrap_or_else(|| build_build_header_sidecar_input(Default::default())),
    }
}

/// Optional field overrides for [`build_build_header_sidecar_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuildHeaderSidecarOutputOverrides {
    /// Optional replacement [`HeaderSidecarBundle`].
    pub sidecar_bundle: Option<HeaderSidecarBundle>,
}

/// Builds a valid [`BuildHeaderSidecarOutput`] carrying a default validated [`HeaderSidecarBundle`].
#[must_use]
pub fn build_build_header_sidecar_output(
    overrides: BuildHeaderSidecarOutputOverrides,
) -> BuildHeaderSidecarOutput {
    BuildHeaderSidecarOutput {
        sidecar_bundle: overrides
            .sidecar_bundle
            .unwrap_or_else(|| build_header_sidecar_bundle(Default::default())),
    }
}

/// Optional field overrides for [`build_validate_manifest_and_sidecar_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateManifestAndSidecarParamsOverrides {
    /// Optional replacement [`SidecarValidatePlanParams`].
    pub plan_params: Option<SidecarValidatePlanParams>,
}

/// Builds a valid [`ValidateManifestAndSidecarParams`] with default pre-decapsulation validation plan parameters.
#[must_use]
pub fn build_validate_manifest_and_sidecar_params(
    overrides: ValidateManifestAndSidecarParamsOverrides,
) -> ValidateManifestAndSidecarParams {
    ValidateManifestAndSidecarParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_sidecar_validate_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_validate_manifest_and_sidecar_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidateManifestAndSidecarInputOverrides {
    /// Optional replacement [`DeploymentHashCardProduct`].
    pub hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement `Option<ReleaseCompatibilitySetProduct>`.
    pub release_compatibility_set: Option<Option<ReleaseCompatibilitySetProduct>>,
    /// Optional replacement [`CompatibilityStatementProduct`].
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`ParameterSetProduct`].
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement [`PieceGeometryProduct`].
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement `Option<GroupIndexProduct>`.
    pub target_group_index: Option<Option<GroupIndexProduct>>,
    /// Optional replacement `expected_sidecar_root` [`MerkleRootProduct`].
    pub expected_sidecar_root: Option<MerkleRootProduct>,
    /// Optional replacement [`SidecarLocatorSetKind`].
    pub locator_set_kind: Option<SidecarLocatorSetKind>,
    /// Optional replacement [`SwarmCodecKind`].
    pub swarm_codec_kind: Option<SwarmCodecKind>,
    /// Optional replacement per-live-set sidecar locators.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement [`SidecarVerificationCarrierInput`].
    pub verification_carrier: Option<SidecarVerificationCarrierInput>,
}

/// Builds a valid [`ValidateManifestAndSidecarInput`] aligned across all pre-decapsulation validation slots.
#[must_use]
pub fn build_validate_manifest_and_sidecar_input(
    overrides: ValidateManifestAndSidecarInputOverrides,
) -> ValidateManifestAndSidecarInput {
    ValidateManifestAndSidecarInput {
        hash_card: overrides.hash_card.unwrap_or_else(|| {
            build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: None,
            })
        }),
        release_compatibility_set: overrides.release_compatibility_set.unwrap_or_else(|| {
            Some(build_release_compatibility_set_product(
                ReleaseCompatibilitySetConstructorParamsOverrides {
                    form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                    view: None,
                },
            ))
        }),
        compatibility_statement: overrides.compatibility_statement.unwrap_or_else(|| {
            build_compatibility_statement_product(
                CompatibilityStatementConstructorParamsOverrides {
                    form_descriptor: Some(
                        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    ),
                    view: None,
                },
            )
        }),
        deployment_id: overrides
            .deployment_id
            .unwrap_or_else(|| build_deployment_id(Default::default())),
        parameter_set: overrides.parameter_set.unwrap_or_else(|| {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        piece_geometry: overrides.piece_geometry.unwrap_or_else(|| {
            build_piece_geometry_product(PieceGeometryProductOverrides {
                form: Some(PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::SixtyFour,
                }),
                view: None,
            })
        }),
        target_group_index: overrides.target_group_index.unwrap_or(None),
        expected_sidecar_root: overrides.expected_sidecar_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        locator_set_kind: overrides
            .locator_set_kind
            .unwrap_or(SidecarLocatorSetKind::MerkleStreamNativeOnly),
        swarm_codec_kind: overrides.swarm_codec_kind.unwrap_or(SwarmCodecKind::EvmAbi),
        sidecar_locators: overrides.sidecar_locators.unwrap_or_else(|| {
            vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )]
        }),
        verification_carrier: overrides.verification_carrier.unwrap_or_else(|| {
            SidecarVerificationCarrierInput::FullBundle(build_header_sidecar_bundle(
                Default::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_validate_manifest_and_sidecar_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidateManifestAndSidecarPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`ValidateManifestAndSidecarInput`].
    pub input: Option<ValidateManifestAndSidecarInput>,
}

/// Builds a valid [`ValidateManifestAndSidecarPayload`] with execution-scoped idempotency key defaults.
#[must_use]
pub fn build_validate_manifest_and_sidecar_payload(
    overrides: ValidateManifestAndSidecarPayloadOverrides,
) -> ValidateManifestAndSidecarPayload {
    ValidateManifestAndSidecarPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(default_stage_idempotency_key),
        input: overrides
            .input
            .unwrap_or_else(|| build_validate_manifest_and_sidecar_input(Default::default())),
    }
}

/// Optional field overrides for [`build_validate_manifest_and_sidecar_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidateManifestAndSidecarOutputOverrides {
    /// Optional replacement [`ValidatedSidecarGateProduct`].
    pub validated_gate: Option<ValidatedSidecarGateProduct>,
}

/// Builds a valid [`ValidateManifestAndSidecarOutput`] carrying a default validated [`ValidatedSidecarGateProduct`].
#[must_use]
pub fn build_validate_manifest_and_sidecar_output(
    overrides: ValidateManifestAndSidecarOutputOverrides,
) -> ValidateManifestAndSidecarOutput {
    ValidateManifestAndSidecarOutput {
        validated_gate: overrides
            .validated_gate
            .unwrap_or_else(|| build_validated_sidecar_gate_product(Default::default())),
    }
}
