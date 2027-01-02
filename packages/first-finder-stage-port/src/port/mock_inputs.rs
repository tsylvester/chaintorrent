//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`ForegroundIngestInput`] and [`DeploymentBootstrapInput`] and their constructor params and parts in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SingleUsePieceGroupKeyProduct,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    HashCardUpstreamAttestationView, ReleaseCompatibilitySetConstructorParamsOverrides,
    ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetProduct,
    SignedUpstreamAttestationViewOverrides, build_compatibility_statement_product,
    build_release_compatibility_set_product, build_signed_upstream_attestation_view,
};
use protocol_products::credential_forms::MIN_C12_MP_TRAPDOOR_T0_BYTES;
use protocol_products::deployment_identity::{
    SingleUseDeploymentId, SingleUseDeploymentIdConstructorParamsOverrides,
    build_single_use_deployment_id,
};
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParamsOverrides, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, build_merkle_outboard_product,
    build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, GroupIndexProduct, GroupIndexProductOverrides,
    PieceGeometryForm, PieceGeometryProduct, PieceGeometryProductOverrides,
    build_group_index_product, build_piece_geometry_product,
};

use crate::declaration::{
    FirstFinderBootstrapOrigin, FirstFinderRandomnessPolicy, OpaqueContentMediaType,
};
use crate::error::{
    NonEmptyRecoveredPieceGroupKeys, NonEmptyRecoveredPieceGroupKeysOverrides,
    build_non_empty_recovered_piece_group_keys,
};

use super::interface::{
    DeploymentBootstrapInput, DeploymentBootstrapInputConstructorParams,
    DeploymentBootstrapInputParts, ForegroundIngestInput, ForegroundIngestInputConstructorParams,
};

pub(super) const DEFAULT_UPSTREAM_PACKAGE_KEY: &str = "@chaintorrent/sample-pkg@1.0.0";
pub(super) const DEFAULT_CONTENT_OBJECT_BYTES: u64 = 65_536;
const DEFAULT_ENTROPY_DRAW_BYTES: usize = 32;
const DEFAULT_CIPHER_STATE_BYTES: usize = 48;

pub(super) fn build_default_plaintext_root() -> MerkleRootProduct {
    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        ..MerkleRootProductConstructorParamsOverrides::default()
    })
}

pub(super) fn build_default_ciphertext_root() -> MerkleRootProduct {
    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        ..MerkleRootProductConstructorParamsOverrides::default()
    })
}

pub(super) fn build_default_sidecar_root() -> MerkleRootProduct {
    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        ..MerkleRootProductConstructorParamsOverrides::default()
    })
}

pub(super) fn build_default_payload_cipher_iv() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
            declared_byte_length: AES_CTR_64_IV_BYTES,
        }),
        material: Some(SingleUseMaterial::Public(vec![
            0x29_u8;
            AES_CTR_64_IV_BYTES
        ])),
    })
}

fn build_default_transient_secret(
    form_descriptor: SecretFormDescriptor,
    fill_byte: u8,
) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        secret_bytes: Some(vec![fill_byte; form_descriptor.declared_byte_length()]),
    })
}

/// Optional field overrides for [`build_foreground_ingest_input_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForegroundIngestInputConstructorParamsOverrides {
    /// Optional replacement opaque upstream package alias key.
    pub upstream_package_key: Option<String>,
    /// Optional replacement universal plaintext Merkle root product.
    pub plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement optional plaintext Merkle outboard product.
    pub plaintext_outboard: Option<Option<MerkleOutboardProduct>>,
    /// Optional replacement upstream attestation view.
    pub upstream_attestation: Option<HashCardUpstreamAttestationView>,
    /// Optional replacement logical `u64` Content Object byte length (`0`-byte valid).
    pub content_object_byte_length: Option<u64>,
    /// Optional replacement optional bounded opaque RFC 6838 `media_type` descriptor.
    pub media_type: Option<Option<OpaqueContentMediaType>>,
}

/// Optional field overrides for [`build_foreground_ingest_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForegroundIngestInputOverrides {
    /// Optional replacement opaque upstream package alias key.
    pub upstream_package_key: Option<String>,
    /// Optional replacement universal plaintext Merkle root product.
    pub plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement optional plaintext Merkle outboard product.
    pub plaintext_outboard: Option<Option<MerkleOutboardProduct>>,
    /// Optional replacement upstream attestation view.
    pub upstream_attestation: Option<HashCardUpstreamAttestationView>,
    /// Optional replacement logical `u64` Content Object byte length (`0`-byte valid).
    pub content_object_byte_length: Option<u64>,
    /// Optional replacement optional bounded opaque RFC 6838 `media_type` descriptor.
    pub media_type: Option<Option<OpaqueContentMediaType>>,
}

/// Builds valid [`ForegroundIngestInputConstructorParams`].
#[must_use]
pub fn build_foreground_ingest_input_constructor_params(
    overrides: ForegroundIngestInputConstructorParamsOverrides,
) -> ForegroundIngestInputConstructorParams {
    ForegroundIngestInputConstructorParams {
        upstream_package_key: overrides
            .upstream_package_key
            .unwrap_or_else(|| DEFAULT_UPSTREAM_PACKAGE_KEY.to_owned()),
        plaintext_root: overrides
            .plaintext_root
            .unwrap_or_else(build_default_plaintext_root),
        plaintext_outboard: overrides.plaintext_outboard.unwrap_or_else(|| {
            Some(build_merkle_outboard_product(
                MerkleOutboardProductConstructorParamsOverrides {
                    form: Some(MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    ..MerkleOutboardProductConstructorParamsOverrides::default()
                },
            ))
        }),
        upstream_attestation: overrides.upstream_attestation.unwrap_or_else(|| {
            HashCardUpstreamAttestationView::SignedSourceStatement(
                build_signed_upstream_attestation_view(SignedUpstreamAttestationViewOverrides {
                    attestation_scheme: Some(SignatureSchemeId::EcdsaP256),
                    ..SignedUpstreamAttestationViewOverrides::default()
                }),
            )
        }),
        content_object_byte_length: overrides
            .content_object_byte_length
            .unwrap_or(DEFAULT_CONTENT_OBJECT_BYTES),
        media_type: overrides.media_type.unwrap_or(None),
    }
}

/// Builds a real validated [`ForegroundIngestInput`] via [`ForegroundIngestInput::try_new`].
#[must_use]
pub fn build_foreground_ingest_input(
    overrides: ForegroundIngestInputOverrides,
) -> ForegroundIngestInput {
    ForegroundIngestInput::try_new(build_foreground_ingest_input_constructor_params(
        ForegroundIngestInputConstructorParamsOverrides {
            upstream_package_key: overrides.upstream_package_key,
            plaintext_root: overrides.plaintext_root,
            plaintext_outboard: overrides.plaintext_outboard,
            upstream_attestation: overrides.upstream_attestation,
            content_object_byte_length: overrides.content_object_byte_length,
            media_type: overrides.media_type,
        },
    ))
    .expect("built ForegroundIngestInputConstructorParams satisfy all foreground ingest invariants")
}

/// Optional field overrides for [`build_deployment_bootstrap_input_constructor_params`].
#[derive(Default, PartialEq, Eq)]
pub struct DeploymentBootstrapInputConstructorParamsOverrides {
    /// Optional replacement bootstrap origin.
    pub origin: Option<FirstFinderBootstrapOrigin>,
    /// Optional replacement compatibility statement product.
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement release compatibility set product.
    pub admitted_release_set: Option<ReleaseCompatibilitySetProduct>,
    /// Optional replacement move-only single-use deployment ID allocation.
    pub deployment_id_allocation: Option<SingleUseDeploymentId>,
    /// Optional replacement move-only single-use payload cipher IV wrapper.
    pub payload_cipher_iv: Option<SingleUseWrapper>,
    /// Optional replacement piece-geometry product.
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement group-index products.
    pub group_indices: Option<Vec<GroupIndexProduct>>,
    /// Optional replacement ciphertext Merkle root product.
    pub ciphertext_root: Option<MerkleRootProduct>,
    /// Optional replacement sidecar Merkle root product.
    pub sidecar_root: Option<MerkleRootProduct>,
    /// Optional replacement randomness policy.
    pub randomness_policy: Option<FirstFinderRandomnessPolicy>,
    /// Optional replacement memory-only entropy draw secret.
    pub entropy_draw: Option<SecretWrapper>,
    /// Optional replacement memory-only cipher state secret.
    pub cipher_state: Option<SecretWrapper>,
    /// Optional replacement optional memory-only trapdoor intermediate secret.
    pub trapdoor_intermediate: Option<Option<SecretWrapper>>,
    /// Optional replacement move-only piece-group keys.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
    /// Optional replacement dependency-closure asset roots.
    pub dependency_closure_asset_roots: Option<Vec<MerkleRootProduct>>,
}

/// Optional field overrides for [`build_deployment_bootstrap_input`].
#[derive(Default, PartialEq, Eq)]
pub struct DeploymentBootstrapInputOverrides {
    /// Optional replacement bootstrap origin.
    pub origin: Option<FirstFinderBootstrapOrigin>,
    /// Optional replacement compatibility statement product.
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement release compatibility set product.
    pub admitted_release_set: Option<ReleaseCompatibilitySetProduct>,
    /// Optional replacement move-only single-use deployment ID allocation.
    pub deployment_id_allocation: Option<SingleUseDeploymentId>,
    /// Optional replacement move-only single-use payload cipher IV wrapper.
    pub payload_cipher_iv: Option<SingleUseWrapper>,
    /// Optional replacement piece-geometry product.
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement group-index products.
    pub group_indices: Option<Vec<GroupIndexProduct>>,
    /// Optional replacement ciphertext Merkle root product.
    pub ciphertext_root: Option<MerkleRootProduct>,
    /// Optional replacement sidecar Merkle root product.
    pub sidecar_root: Option<MerkleRootProduct>,
    /// Optional replacement randomness policy.
    pub randomness_policy: Option<FirstFinderRandomnessPolicy>,
    /// Optional replacement memory-only entropy draw secret.
    pub entropy_draw: Option<SecretWrapper>,
    /// Optional replacement memory-only cipher state secret.
    pub cipher_state: Option<SecretWrapper>,
    /// Optional replacement optional memory-only trapdoor intermediate secret.
    pub trapdoor_intermediate: Option<Option<SecretWrapper>>,
    /// Optional replacement move-only piece-group keys.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
    /// Optional replacement dependency-closure asset roots.
    pub dependency_closure_asset_roots: Option<Vec<MerkleRootProduct>>,
}

/// Optional field overrides for [`build_deployment_bootstrap_input_parts`].
#[derive(Default, PartialEq, Eq)]
pub struct DeploymentBootstrapInputPartsOverrides {
    /// Optional replacement bootstrap origin.
    pub origin: Option<FirstFinderBootstrapOrigin>,
    /// Optional replacement compatibility statement product.
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement release compatibility set product.
    pub admitted_release_set: Option<ReleaseCompatibilitySetProduct>,
    /// Optional replacement move-only single-use deployment ID allocation.
    pub deployment_id_allocation: Option<SingleUseDeploymentId>,
    /// Optional replacement move-only single-use payload cipher IV wrapper.
    pub payload_cipher_iv: Option<SingleUseWrapper>,
    /// Optional replacement piece-geometry product.
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement group-index products.
    pub group_indices: Option<Vec<GroupIndexProduct>>,
    /// Optional replacement ciphertext Merkle root product.
    pub ciphertext_root: Option<MerkleRootProduct>,
    /// Optional replacement sidecar Merkle root product.
    pub sidecar_root: Option<MerkleRootProduct>,
    /// Optional replacement randomness policy.
    pub randomness_policy: Option<FirstFinderRandomnessPolicy>,
    /// Optional replacement memory-only entropy draw secret.
    pub entropy_draw: Option<SecretWrapper>,
    /// Optional replacement memory-only cipher state secret.
    pub cipher_state: Option<SecretWrapper>,
    /// Optional replacement optional memory-only trapdoor intermediate secret.
    pub trapdoor_intermediate: Option<Option<SecretWrapper>>,
    /// Optional replacement validated non-empty move-only piece-group keys.
    pub piece_group_keys: Option<NonEmptyRecoveredPieceGroupKeys>,
    /// Optional replacement dependency-closure asset roots.
    pub dependency_closure_asset_roots: Option<Vec<MerkleRootProduct>>,
}

/// Builds valid [`DeploymentBootstrapInputConstructorParams`].
#[must_use]
pub fn build_deployment_bootstrap_input_constructor_params(
    overrides: DeploymentBootstrapInputConstructorParamsOverrides,
) -> DeploymentBootstrapInputConstructorParams {
    let origin = overrides
        .origin
        .unwrap_or(FirstFinderBootstrapOrigin::DirectOnMiss);
    let dependency_closure_asset_roots =
        overrides
            .dependency_closure_asset_roots
            .unwrap_or_else(|| match origin {
                FirstFinderBootstrapOrigin::DirectOnMiss => Vec::new(),
                FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure => {
                    vec![build_default_plaintext_root()]
                }
            });
    DeploymentBootstrapInputConstructorParams {
        origin,
        compatibility_statement: overrides.compatibility_statement.unwrap_or_else(|| {
            build_compatibility_statement_product(
                CompatibilityStatementConstructorParamsOverrides {
                    form_descriptor: Some(
                        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    ),
                    ..CompatibilityStatementConstructorParamsOverrides::default()
                },
            )
        }),
        admitted_release_set: overrides.admitted_release_set.unwrap_or_else(|| {
            build_release_compatibility_set_product(
                ReleaseCompatibilitySetConstructorParamsOverrides {
                    form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                    ..ReleaseCompatibilitySetConstructorParamsOverrides::default()
                },
            )
        }),
        deployment_id_allocation: overrides.deployment_id_allocation.unwrap_or_else(|| {
            build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            )
        }),
        payload_cipher_iv: overrides
            .payload_cipher_iv
            .unwrap_or_else(build_default_payload_cipher_iv),
        piece_geometry: overrides.piece_geometry.unwrap_or_else(|| {
            build_piece_geometry_product(PieceGeometryProductOverrides {
                form: Some(PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::SixtyFour,
                }),
                ..PieceGeometryProductOverrides::default()
            })
        }),
        group_indices: overrides.group_indices.unwrap_or_else(|| {
            vec![build_group_index_product(GroupIndexProductOverrides {
                form: Some(GroupIndexForm::EvmAbi),
                ..GroupIndexProductOverrides::default()
            })]
        }),
        ciphertext_root: overrides
            .ciphertext_root
            .unwrap_or_else(build_default_ciphertext_root),
        sidecar_root: overrides
            .sidecar_root
            .unwrap_or_else(build_default_sidecar_root),
        randomness_policy: overrides
            .randomness_policy
            .unwrap_or(FirstFinderRandomnessPolicy::CsprngOnly),
        entropy_draw: overrides.entropy_draw.unwrap_or_else(|| {
            build_default_transient_secret(
                SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: DEFAULT_ENTROPY_DRAW_BYTES,
                },
                0x31,
            )
        }),
        cipher_state: overrides.cipher_state.unwrap_or_else(|| {
            build_default_transient_secret(
                SecretFormDescriptor::CipherState {
                    declared_byte_length: DEFAULT_CIPHER_STATE_BYTES,
                },
                0x32,
            )
        }),
        trapdoor_intermediate: overrides.trapdoor_intermediate.unwrap_or_else(|| {
            Some(build_default_transient_secret(
                SecretFormDescriptor::TrapdoorSetupIntermediate {
                    declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
                },
                0x33,
            ))
        }),
        piece_group_keys: overrides.piece_group_keys.unwrap_or_else(|| {
            vec![build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                    ..SingleUsePieceGroupKeyProductConstructorParamsOverrides::default()
                },
            )]
        }),
        dependency_closure_asset_roots,
    }
}

/// Builds a real validated [`DeploymentBootstrapInput`] via [`DeploymentBootstrapInput::try_new`].
#[must_use]
pub fn build_deployment_bootstrap_input(
    overrides: DeploymentBootstrapInputOverrides,
) -> DeploymentBootstrapInput {
    DeploymentBootstrapInput::try_new(build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            origin: overrides.origin,
            compatibility_statement: overrides.compatibility_statement,
            admitted_release_set: overrides.admitted_release_set,
            deployment_id_allocation: overrides.deployment_id_allocation,
            payload_cipher_iv: overrides.payload_cipher_iv,
            piece_geometry: overrides.piece_geometry,
            group_indices: overrides.group_indices,
            ciphertext_root: overrides.ciphertext_root,
            sidecar_root: overrides.sidecar_root,
            randomness_policy: overrides.randomness_policy,
            entropy_draw: overrides.entropy_draw,
            cipher_state: overrides.cipher_state,
            trapdoor_intermediate: overrides.trapdoor_intermediate,
            piece_group_keys: overrides.piece_group_keys,
            dependency_closure_asset_roots: overrides.dependency_closure_asset_roots,
        },
    ))
    .expect("built DeploymentBootstrapInputConstructorParams satisfy all deployment bootstrap invariants")
}

/// Builds valid [`DeploymentBootstrapInputParts`].
#[must_use]
pub fn build_deployment_bootstrap_input_parts(
    overrides: DeploymentBootstrapInputPartsOverrides,
) -> DeploymentBootstrapInputParts {
    let base = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            origin: overrides.origin,
            compatibility_statement: overrides.compatibility_statement,
            admitted_release_set: overrides.admitted_release_set,
            deployment_id_allocation: overrides.deployment_id_allocation,
            payload_cipher_iv: overrides.payload_cipher_iv,
            piece_geometry: overrides.piece_geometry,
            group_indices: overrides.group_indices,
            ciphertext_root: overrides.ciphertext_root,
            sidecar_root: overrides.sidecar_root,
            randomness_policy: overrides.randomness_policy,
            entropy_draw: overrides.entropy_draw,
            cipher_state: overrides.cipher_state,
            trapdoor_intermediate: overrides.trapdoor_intermediate,
            piece_group_keys: None,
            dependency_closure_asset_roots: overrides.dependency_closure_asset_roots,
        },
    );
    DeploymentBootstrapInputParts {
        origin: base.origin,
        compatibility_statement: base.compatibility_statement,
        admitted_release_set: base.admitted_release_set,
        deployment_id_allocation: base.deployment_id_allocation,
        payload_cipher_iv: base.payload_cipher_iv,
        piece_geometry: base.piece_geometry,
        group_indices: base.group_indices,
        ciphertext_root: base.ciphertext_root,
        sidecar_root: base.sidecar_root,
        randomness_policy: base.randomness_policy,
        entropy_draw: base.entropy_draw,
        cipher_state: base.cipher_state,
        trapdoor_intermediate: base.trapdoor_intermediate,
        piece_group_keys: overrides.piece_group_keys.unwrap_or_else(|| {
            build_non_empty_recovered_piece_group_keys(NonEmptyRecoveredPieceGroupKeysOverrides {
                piece_group_keys: Some(base.piece_group_keys),
            })
        }),
        dependency_closure_asset_roots: base.dependency_closure_asset_roots,
    }
}
