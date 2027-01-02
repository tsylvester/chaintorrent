//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for foreground ingest and deployment bootstrap input slot forms in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::MIN_C12_MP_TRAPDOOR_T0_BYTES;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};

use super::interface::{
    ContentByteLimitPolicy, DeploymentBootstrapInputForm,
    DeploymentBootstrapInputFormConstructorParams, FirstFinderBootstrapOrigin,
    FirstFinderRandomnessPolicy, ForegroundIngestInputForm,
    ForegroundIngestInputFormConstructorParams, MAX_FIRST_FINDER_FRAME_BYTES,
    MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES, OpaqueContentMediaType,
    OpaqueContentMediaTypeConstructorParams,
};

const DEFAULT_ENTROPY_DRAW_BYTES: usize = 32;
const DEFAULT_CIPHER_STATE_BYTES: usize = 48;
const DEFAULT_OPAQUE_MEDIA_TYPE: &str = "application/octet-stream";

/// Optional field overrides for [`build_opaque_content_media_type_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct OpaqueContentMediaTypeConstructorParamsOverrides {
    /// Optional replacement opaque RFC 6838 `media_type` descriptor string.
    pub media_type: Option<String>,
}

/// Optional field overrides for [`build_opaque_content_media_type`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct OpaqueContentMediaTypeOverrides {
    /// Optional replacement opaque RFC 6838 `media_type` descriptor string.
    pub media_type: Option<String>,
}

/// Builds valid [`OpaqueContentMediaTypeConstructorParams`].
#[must_use]
pub fn build_opaque_content_media_type_constructor_params(
    overrides: OpaqueContentMediaTypeConstructorParamsOverrides,
) -> OpaqueContentMediaTypeConstructorParams {
    OpaqueContentMediaTypeConstructorParams {
        media_type: overrides
            .media_type
            .unwrap_or_else(|| DEFAULT_OPAQUE_MEDIA_TYPE.to_owned()),
    }
}

/// Builds a real validated [`OpaqueContentMediaType`] via [`OpaqueContentMediaType::try_new`].
#[must_use]
pub fn build_opaque_content_media_type(
    overrides: OpaqueContentMediaTypeOverrides,
) -> OpaqueContentMediaType {
    OpaqueContentMediaType::try_new(build_opaque_content_media_type_constructor_params(
        OpaqueContentMediaTypeConstructorParamsOverrides {
            media_type: overrides.media_type,
        },
    ))
    .expect("built OpaqueContentMediaTypeConstructorParams satisfy RFC 6838 syntax invariants")
}

/// Optional field overrides for [`build_foreground_ingest_input_form_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ForegroundIngestInputFormConstructorParamsOverrides {
    /// Optional replacement plaintext root form descriptor.
    pub plaintext_root_form: Option<MerkleRootForm>,
    /// Optional replacement upstream attestation presence classification.
    pub upstream_attestation_presence: Option<UpstreamAttestationPresence>,
    /// Optional replacement optional attestation signature scheme.
    pub attestation_scheme: Option<Option<SignatureSchemeId>>,
    /// Optional replacement adapter logical `u64` Content Object byte-limit policy.
    pub content_byte_limit_policy: Option<ContentByteLimitPolicy>,
    /// Optional replacement streaming verified-slice byte ceiling (`<= 1 MiB`).
    pub max_verified_slice_bytes: Option<usize>,
    /// Optional replacement wire/IPC frame byte ceiling (`<= 2 MiB`).
    pub max_frame_bytes: Option<usize>,
}

/// Optional field overrides for [`build_foreground_ingest_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ForegroundIngestInputFormOverrides {
    /// Optional replacement plaintext root form descriptor.
    pub plaintext_root_form: Option<MerkleRootForm>,
    /// Optional replacement upstream attestation presence classification.
    pub upstream_attestation_presence: Option<UpstreamAttestationPresence>,
    /// Optional replacement optional attestation signature scheme.
    pub attestation_scheme: Option<Option<SignatureSchemeId>>,
    /// Optional replacement adapter logical `u64` Content Object byte-limit policy.
    pub content_byte_limit_policy: Option<ContentByteLimitPolicy>,
    /// Optional replacement streaming verified-slice byte ceiling (`<= 1 MiB`).
    pub max_verified_slice_bytes: Option<usize>,
    /// Optional replacement wire/IPC frame byte ceiling (`<= 2 MiB`).
    pub max_frame_bytes: Option<usize>,
}

/// Builds valid [`ForegroundIngestInputFormConstructorParams`].
#[must_use]
pub fn build_foreground_ingest_input_form_constructor_params(
    overrides: ForegroundIngestInputFormConstructorParamsOverrides,
) -> ForegroundIngestInputFormConstructorParams {
    ForegroundIngestInputFormConstructorParams {
        plaintext_root_form: overrides.plaintext_root_form.unwrap_or(
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        upstream_attestation_presence: overrides
            .upstream_attestation_presence
            .unwrap_or(UpstreamAttestationPresence::SignedSourceStatement),
        attestation_scheme: overrides
            .attestation_scheme
            .unwrap_or(Some(SignatureSchemeId::EcdsaP256)),
        content_byte_limit_policy: overrides
            .content_byte_limit_policy
            .unwrap_or(ContentByteLimitPolicy::Unbounded),
        max_verified_slice_bytes: overrides
            .max_verified_slice_bytes
            .unwrap_or(MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES),
        max_frame_bytes: overrides
            .max_frame_bytes
            .unwrap_or(MAX_FIRST_FINDER_FRAME_BYTES),
    }
}

/// Builds a real validated [`ForegroundIngestInputForm`] via [`ForegroundIngestInputForm::try_new`].
#[must_use]
pub fn build_foreground_ingest_input_form(
    overrides: ForegroundIngestInputFormOverrides,
) -> ForegroundIngestInputForm {
    ForegroundIngestInputForm::try_new(build_foreground_ingest_input_form_constructor_params(
        ForegroundIngestInputFormConstructorParamsOverrides {
            plaintext_root_form: overrides.plaintext_root_form,
            upstream_attestation_presence: overrides.upstream_attestation_presence,
            attestation_scheme: overrides.attestation_scheme,
            content_byte_limit_policy: overrides.content_byte_limit_policy,
            max_verified_slice_bytes: overrides.max_verified_slice_bytes,
            max_frame_bytes: overrides.max_frame_bytes,
        },
    ))
    .expect("built ForegroundIngestInputFormConstructorParams satisfy all ingest form invariants")
}

/// Optional field overrides for [`build_deployment_bootstrap_input_form_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeploymentBootstrapInputFormConstructorParamsOverrides {
    /// Optional replacement bootstrap origin.
    pub origin: Option<FirstFinderBootstrapOrigin>,
    /// Optional replacement compatibility statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement deployment identifier form descriptor.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement single-use deployment identifier form descriptor.
    pub deployment_id_single_use_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement piece-geometry form descriptor.
    pub piece_geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement group-index form descriptor.
    pub group_index_form: Option<GroupIndexForm>,
    /// Optional replacement ciphertext Merkle root form descriptor.
    pub ciphertext_root_form: Option<MerkleRootForm>,
    /// Optional replacement sidecar Merkle root form descriptor.
    pub sidecar_root_form: Option<MerkleRootForm>,
    /// Optional replacement randomness policy.
    pub randomness_policy: Option<FirstFinderRandomnessPolicy>,
    /// Optional replacement piece-group key form descriptor.
    pub piece_group_key_form: Option<PieceGroupKeyFormDescriptor>,
    /// Optional replacement entropy draw secret descriptor.
    pub entropy_draw_secret_form: Option<SecretFormDescriptor>,
    /// Optional replacement piece-group key secret descriptor.
    pub piece_group_key_secret_form: Option<SecretFormDescriptor>,
    /// Optional replacement cipher state secret descriptor.
    pub cipher_state_secret_form: Option<SecretFormDescriptor>,
    /// Optional replacement optional trapdoor intermediate secret descriptor.
    pub trapdoor_intermediate_secret_form: Option<Option<SecretFormDescriptor>>,
}

/// Optional field overrides for [`build_deployment_bootstrap_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeploymentBootstrapInputFormOverrides {
    /// Optional replacement bootstrap origin.
    pub origin: Option<FirstFinderBootstrapOrigin>,
    /// Optional replacement compatibility statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement deployment identifier form descriptor.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement single-use deployment identifier form descriptor.
    pub deployment_id_single_use_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement piece-geometry form descriptor.
    pub piece_geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement group-index form descriptor.
    pub group_index_form: Option<GroupIndexForm>,
    /// Optional replacement ciphertext Merkle root form descriptor.
    pub ciphertext_root_form: Option<MerkleRootForm>,
    /// Optional replacement sidecar Merkle root form descriptor.
    pub sidecar_root_form: Option<MerkleRootForm>,
    /// Optional replacement randomness policy.
    pub randomness_policy: Option<FirstFinderRandomnessPolicy>,
    /// Optional replacement piece-group key form descriptor.
    pub piece_group_key_form: Option<PieceGroupKeyFormDescriptor>,
    /// Optional replacement entropy draw secret descriptor.
    pub entropy_draw_secret_form: Option<SecretFormDescriptor>,
    /// Optional replacement piece-group key secret descriptor.
    pub piece_group_key_secret_form: Option<SecretFormDescriptor>,
    /// Optional replacement cipher state secret descriptor.
    pub cipher_state_secret_form: Option<SecretFormDescriptor>,
    /// Optional replacement optional trapdoor intermediate secret descriptor.
    pub trapdoor_intermediate_secret_form: Option<Option<SecretFormDescriptor>>,
}

/// Builds valid [`DeploymentBootstrapInputFormConstructorParams`].
#[must_use]
pub fn build_deployment_bootstrap_input_form_constructor_params(
    overrides: DeploymentBootstrapInputFormConstructorParamsOverrides,
) -> DeploymentBootstrapInputFormConstructorParams {
    let deployment_id_form = overrides
        .deployment_id_form
        .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64);
    DeploymentBootstrapInputFormConstructorParams {
        origin: overrides
            .origin
            .unwrap_or(FirstFinderBootstrapOrigin::DirectOnMiss),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        deployment_id_form,
        deployment_id_single_use_form: overrides
            .deployment_id_single_use_form
            .unwrap_or_else(|| deployment_id_form.single_use_form_descriptor()),
        piece_geometry_form: overrides
            .piece_geometry_form
            .unwrap_or(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
        group_index_form: overrides.group_index_form.unwrap_or(GroupIndexForm::EvmAbi),
        ciphertext_root_form: overrides.ciphertext_root_form.unwrap_or(
            MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        sidecar_root_form: overrides
            .sidecar_root_form
            .unwrap_or(MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
        randomness_policy: overrides
            .randomness_policy
            .unwrap_or(FirstFinderRandomnessPolicy::CsprngOnly),
        piece_group_key_form: overrides
            .piece_group_key_form
            .unwrap_or(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
        entropy_draw_secret_form: overrides.entropy_draw_secret_form.unwrap_or(
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: DEFAULT_ENTROPY_DRAW_BYTES,
            },
        ),
        piece_group_key_secret_form: overrides.piece_group_key_secret_form.unwrap_or(
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
            },
        ),
        cipher_state_secret_form: overrides.cipher_state_secret_form.unwrap_or(
            SecretFormDescriptor::CipherState {
                declared_byte_length: DEFAULT_CIPHER_STATE_BYTES,
            },
        ),
        trapdoor_intermediate_secret_form: overrides.trapdoor_intermediate_secret_form.unwrap_or(
            Some(SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
            }),
        ),
    }
}

/// Builds a real validated [`DeploymentBootstrapInputForm`] via [`DeploymentBootstrapInputForm::try_new`].
#[must_use]
pub fn build_deployment_bootstrap_input_form(
    overrides: DeploymentBootstrapInputFormOverrides,
) -> DeploymentBootstrapInputForm {
    DeploymentBootstrapInputForm::try_new(build_deployment_bootstrap_input_form_constructor_params(
        DeploymentBootstrapInputFormConstructorParamsOverrides {
            origin: overrides.origin,
            compatibility_statement_form: overrides.compatibility_statement_form,
            deployment_id_form: overrides.deployment_id_form,
            deployment_id_single_use_form: overrides.deployment_id_single_use_form,
            piece_geometry_form: overrides.piece_geometry_form,
            group_index_form: overrides.group_index_form,
            ciphertext_root_form: overrides.ciphertext_root_form,
            sidecar_root_form: overrides.sidecar_root_form,
            randomness_policy: overrides.randomness_policy,
            piece_group_key_form: overrides.piece_group_key_form,
            entropy_draw_secret_form: overrides.entropy_draw_secret_form,
            piece_group_key_secret_form: overrides.piece_group_key_secret_form,
            cipher_state_secret_form: overrides.cipher_state_secret_form,
            trapdoor_intermediate_secret_form: overrides.trapdoor_intermediate_secret_form,
        },
    ))
    .expect("built DeploymentBootstrapInputFormConstructorParams satisfy all bootstrap invariants")
}
