//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for [`super`] boundary parameter, derivation-context, stage-input, and call-payload structs.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProduct, CapsuleProductConstructorParamsOverrides,
    SidecarWrapSuiteIdentifier, build_capsule_product,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndexProduct, GroupIndexProductOverrides, build_group_index_product,
};

use crate::declaration::{
    KDF_OUTPUT_512_BYTES, KdfPlanParams, KdfPlanParamsConstructorParamsOverrides,
    build_kdf_plan_params,
};

use super::interface::{
    BoundedPublicTranscriptContext, DeploymentPieceGroupContext, DualKemCapsuleTranscriptContext,
    KdfContextInput, KdfInput, KdfInvocationEnvelope, KdfKeyInput, KdfPayload, KdfPortParams,
    PairwiseSessionTranscriptContext, SidecarParameterSetGroupContext,
};

const DEFAULT_BOUNDED_PUBLIC_TRANSCRIPT: &[u8] = b"chaintorrent-kdf-bounded-public-transcript-v1";
const DEFAULT_PAIRWISE_SESSION_TRANSCRIPT: &[u8] =
    b"chaintorrent-kdf-pairwise-session-transcript-v1";

/// Optional field overrides for [`build_kdf_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfPortParamsOverrides {
    /// Optional replacement [`KdfPlanParams`].
    pub plan_params: Option<KdfPlanParams>,
}

/// Builds a valid [`KdfPortParams`] instance delegating default plan parameters to [`build_kdf_plan_params`].
#[must_use]
pub fn build_kdf_port_params(overrides: KdfPortParamsOverrides) -> KdfPortParams {
    KdfPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_bounded_public_transcript_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedPublicTranscriptContextOverrides {
    /// Optional replacement public derivation-context byte vector.
    pub transcript_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`BoundedPublicTranscriptContext`] within `0..=MAX_KDF_CONTEXT_BYTES`.
#[must_use]
pub fn build_bounded_public_transcript_context(
    overrides: BoundedPublicTranscriptContextOverrides,
) -> BoundedPublicTranscriptContext {
    BoundedPublicTranscriptContext {
        transcript_bytes: overrides
            .transcript_bytes
            .unwrap_or_else(|| DEFAULT_BOUNDED_PUBLIC_TRANSCRIPT.to_vec()),
    }
}

/// Optional field overrides for [`build_pairwise_session_transcript_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseSessionTranscriptContextOverrides {
    /// Optional replacement non-empty pairwise session transcript byte vector.
    pub transcript_bytes: Option<Vec<u8>>,
}

/// Builds a valid non-empty [`PairwiseSessionTranscriptContext`] within `1..=MAX_KDF_CONTEXT_BYTES`.
#[must_use]
pub fn build_pairwise_session_transcript_context(
    overrides: PairwiseSessionTranscriptContextOverrides,
) -> PairwiseSessionTranscriptContext {
    PairwiseSessionTranscriptContext {
        transcript_bytes: overrides
            .transcript_bytes
            .unwrap_or_else(|| DEFAULT_PAIRWISE_SESSION_TRANSCRIPT.to_vec()),
    }
}

/// Optional field overrides for [`build_deployment_piece_group_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeploymentPieceGroupContextOverrides {
    /// Optional replacement [`DeploymentId`] boundary product.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`GroupIndexProduct`] boundary product.
    pub group_index: Option<GroupIndexProduct>,
    /// Optional replacement [`CounterLayout`].
    pub counter_layout: Option<CounterLayout>,
}

/// Builds a valid [`DeploymentPieceGroupContext`] delegating product defaults to [`build_deployment_id`] and [`build_group_index_product`].
#[must_use]
pub fn build_deployment_piece_group_context(
    overrides: DeploymentPieceGroupContextOverrides,
) -> DeploymentPieceGroupContext {
    DeploymentPieceGroupContext {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index_product(GroupIndexProductOverrides::default())),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
    }
}

/// Optional field overrides for [`build_sidecar_parameter_set_group_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SidecarParameterSetGroupContextOverrides {
    /// Optional replacement [`DeploymentId`] boundary product.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`ParameterSetDigest`] boundary product.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`GroupIndexProduct`] boundary product.
    pub group_index: Option<GroupIndexProduct>,
    /// Optional replacement [`CounterLayout`].
    pub counter_layout: Option<CounterLayout>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`SidecarWrapSuiteIdentifier`].
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
}

/// Builds a valid [`SidecarParameterSetGroupContext`] with aligned credential-form and sidecar wrap-suite defaults.
#[must_use]
pub fn build_sidecar_parameter_set_group_context(
    overrides: SidecarParameterSetGroupContextOverrides,
) -> SidecarParameterSetGroupContext {
    let wrap_suite = overrides
        .wrap_suite
        .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1);
    let default_credential_form = match wrap_suite {
        SidecarWrapSuiteIdentifier::Kmac256OptionH1 => CredentialForm::C12MpCat5Asset,
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical => {
            CredentialForm::BonehBoyenBls12_381Asset
        }
    };
    SidecarParameterSetGroupContext {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index_product(GroupIndexProductOverrides::default())),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        credential_form: overrides.credential_form.unwrap_or(default_credential_form),
        wrap_suite,
    }
}

/// Optional field overrides for [`build_dual_kem_capsule_transcript_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DualKemCapsuleTranscriptContextOverrides {
    /// Optional replacement [`DeploymentId`] boundary product.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`ParameterSetDigest`] boundary product.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`GroupIndexProduct`] boundary product.
    pub group_index: Option<GroupIndexProduct>,
    /// Optional replacement [`CapsuleProduct`] boundary product.
    pub capsule: Option<CapsuleProduct>,
}

/// Builds a valid [`DualKemCapsuleTranscriptContext`] defaulting `capsule` to [`CapsuleFormDescriptor::AlternativeDDualEntitlement`].
#[must_use]
pub fn build_dual_kem_capsule_transcript_context(
    overrides: DualKemCapsuleTranscriptContextOverrides,
) -> DualKemCapsuleTranscriptContext {
    DualKemCapsuleTranscriptContext {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index_product(GroupIndexProductOverrides::default())),
        capsule: overrides.capsule.unwrap_or_else(|| {
            build_capsule_product(CapsuleProductConstructorParamsOverrides {
                form_descriptor: Some(CapsuleFormDescriptor::AlternativeDDualEntitlement),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_kdf_input`].
#[derive(Default)]
pub struct KdfInputOverrides {
    /// Optional replacement primary-key slot input.
    pub primary_key: Option<KdfKeyInput>,
    /// Optional replacement nullable secondary-key slot input.
    pub secondary_key: Option<Option<KdfKeyInput>>,
    /// Optional replacement derivation-context slot input.
    pub derivation_context: Option<KdfContextInput>,
}

/// Builds a valid [`KdfInput`] defaulting to single-key `512`-bit publisher derivation seed over a bounded public transcript.
#[must_use]
pub fn build_kdf_input(overrides: KdfInputOverrides) -> KdfInput {
    KdfInput {
        primary_key: overrides.primary_key.unwrap_or_else(|| {
            KdfKeyInput::MultiUseSecret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                        declared_byte_length: KDF_OUTPUT_512_BYTES,
                    }),
                    secret_bytes: None,
                },
            ))
        }),
        secondary_key: overrides.secondary_key.unwrap_or(None),
        derivation_context: overrides.derivation_context.unwrap_or_else(|| {
            KdfContextInput::BoundedPublicTranscript(build_bounded_public_transcript_context(
                BoundedPublicTranscriptContextOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_kdf_payload`].
#[derive(Default)]
pub struct KdfPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`] correlation key.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`KdfInvocationEnvelope`] invocation envelope.
    pub envelope: Option<KdfInvocationEnvelope>,
}

/// Builds a valid [`KdfPayload`] defaulting to a [`StageIdempotencyKey`] paired with [`KdfInvocationEnvelope::Fresh`].
#[must_use]
pub fn build_kdf_payload(overrides: KdfPayloadOverrides) -> KdfPayload {
    KdfPayload {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(KdfInputOverrides::default())))
        }),
    }
}
