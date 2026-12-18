//! Multi-sample seeded `proptest` form generators (`arb_kdf_key_input_for_form`, `arb_kdf_context_input_for_form`, `arb_kdf_output_for_form`, and `arb_accepted_kdf_invocation_for_declaration`) for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::capsule_and_key_forms::{
    CapsuleProductReceiptParams, arb_capsule_product_for_form,
    arb_encapsulated_key_product_for_form, arb_piece_group_key_product_for_form,
    arb_single_use_encapsulated_key_product_for_form,
    arb_single_use_piece_group_key_product_for_form,
};
use protocol_products::deployment_identity::{
    ParameterSetDigestConstructorParamsOverrides, arb_deployment_id, arb_parameter_set_digest,
    build_parameter_set_digest,
};
use protocol_products::piece_geometry::arb_group_index_product;

use crate::declaration::{
    KdfContextFormDescriptor, KdfDeclarationError, KdfKeyInputFormDescriptor, KdfKeyInputKind,
    KdfMemberDeclaration, KdfOutputFormDescriptor, MAX_KDF_CONTEXT_BYTES,
};
use crate::port::{
    BoundedPublicTranscriptContext, DeploymentPieceGroupContext, DualKemCapsuleTranscriptContext,
    KdfContextInput, KdfKeyInput, KdfOutput, PairwiseSessionTranscriptContext,
    SidecarParameterSetGroupContext,
};

use super::interface::{
    InternalByteVecStrategy, KdfContextInputStrategyReturn, KdfInvocationSampleStrategy,
    KdfKeyInputStrategyReturn, KdfOutputStrategyReturn,
};
use super::mock_proptest_profiles::build_accepted_strategies_for_declaration;

const INTERIOR_TRANSCRIPT_CAP: usize = 128;

pub(super) fn arb_non_zero_secret_bytes(exact_len: usize) -> InternalByteVecStrategy {
    let mut low = vec![0_u8; exact_len];
    if let Some(last) = low.last_mut() {
        *last = 1_u8;
    }
    let mut high = vec![0_u8; exact_len];
    if let Some(first) = high.first_mut() {
        *first = 0x80_u8;
    }
    let max_all = vec![u8::MAX; exact_len];
    let interior = (
        any::<u8>(),
        0_usize..exact_len.max(1_usize),
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), 1..=exact_len.clamp(1_usize, 32_usize)),
    )
        .prop_map(move |(fill, idx, non_zero, prefix)| {
            let mut bytes = vec![fill; exact_len];
            let copy_len = prefix.len().min(exact_len);
            if let (Some(dst), Some(src)) = (bytes.get_mut(..copy_len), prefix.get(..copy_len)) {
                dst.copy_from_slice(src);
            }
            if let Some(slot) = bytes.get_mut(idx) {
                *slot = non_zero;
            }
            bytes
        });
    prop_oneof![Just(low), Just(high), Just(max_all), interior].boxed()
}

pub(super) fn arb_secret_wrapper_for_form(
    form: SecretFormDescriptor,
) -> BoxedStrategy<SecretWrapper> {
    let len = form.declared_byte_length();
    arb_non_zero_secret_bytes(len)
        .prop_map(move |bytes| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(form),
                secret_bytes: Some(bytes),
            })
        })
        .boxed()
}

/// Validates `form` and returns a seeded multi-sample `proptest` strategy emitting valid [`KdfKeyInput`] values matching `form`.
pub fn arb_kdf_key_input_for_form(form: KdfKeyInputFormDescriptor) -> KdfKeyInputStrategyReturn {
    let validated = form.validate()?;
    match validated {
        KdfKeyInputFormDescriptor::MultiUseSecret { secret_form } => {
            Ok(arb_secret_wrapper_for_form(secret_form)
                .prop_map(KdfKeyInput::MultiUseSecret)
                .boxed())
        }
        KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form } => {
            let Some(secret_form) = single_use_form.secret_form() else {
                return Err(KdfDeclarationError::PublicSingleUseKeyMaterialForbidden {
                    slot_kind: KdfKeyInputKind::SingleUseSecret,
                });
            };
            Ok(arb_secret_wrapper_for_form(secret_form)
                .prop_map(move |secret| {
                    KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(single_use_form),
                            material: Some(SingleUseMaterial::Secret(secret)),
                        },
                    ))
                })
                .boxed())
        }
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form,
        } => Ok(arb_encapsulated_key_product_for_form(encapsulated_key_form)
            .prop_map(KdfKeyInput::MultiUseEncapsulatedKey)
            .boxed()),
        KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => Ok(
            arb_single_use_encapsulated_key_product_for_form(encapsulated_key_form)
                .prop_map(KdfKeyInput::SingleUseEncapsulatedKey)
                .boxed(),
        ),
    }
}

pub(super) fn arb_bounded_transcript_bytes(
    min_bytes: usize,
    max_bytes: usize,
) -> InternalByteVecStrategy {
    let min_vec = vec![0x41_u8; min_bytes];
    let max_vec = vec![0x5A_u8; max_bytes];
    let interior_max = max_bytes.min(INTERIOR_TRANSCRIPT_CAP).max(min_bytes);
    prop_oneof![
        Just(min_vec),
        Just(max_vec),
        collection::vec(any::<u8>(), min_bytes..=interior_max),
    ]
    .boxed()
}

/// Validates `form` and `max_transcript_bytes` (`min_bytes..=MAX_KDF_CONTEXT_BYTES`) and returns a seeded multi-sample `proptest` strategy emitting valid [`KdfContextInput`] values matching `form`.
pub fn arb_kdf_context_input_for_form(
    form: KdfContextFormDescriptor,
    max_transcript_bytes: usize,
) -> KdfContextInputStrategyReturn {
    let validated = form.validate()?;
    let min_bytes = if validated.requires_non_empty_bytes() {
        1_usize
    } else {
        0_usize
    };
    if max_transcript_bytes < min_bytes || max_transcript_bytes > MAX_KDF_CONTEXT_BYTES {
        return Err(KdfDeclarationError::InvalidDeclarationByteBounds {
            min_bytes,
            max_bytes: max_transcript_bytes,
            ceiling_bytes: MAX_KDF_CONTEXT_BYTES,
        });
    }
    match validated {
        KdfContextFormDescriptor::BoundedPublicTranscript => Ok(arb_bounded_transcript_bytes(
            min_bytes,
            max_transcript_bytes,
        )
        .prop_map(|transcript_bytes| {
            KdfContextInput::BoundedPublicTranscript(BoundedPublicTranscriptContext {
                transcript_bytes,
            })
        })
        .boxed()),
        KdfContextFormDescriptor::PairwiseSessionTranscript => Ok(arb_bounded_transcript_bytes(
            min_bytes,
            max_transcript_bytes,
        )
        .prop_map(|transcript_bytes| {
            KdfContextInput::PairwiseSessionTranscript(PairwiseSessionTranscriptContext {
                transcript_bytes,
            })
        })
        .boxed()),
        KdfContextFormDescriptor::DeploymentPieceGroup {
            deployment_id_form: _,
            group_index_form,
            counter_layout,
        } => Ok((
            arb_deployment_id(),
            arb_group_index_product(group_index_form),
        )
            .prop_map(move |(deployment_id, group_index)| {
                KdfContextInput::DeploymentPieceGroup(DeploymentPieceGroupContext {
                    deployment_id,
                    group_index,
                    counter_layout,
                })
            })
            .boxed()),
        KdfContextFormDescriptor::SidecarParameterSetGroup {
            deployment_id_form: _,
            parameter_set_digest_form: _,
            group_index_form,
            counter_layout,
            credential_form,
            wrap_suite,
        } => Ok((
            arb_deployment_id(),
            arb_parameter_set_digest(),
            arb_group_index_product(group_index_form),
        )
            .prop_map(move |(deployment_id, parameter_set_digest, group_index)| {
                KdfContextInput::SidecarParameterSetGroup(SidecarParameterSetGroupContext {
                    deployment_id,
                    parameter_set_digest,
                    group_index,
                    counter_layout,
                    credential_form,
                    wrap_suite,
                })
            })
            .boxed()),
        KdfContextFormDescriptor::DualKemCapsuleTranscript {
            deployment_id_form: _,
            parameter_set_digest_form: _,
            group_index_form,
            capsule_form,
        } => Ok((
            arb_deployment_id(),
            arb_group_index_product(group_index_form),
            arb_capsule_product_for_form(capsule_form),
        )
            .prop_map(move |(deployment_id, group_index, capsule)| {
                let parameter_set_digest = capsule
                    .decode_receipt(CapsuleProductReceiptParams {
                        accepted_form: capsule_form,
                    })
                    .map_or_else(
                        |_| {
                            build_parameter_set_digest(
                                ParameterSetDigestConstructorParamsOverrides::default(),
                            )
                        },
                        |view| view.parameter_set_digest().clone(),
                    );
                KdfContextInput::DualKemCapsuleTranscript(DualKemCapsuleTranscriptContext {
                    deployment_id,
                    parameter_set_digest,
                    group_index,
                    capsule,
                })
            })
            .boxed()),
    }
}

/// Validates `form` and returns a seeded multi-sample `proptest` strategy emitting valid [`KdfOutput`] values matching `form`.
pub fn arb_kdf_output_for_form(form: KdfOutputFormDescriptor) -> KdfOutputStrategyReturn {
    let validated = form.validate()?;
    match validated {
        KdfOutputFormDescriptor::MultiUseSecret { secret_form } => {
            Ok(arb_secret_wrapper_for_form(secret_form)
                .prop_map(KdfOutput::MultiUseSecret)
                .boxed())
        }
        KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => {
            let Some(secret_form) = single_use_form.secret_form() else {
                return Err(KdfDeclarationError::PublicSingleUseOutputForbidden);
            };
            Ok(arb_secret_wrapper_for_form(secret_form)
                .prop_map(move |secret| {
                    KdfOutput::SingleUseSecret(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(single_use_form),
                            material: Some(SingleUseMaterial::Secret(secret)),
                        },
                    ))
                })
                .boxed())
        }
        KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form,
        } => Ok(arb_piece_group_key_product_for_form(piece_group_key_form)
            .prop_map(KdfOutput::MultiUsePieceGroupKey)
            .boxed()),
        KdfOutputFormDescriptor::SingleUsePieceGroupKey {
            piece_group_key_form,
        } => Ok(
            arb_single_use_piece_group_key_product_for_form(piece_group_key_form)
                .prop_map(KdfOutput::SingleUsePieceGroupKey)
                .boxed(),
        ),
        KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form,
        } => Ok(arb_encapsulated_key_product_for_form(encapsulated_key_form)
            .prop_map(KdfOutput::MultiUseEncapsulatedKey)
            .boxed()),
        KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => Ok(
            arb_single_use_encapsulated_key_product_for_form(encapsulated_key_form)
                .prop_map(KdfOutput::SingleUseEncapsulatedKey)
                .boxed(),
        ),
    }
}

/// Composes a seeded `proptest` strategy spanning every accepted mode, domain profile, byte-bound extreme, interior width, and cross-slot tuple admitted by `declaration`.
pub fn arb_accepted_kdf_invocation_for_declaration(
    declaration: KdfMemberDeclaration,
) -> KdfInvocationSampleStrategy {
    build_accepted_strategies_for_declaration(declaration)
}
