//! Shared concrete-isolated `ReferenceTestKdfPort` test harness for `call_kdf`, generator, producer-contract, and consumer-contract unit tests.

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretFormDescriptor,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleProductReceiptParams, EncapsulatedKeyProduct, EncapsulatedKeyProductConstructorParams,
    EncapsulatedKeyProductReceiptParams, EncapsulatedKeyView, PieceGroupKeyProduct,
    PieceGroupKeyProductConstructorParams, PieceGroupKeyView, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductConstructorParams, SingleUseEncapsulatedKeyProductReceiptParams,
    SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParams,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestReceiptParams, build_parameter_set_digest,
};
use protocol_products::piece_geometry::DecodeGroupIndexReceiptParams;

use crate::acceptance::{KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, accept_kdf};
use crate::declaration::{KdfIdentifier, KdfMemberDeclaration, KdfOutputFormDescriptor};
use crate::error::{
    KdfError, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
    KdfPreEffectProtocolRefusalKind, KdfPreEffectProtocolRefusalParams, KdfUnconsumedInputs,
    SyntheticKdfMemberErrorOverrides, build_synthetic_kdf_member_error,
};
use crate::port::{
    IKdfPort, KdfContextInput, KdfInvocationEnvelope, KdfKeyInput, KdfOutput, KdfPayload,
    KdfPortParams, KdfPortReturn,
};

use super::interface::{InternalBorrowedKeyMaterial, InternalBorrowedKeyReturn};

pub(super) struct ReferenceTestKdfPort {
    declaration: KdfMemberDeclaration,
}

impl ReferenceTestKdfPort {
    pub(super) fn new(declaration: KdfMemberDeclaration) -> Self {
        Self { declaration }
    }

    pub(super) fn canonical(member: KdfIdentifier) -> Self {
        let declaration = crate::declaration::build_kdf_member_declaration(
            crate::declaration::KdfMemberDeclarationConstructorParamsOverrides {
                member: Some(member),
                ..crate::declaration::KdfMemberDeclarationConstructorParamsOverrides::default()
            },
        );
        Self { declaration }
    }

    fn member_refusal(
        &self,
        params: &KdfPortParams,
        stage_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
        unconsumed_inputs: KdfUnconsumedInputs,
        detail_code: u16,
    ) -> KdfError {
        KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
            disposition: KdfPreEffectDisposition::ValueRefusal,
            member: self.declaration.member(),
            domain_profile: Some(params.domain_profile()),
            stage_key: Some(stage_key),
            source: Box::new(build_synthetic_kdf_member_error(
                SyntheticKdfMemberErrorOverrides {
                    member: Some(self.declaration.member()),
                    detail_code: Some(detail_code),
                },
            )),
            unconsumed_inputs,
        })
    }
}

fn borrow_key_bytes_and_digest(key: &KdfKeyInput) -> InternalBorrowedKeyReturn {
    match key {
        KdfKeyInput::MultiUseSecret(wrapper) => Some(InternalBorrowedKeyMaterial {
            bytes: wrapper.expose_secret_bytes().to_vec(),
            parameter_set_digest: None,
        }),
        KdfKeyInput::SingleUseSecret(wrapper) => wrapper
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: wrapper.form_descriptor(),
            })
            .ok()
            .map(|bytes| InternalBorrowedKeyMaterial {
                bytes: bytes.to_vec(),
                parameter_set_digest: None,
            }),
        KdfKeyInput::MultiUseEncapsulatedKey(product) => product
            .decode_receipt(EncapsulatedKeyProductReceiptParams {
                accepted_form: product.form_descriptor(),
            })
            .ok()
            .map(|view| InternalBorrowedKeyMaterial {
                bytes: view.key_material.expose_secret_bytes().to_vec(),
                parameter_set_digest: Some(view.parameter_set_digest),
            }),
        KdfKeyInput::SingleUseEncapsulatedKey(product) => product
            .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                accepted_form: product.form_descriptor(),
            })
            .ok()
            .map(|view| InternalBorrowedKeyMaterial {
                bytes: view.key_material.expose_secret_bytes().to_vec(),
                parameter_set_digest: Some(view.parameter_set_digest),
            }),
    }
}

struct DecodedContextSummary {
    transcript_digest_input: Vec<u8>,
    deployment_id: Option<protocol_products::deployment_identity::DeploymentId>,
    parameter_set_digest: Option<ParameterSetDigest>,
    group_index: Option<protocol_products::piece_geometry::GroupIndex>,
    counter_layout: Option<protocol_products::piece_geometry::CounterLayout>,
}

fn frame_transcript_slice(
    wire_code: u8,
    anchor_fill: u8,
    digest_key: &[u8],
    customization: &[u8],
    transcript_bytes: &[u8],
) -> Option<DecodedContextSummary> {
    let mut framed = vec![wire_code];
    let digest_anchor = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![anchor_fill; 32]),
    });
    for chunk in transcript_bytes.chunks(16_384) {
        let d = digest_anchor
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization,
                context: chunk,
            })
            .ok()?;
        framed.extend_from_slice(&d.bytes);
    }
    framed.extend_from_slice(&u64::try_from(transcript_bytes.len()).ok()?.to_le_bytes());
    Some(DecodedContextSummary {
        transcript_digest_input: framed,
        deployment_id: None,
        parameter_set_digest: None,
        group_index: None,
        counter_layout: None,
    })
}

fn decode_and_frame_context(
    context: &KdfContextInput,
    max_context_bytes: usize,
) -> Option<DecodedContextSummary> {
    let wire_code = context.kind().wire_code();
    let mut framed = vec![wire_code];
    match context {
        KdfContextInput::BoundedPublicTranscript(ctx) => {
            if ctx.transcript_bytes.len() > max_context_bytes {
                return None;
            }
            frame_transcript_slice(
                wire_code,
                0x3C_u8,
                b"kdf-test-transcript-chunk-key",
                b"kdf-test-transcript-chunk",
                &ctx.transcript_bytes,
            )
        }
        KdfContextInput::PairwiseSessionTranscript(ctx) => {
            if ctx.transcript_bytes.is_empty() || ctx.transcript_bytes.len() > max_context_bytes {
                return None;
            }
            frame_transcript_slice(
                wire_code,
                0x5E_u8,
                b"kdf-test-pairwise-chunk-key",
                b"kdf-test-pairwise-chunk",
                &ctx.transcript_bytes,
            )
        }
        KdfContextInput::DeploymentPieceGroup(ctx) => {
            let dep_view = ctx
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: ctx.deployment_id.form_descriptor(),
                })
                .ok()?;
            let grp_view = ctx
                .group_index
                .decode_receipt(DecodeGroupIndexReceiptParams {
                    accepted_form: ctx.group_index.form(),
                })
                .ok()?;
            framed.extend_from_slice(&dep_view.bytes);
            framed.extend_from_slice(&grp_view.group_index.index().to_le_bytes());
            framed.push(ctx.counter_layout.wire_code());
            Some(DecodedContextSummary {
                transcript_digest_input: framed,
                deployment_id: Some(ctx.deployment_id.clone()),
                parameter_set_digest: None,
                group_index: Some(grp_view.group_index),
                counter_layout: Some(ctx.counter_layout),
            })
        }
        KdfContextInput::SidecarParameterSetGroup(ctx) => {
            let dep_view = ctx
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: ctx.deployment_id.form_descriptor(),
                })
                .ok()?;
            let dig_view = ctx
                .parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ctx.parameter_set_digest.form_descriptor(),
                })
                .ok()?;
            let grp_view = ctx
                .group_index
                .decode_receipt(DecodeGroupIndexReceiptParams {
                    accepted_form: ctx.group_index.form(),
                })
                .ok()?;
            framed.extend_from_slice(&dep_view.bytes);
            framed.extend_from_slice(&dig_view.bytes);
            framed.extend_from_slice(&grp_view.group_index.index().to_le_bytes());
            framed.push(ctx.counter_layout.wire_code());
            framed.push(ctx.credential_form.wire_code());
            framed.push(ctx.wrap_suite.wire_code());
            Some(DecodedContextSummary {
                transcript_digest_input: framed,
                deployment_id: Some(ctx.deployment_id.clone()),
                parameter_set_digest: Some(ctx.parameter_set_digest.clone()),
                group_index: Some(grp_view.group_index),
                counter_layout: Some(ctx.counter_layout),
            })
        }
        KdfContextInput::DualKemCapsuleTranscript(ctx) => {
            let dep_view = ctx
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: ctx.deployment_id.form_descriptor(),
                })
                .ok()?;
            let dig_view = ctx
                .parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ctx.parameter_set_digest.form_descriptor(),
                })
                .ok()?;
            let grp_view = ctx
                .group_index
                .decode_receipt(DecodeGroupIndexReceiptParams {
                    accepted_form: ctx.group_index.form(),
                })
                .ok()?;
            let cap_view = ctx
                .capsule
                .decode_receipt(CapsuleProductReceiptParams {
                    accepted_form: ctx.capsule.form_descriptor(),
                })
                .ok()?;
            let cap_dig = cap_view
                .parameter_set_digest()
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: cap_view.parameter_set_digest().form_descriptor(),
                })
                .ok()?;
            framed.extend_from_slice(&dep_view.bytes);
            framed.extend_from_slice(&dig_view.bytes);
            framed.extend_from_slice(&cap_dig.bytes);
            framed.extend_from_slice(&grp_view.group_index.index().to_le_bytes());
            Some(DecodedContextSummary {
                transcript_digest_input: framed,
                deployment_id: Some(ctx.deployment_id.clone()),
                parameter_set_digest: Some(ctx.parameter_set_digest.clone()),
                group_index: Some(grp_view.group_index),
                counter_layout: None,
            })
        }
    }
}

fn commit_key_if_single_use(key: KdfKeyInput) {
    match key {
        KdfKeyInput::MultiUseSecret(_) | KdfKeyInput::MultiUseEncapsulatedKey(_) => {}
        KdfKeyInput::SingleUseSecret(wrapper) => {
            let _ = wrapper.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            });
        }
        KdfKeyInput::SingleUseEncapsulatedKey(product) => {
            let _ = product.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            });
        }
    }
}

impl IKdfPort for ReferenceTestKdfPort {
    fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn {
        let stage_key = *payload.stage_key();
        let KdfPayload {
            envelope: KdfInvocationEnvelope::Fresh(boxed_input),
            ..
        } = payload
        else {
            return Err(KdfError::pre_effect_protocol_refusal(
                KdfPreEffectProtocolRefusalParams {
                    disposition: KdfPreEffectDisposition::ValueRefusal,
                    member: Some(self.declaration.member()),
                    domain_profile: Some(params.domain_profile()),
                    stage_key: Some(stage_key),
                    refusal_kind: KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch,
                    unconsumed_inputs: KdfUnconsumedInputs::empty(),
                },
            ));
        };
        let input = *boxed_input;
        let slot_forms = input.slot_forms();
        if accept_kdf(
            &KdfAcceptanceDeps,
            KdfAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params.clone(),
                suite_posture: None,
            },
            KdfAcceptancePayload { slot_forms },
        )
        .is_err()
        {
            return Err(self.member_refusal(
                &params,
                stage_key,
                input.into_unconsumed_inputs(),
                2_001_u16,
            ));
        }

        let Some(borrowed_primary) = borrow_key_bytes_and_digest(&input.primary_key) else {
            return Err(self.member_refusal(
                &params,
                stage_key,
                input.into_unconsumed_inputs(),
                2_002_u16,
            ));
        };
        let primary_bytes = borrowed_primary.bytes;
        let primary_digest = borrowed_primary.parameter_set_digest;
        let secondary_bytes = match &input.secondary_key {
            Some(sec) => {
                let Some(borrowed_sec) = borrow_key_bytes_and_digest(sec) else {
                    return Err(self.member_refusal(
                        &params,
                        stage_key,
                        input.into_unconsumed_inputs(),
                        2_003_u16,
                    ));
                };
                borrowed_sec.bytes
            }
            None => Vec::new(),
        };
        let Some(ctx_summary) = decode_and_frame_context(
            &input.derivation_context,
            self.declaration.max_context_bytes(),
        ) else {
            return Err(self.member_refusal(
                &params,
                stage_key,
                input.into_unconsumed_inputs(),
                2_004_u16,
            ));
        };

        let mut secret_material = Vec::with_capacity(
            primary_bytes
                .len()
                .saturating_add(secondary_bytes.len())
                .saturating_add(4_usize),
        );
        secret_material.push(self.declaration.member().wire_code());
        secret_material.extend_from_slice(&primary_bytes);
        secret_material.extend_from_slice(&secondary_bytes);
        let prf_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: secret_material.len(),
            }),
            secret_bytes: Some(secret_material),
        });

        let out_len = params.output_width().byte_length();
        let mut derived = Vec::with_capacity(out_len);
        let mut block_counter = 0_u64;
        while derived.len() < out_len {
            let mut block_ctx =
                Vec::with_capacity(ctx_summary.transcript_digest_input.len().saturating_add(16));
            block_ctx.extend_from_slice(&block_counter.to_le_bytes());
            block_ctx.extend_from_slice(&u64::try_from(out_len).unwrap_or(0_u64).to_le_bytes());
            block_ctx.extend_from_slice(&ctx_summary.transcript_digest_input);
            let Ok(digest) = prf_secret.keyed_digest(KeyedDigestParams {
                digest_key: b"kdf-port-reference-prf-fixed-salt-v1",
                customization: params.effective_customization_bytes(),
                context: &block_ctx,
            }) else {
                return Err(self.member_refusal(
                    &params,
                    stage_key,
                    input.into_unconsumed_inputs(),
                    2_005_u16,
                ));
            };
            let needed = out_len
                .saturating_sub(derived.len())
                .min(KEYED_DIGEST_BYTE_LENGTH);
            if let Some(slice) = digest.bytes.get(..needed) {
                derived.extend_from_slice(slice);
            }
            block_counter = block_counter.saturating_add(1_u64);
        }
        if derived.iter().all(|&b| b == 0_u8)
            && let Some(first) = derived.first_mut()
        {
            *first = 1_u8;
        }

        commit_key_if_single_use(input.primary_key);
        if let Some(sec) = input.secondary_key {
            commit_key_if_single_use(sec);
        }

        let make_pg_view =
            |form: protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor,
             ctx: DecodedContextSummary,
             bytes: Vec<u8>|
             -> Option<PieceGroupKeyView> {
                let deployment_id = ctx.deployment_id?;
                let group_index = ctx.group_index?;
                let key_material = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: out_len,
                    }),
                    secret_bytes: Some(bytes),
                });
                Some(PieceGroupKeyView {
                    deployment_id,
                    group_index,
                    counter_layout: ctx.counter_layout.unwrap_or(form.counter_layout()),
                    key_material,
                })
            };
        let make_ek_view =
            |form: protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor,
             ctx: DecodedContextSummary,
             prim_dig: Option<ParameterSetDigest>,
             bytes: Vec<u8>|
             -> EncapsulatedKeyView {
                let parameter_set_digest =
                    ctx.parameter_set_digest.or(prim_dig).unwrap_or_else(|| {
                        build_parameter_set_digest(
                            ParameterSetDigestConstructorParamsOverrides::default(),
                        )
                    });
                let key_material = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: out_len,
                    }),
                    secret_bytes: Some(bytes),
                });
                EncapsulatedKeyView {
                    form_descriptor: form,
                    parameter_set_digest,
                    key_material,
                }
            };

        let target_form = params.target_output_form();
        match target_form {
            KdfOutputFormDescriptor::MultiUseSecret { secret_form } => {
                Ok(KdfOutput::MultiUseSecret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(derived),
                    },
                )))
            }
            KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => {
                let secret_form = single_use_form.secret_form().unwrap_or(
                    SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: out_len,
                    },
                );
                let inner = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(derived),
                });
                Ok(KdfOutput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(single_use_form),
                        material: Some(SingleUseMaterial::Secret(inner)),
                    },
                )))
            }
            KdfOutputFormDescriptor::MultiUsePieceGroupKey {
                piece_group_key_form,
            } => {
                let Some(view) = make_pg_view(piece_group_key_form, ctx_summary, derived) else {
                    return Err(self.member_refusal(
                        &params,
                        stage_key,
                        KdfUnconsumedInputs::empty(),
                        2_006_u16,
                    ));
                };
                PieceGroupKeyProduct::try_new(PieceGroupKeyProductConstructorParams {
                    form_descriptor: piece_group_key_form,
                    view,
                })
                .map(KdfOutput::MultiUsePieceGroupKey)
                .map_err(|_| {
                    self.member_refusal(&params, stage_key, KdfUnconsumedInputs::empty(), 2_008_u16)
                })
            }
            KdfOutputFormDescriptor::SingleUsePieceGroupKey {
                piece_group_key_form,
            } => {
                let Some(view) = make_pg_view(piece_group_key_form, ctx_summary, derived) else {
                    return Err(self.member_refusal(
                        &params,
                        stage_key,
                        KdfUnconsumedInputs::empty(),
                        2_009_u16,
                    ));
                };
                SingleUsePieceGroupKeyProduct::try_new(
                    SingleUsePieceGroupKeyProductConstructorParams {
                        form_descriptor: piece_group_key_form,
                        view,
                    },
                )
                .map(KdfOutput::SingleUsePieceGroupKey)
                .map_err(|_| {
                    self.member_refusal(&params, stage_key, KdfUnconsumedInputs::empty(), 2_011_u16)
                })
            }
            KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                encapsulated_key_form,
            } => EncapsulatedKeyProduct::try_new(EncapsulatedKeyProductConstructorParams {
                form_descriptor: encapsulated_key_form,
                view: make_ek_view(encapsulated_key_form, ctx_summary, primary_digest, derived),
            })
            .map(KdfOutput::MultiUseEncapsulatedKey)
            .map_err(|_| {
                self.member_refusal(&params, stage_key, KdfUnconsumedInputs::empty(), 2_012_u16)
            }),
            KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form,
            } => SingleUseEncapsulatedKeyProduct::try_new(
                SingleUseEncapsulatedKeyProductConstructorParams {
                    form_descriptor: encapsulated_key_form,
                    view: make_ek_view(encapsulated_key_form, ctx_summary, primary_digest, derived),
                },
            )
            .map(KdfOutput::SingleUseEncapsulatedKey)
            .map_err(|_| {
                self.member_refusal(&params, stage_key, KdfUnconsumedInputs::empty(), 2_013_u16)
            }),
        }
    }
}
