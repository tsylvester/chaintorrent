//! `setup` execution for [`super::C12MpCat5Kem`].

use std::sync::Arc;

use kem_port::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, accept_kem_forms,
};
use kem_port::declaration::{KemInputSlot, KemInputSlotForms, KemOperation, KemOutputSlot};
use kem_port::error::KemError;
use kem_port::port::{
    KemSetupCallFuture, KemSetupOutput, KemSetupParams, KemSetupPayload, KemSetupSeedSource,
};
use lattice_capability::c12_mp_kem::{
    IC12MpKemCapability, PackIssuanceSecretParams, PackIssuanceSecretPayload, SetupC12MpParams,
    SetupC12MpPayload,
};
use protocol_products::credential_forms::{
    C12MpIssuanceSecretMaterialView, C12MpParameterSetMaterialView, IssuanceSecretFormDescriptor,
    IssuanceSecretProduct, IssuanceSecretProductConstructorParams, IssuanceSecretView,
    ParameterSetFormDescriptor, ParameterSetProduct, ParameterSetProductConstructorParams,
    ParameterSetView,
};
use tracing::Instrument;
use zeroize::Zeroize;

use crate::error::{C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5RefusalDetail};

use super::collaborators::decode_digest_bytes;
use super::interface::{
    C12_MP_CAT5_CHILD_ENTROPY_SETUP_LABEL, C12_MP_CAT5_CHILD_HASHING_SETUP_XOF_LABEL,
    C12_MP_CAT5_SETUP_SAMPLER_DOMAIN_TAG, C12_MP_CAT5_SETUP_SEED_BYTES,
    C12_MP_CAT5_SETUP_XOF_DOMAIN_TAG, C12MpCat5Kem, ComputeParamsetDigestParams,
    DrawEntropyCoinParams, ExpandPublisherXofCoinParams, InternalSetupReturn,
};
use super::telemetry::{
    TelemetryTimer, build_op_span, classify_composition_refusal_slot, emit_err_event, emit_ok_event,
};

impl C12MpCat5Kem {
    pub(super) fn execute_setup<'a>(
        &'a self,
        params: KemSetupParams,
        payload: KemSetupPayload,
    ) -> KemSetupCallFuture<'a> {
        let span = build_op_span(
            &payload.idempotency_key,
            self.member_identifier(),
            self.parameter_profile,
            KemOperation::Setup,
            params.plan_params,
        );
        Box::pin(
            async move {
                let timer = TelemetryTimer::start();
                let outcome = self.execute_setup_inner(params, payload).await;
                match &outcome {
                    Ok(_) => emit_ok_event(
                        self.member_identifier(),
                        self.parameter_profile,
                        KemOperation::Setup,
                        ParameterSetFormDescriptor::C12MpCat5Asset.name(),
                        timer.elapsed_micros(),
                    ),
                    Err(err) => emit_err_event(
                        self.member_identifier(),
                        self.parameter_profile,
                        KemOperation::Setup,
                        err,
                        timer.elapsed_micros(),
                    ),
                }
                outcome.map_err(|boxed| *boxed)
            }
            .instrument(span),
        )
    }

    async fn execute_setup_inner(
        &self,
        params: KemSetupParams,
        payload: KemSetupPayload,
    ) -> InternalSetupReturn {
        if let Err(refusal) = accept_kem_forms(
            &KemAcceptanceDeps {},
            KemAcceptanceParams {
                declaration: self.kem_declaration().clone(),
                plan_params: params.plan_params,
                suite_expectations: None,
            },
            KemAcceptancePayload {
                input_forms: KemInputSlotForms::Setup,
                single_use_input_form: None,
            },
        ) {
            return Err(Box::new(KemError::from_receipt_form_refusal(
                params.plan_params.operation,
                classify_composition_refusal_slot(&refusal),
                None,
            )));
        }

        let setup_coin = match payload.input.seed_source {
            KemSetupSeedSource::FreshEntropy => self
                .draw_entropy_coin(DrawEntropyCoinParams {
                    parent_key: &payload.idempotency_key,
                    child_label: C12_MP_CAT5_CHILD_ENTROPY_SETUP_LABEL,
                    draw_byte_length: C12_MP_CAT5_SETUP_SEED_BYTES,
                    operation: KemOperation::Setup,
                    output_slot: KemOutputSlot::ParameterSet,
                })
                .await
                .map_err(|err| Box::new(err.into_kem_error(None)))?,
            KemSetupSeedSource::PublisherDerived(seed) => self
                .expand_publisher_xof_coin(ExpandPublisherXofCoinParams {
                    parent_key: &payload.idempotency_key,
                    child_label: C12_MP_CAT5_CHILD_HASHING_SETUP_XOF_LABEL,
                    domain_tag_bytes: C12_MP_CAT5_SETUP_XOF_DOMAIN_TAG,
                    public_prefix_bytes: vec![self.parameter_profile.tag()],
                    asset_derivation_seed: seed.asset_derivation_seed,
                    output_byte_length: C12_MP_CAT5_SETUP_SEED_BYTES,
                    operation: KemOperation::Setup,
                    output_slot: KemOutputSlot::ParameterSet,
                })
                .map_err(|err| Box::new(err.into_kem_error(None)))?,
        };

        let mut transcript_context = [self.parameter_profile.tag()];
        let setup_result = self.engine.setup(
            SetupC12MpParams {
                descriptor: self.parameter_descriptor.clone(),
            },
            SetupC12MpPayload {
                setup_coin,
                domain_tag: C12_MP_CAT5_SETUP_SAMPLER_DOMAIN_TAG,
                transcript_context: &transcript_context,
            },
        );
        transcript_context.zeroize();
        let setup_out = setup_result.map_err(|_| {
            Box::new(
                C12MpCat5Error::from(C12MpCat5RefusalDetail::AlgebraicInvariant {
                    operation: KemOperation::Setup,
                    reason: C12MpCat5AlgebraicReason::TrapdoorGeneration,
                })
                .into_kem_error(None),
            )
        })?;

        let packed_pp = setup_out.public_parameters.packed_components().clone();

        let packed_t0 = self
            .engine
            .pack_issuance_secret(
                PackIssuanceSecretParams,
                PackIssuanceSecretPayload {
                    issuance_secret: &setup_out.issuance_secret,
                },
            )
            .map_err(|_| {
                Box::new(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                        operation: KemOperation::Setup,
                        slot: KemOutputSlot::IssuanceSecret,
                    })
                    .into_kem_error(None),
                )
            })?
            .secret_wrapper;
        drop(setup_out.issuance_secret);
        let public_parameters = Arc::new(setup_out.public_parameters);

        let parameter_set_digest = self
            .compute_parameter_set_digest(ComputeParamsetDigestParams {
                parent_key: &payload.idempotency_key,
                matrix_a_bytes: &packed_pp.matrix_a_bytes,
                target_syndrome_u_bytes: &packed_pp.target_syndrome_u_bytes,
                public_hint_z_pub_bytes: &packed_pp.public_hint_z_pub_bytes,
                operation: KemOperation::Setup,
                output_slot: KemOutputSlot::ParameterSetDigest,
            })
            .map_err(|err| Box::new(err.into_kem_error(None)))?;

        if let Ok(digest_bytes) = decode_digest_bytes(
            KemOperation::Setup,
            KemInputSlot::ParameterSet,
            &parameter_set_digest,
        ) {
            self.insert_cached_public_parameters(digest_bytes, public_parameters);
        }

        let parameter_set = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
            form_descriptor: ParameterSetFormDescriptor::C12MpCat5Asset,
            view: ParameterSetView::C12MpCat5Asset(C12MpParameterSetMaterialView {
                parameter_set_digest: parameter_set_digest.clone(),
                matrix_a_bytes: packed_pp.matrix_a_bytes,
                target_syndrome_u_bytes: packed_pp.target_syndrome_u_bytes,
                public_hint_z_pub_bytes: packed_pp.public_hint_z_pub_bytes,
            }),
        })
        .map_err(|_| {
            Box::new(
                C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                    operation: KemOperation::Setup,
                    slot: KemOutputSlot::ParameterSet,
                })
                .into_kem_error(None),
            )
        })?;

        let issuance_secret =
            IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
                form_descriptor: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                view: IssuanceSecretView::C12MpCat5Asset(C12MpIssuanceSecretMaterialView {
                    parameter_set_digest: parameter_set_digest.clone(),
                    trapdoor_t0: packed_t0,
                }),
            })
            .map_err(|_| {
                Box::new(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                        operation: KemOperation::Setup,
                        slot: KemOutputSlot::IssuanceSecret,
                    })
                    .into_kem_error(None),
                )
            })?;

        Ok(KemSetupOutput {
            parameter_set,
            issuance_secret,
            parameter_set_digest,
        })
    }
}
