//! `reissue` execution and cohesive [`kem_port::port::IKemPort`] trait implementation for [`super::C12MpCat5Kem`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use kem_port::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, accept_kem_forms,
};
use kem_port::declaration::{
    KemCrossSlotRelation, KemInputSlot, KemInputSlotForms, KemOperation, KemOutputSlot,
};
use kem_port::error::{KemError, KemSingleUseProductKind, KemUnconsumedInput};
use kem_port::port::{
    IKemPort, KemDecapsulateCallFuture, KemDecapsulateParams, KemDecapsulatePayload,
    KemEncapsulateCallFuture, KemEncapsulateParams, KemEncapsulatePayload, KemIssueCallFuture,
    KemIssueParams, KemIssuePayload, KemReissueCallFuture, KemReissueOutput, KemReissueParams,
    KemReissuePayload, KemSetupCallFuture, KemSetupParams, KemSetupPayload,
};
use lattice_capability::c12_mp_kem::{
    C12MpReissuePurpose, CheckCredentialParams, CheckCredentialPayload, IC12MpKemCapability,
    PackCredentialERestParams, PackCredentialERestPayload, PackTransferWitnessParams,
    PackTransferWitnessPayload, ReissueCredentialParams, ReissueCredentialPayload,
    UnpackCredentialERestParams, UnpackCredentialERestPayload,
};
use protocol_products::credential_forms::{
    C12MpCredentialMaterialView, C12MpTransferWitnessMaterialView, CredentialProduct,
    CredentialProductConstructorParams, CredentialProductFormDescriptor, CredentialView,
    IdentityScope, ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParams, ReissueWitnessView, SingleUseCredentialProduct,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use tracing::Instrument;
use zeroize::Zeroize;

use crate::error::{C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5RefusalDetail};

use super::collaborators::{
    classify_check_credential_error, decode_asset_deployment_bytes,
    decode_c12_mp_cat5_parameter_set, decode_c12_mp_cat5_single_use_credential,
    decode_digest_bytes, digests_ct_eq, project_identity_binding_form,
};
use super::interface::{
    BoxedKemError, C12_MP_CAT5_CHILD_ENTROPY_REISSUE_LABEL, C12_MP_CAT5_REISSUE_SAMPLER_DOMAIN_TAG,
    C12_MP_CAT5_REISSUE_SEED_BYTES, C12MpCat5Kem, DrawEntropyCoinParams, InternalReissueReturn,
    VerifiedPublicParametersInput,
};
use super::telemetry::{
    TelemetryTimer, build_op_span, classify_composition_refusal_slot, emit_err_event, emit_ok_event,
};

fn box_reissue_err(
    err: C12MpCat5Error,
    source_credential: SingleUseCredentialProduct,
) -> BoxedKemError {
    Box::new(err.into_kem_error(Some(KemUnconsumedInput::Credential(source_credential))))
}

impl C12MpCat5Kem {
    fn execute_reissue<'a>(
        &'a self,
        params: KemReissueParams,
        payload: KemReissuePayload,
    ) -> KemReissueCallFuture<'a> {
        let span = build_op_span(
            &payload.idempotency_key,
            self.member_identifier(),
            self.parameter_profile,
            KemOperation::Reissue,
            params.plan_params,
        );
        Box::pin(
            async move {
                let timer = TelemetryTimer::start();
                let outcome = self.execute_reissue_inner(params, payload).await;
                match &outcome {
                    Ok(_) => emit_ok_event(
                        self.member_identifier(),
                        self.parameter_profile,
                        KemOperation::Reissue,
                        CredentialProductFormDescriptor::C12MpCat5Asset.name(),
                        timer.elapsed_micros(),
                    ),
                    Err(err) => emit_err_event(
                        self.member_identifier(),
                        self.parameter_profile,
                        KemOperation::Reissue,
                        err,
                        timer.elapsed_micros(),
                    ),
                }
                outcome.map_err(|boxed| *boxed)
            }
            .instrument(span),
        )
    }

    async fn execute_reissue_inner(
        &self,
        params: KemReissueParams,
        payload: KemReissuePayload,
    ) -> InternalReissueReturn {
        let KemReissuePayload {
            idempotency_key,
            input,
        } = payload;
        let parameter_set = input.parameter_set;
        let source_credential = input.source_credential;
        let identity_binding = input.identity_binding;

        let input_forms = KemInputSlotForms::Reissue {
            parameter_set_form: parameter_set.form_descriptor(),
            source_credential_form: source_credential.form_descriptor(),
            source_single_use_scope: source_credential
                .form_descriptor()
                .identity_scope()
                .to_single_use_scope(),
            identity_binding: project_identity_binding_form(&identity_binding),
        };
        if let Err(refusal) = accept_kem_forms(
            &KemAcceptanceDeps {},
            KemAcceptanceParams {
                declaration: self.kem_declaration().clone(),
                plan_params: params.plan_params,
                suite_expectations: None,
            },
            KemAcceptancePayload {
                input_forms,
                single_use_input_form: None,
            },
        ) {
            return Err(Box::new(KemError::from_receipt_form_refusal(
                params.plan_params.operation,
                classify_composition_refusal_slot(&refusal),
                Some(KemUnconsumedInput::Credential(source_credential)),
            )));
        }

        let (reissue_purpose, commit_mode, purpose_wire_code) =
            match params.plan_params.delivery_purpose {
                Some(DeliveryPurpose::Grant) => {
                    if source_credential.admit_holder_assisted_grant().is_err() {
                        return Err(box_reissue_err(
                            C12MpCat5Error::from(C12MpCat5RefusalDetail::InputProductReceipt {
                                operation: KemOperation::Reissue,
                                slot: KemInputSlot::SourceCredential,
                            }),
                            source_credential,
                        ));
                    }
                    (
                        C12MpReissuePurpose::HolderAssistedGrant,
                        SingleUseCommitMode::HolderAssistedGrantEmission,
                        DeliveryPurpose::Grant.wire_code(),
                    )
                }
                Some(DeliveryPurpose::Resale) => (
                    C12MpReissuePurpose::TransferOrResale,
                    SingleUseCommitMode::OutputEmission,
                    DeliveryPurpose::Resale.wire_code(),
                ),
                Some(DeliveryPurpose::Mint | DeliveryPurpose::Replacement) | None => {
                    return Err(Box::new(KemError::from_receipt_form_refusal(
                        params.plan_params.operation,
                        None,
                        Some(KemUnconsumedInput::Credential(source_credential)),
                    )));
                }
            };

        let ps_view = match decode_c12_mp_cat5_parameter_set(KemOperation::Reissue, &parameter_set)
        {
            Ok(view) => view,
            Err(err) => return Err(box_reissue_err(err, source_credential)),
        };

        let deployment_bytes =
            match decode_asset_deployment_bytes(KemOperation::Reissue, &identity_binding) {
                Ok(bytes) => bytes,
                Err(err) => return Err(box_reissue_err(err, source_credential)),
            };

        let cred_view = match decode_c12_mp_cat5_single_use_credential(
            KemOperation::Reissue,
            &source_credential,
        ) {
            Ok(view) => view,
            Err(err) => return Err(box_reissue_err(err, source_credential)),
        };

        let ps_digest_bytes = match decode_digest_bytes(
            KemOperation::Reissue,
            KemInputSlot::ParameterSet,
            &ps_view.parameter_set_digest,
        ) {
            Ok(bytes) => bytes,
            Err(err) => return Err(box_reissue_err(err, source_credential)),
        };
        let cred_digest_bytes = match decode_digest_bytes(
            KemOperation::Reissue,
            KemInputSlot::SourceCredential,
            &cred_view.parameter_set_digest,
        ) {
            Ok(bytes) => bytes,
            Err(err) => return Err(box_reissue_err(err, source_credential)),
        };
        if !digests_ct_eq(&ps_digest_bytes, &cred_digest_bytes) {
            return Err(box_reissue_err(
                C12MpCat5Error::from(C12MpCat5RefusalDetail::CrossSlotBinding {
                    operation: KemOperation::Reissue,
                    relation: KemCrossSlotRelation::MatchingParameterSetDigestAndIdentityScope,
                    slot: KemInputSlot::SourceCredential,
                }),
                source_credential,
            ));
        }

        let verified_pp =
            match self.verify_public_parameters_and_digest(VerifiedPublicParametersInput {
                operation: KemOperation::Reissue,
                idempotency_key,
                view: &ps_view,
            }) {
                Ok(pp) => pp,
                Err(err) => return Err(box_reissue_err(err, source_credential)),
            };

        let unpacked_cred = match self.engine.unpack_credential_e_rest(
            UnpackCredentialERestParams {
                expected_descriptor: self.parameter_descriptor.clone(),
            },
            UnpackCredentialERestPayload {
                secret_wrapper: &cred_view.e_rest,
            },
        ) {
            Ok(out) => out.credential,
            Err(_) => {
                return Err(box_reissue_err(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::AlgebraicInvariant {
                        operation: KemOperation::Reissue,
                        reason: C12MpCat5AlgebraicReason::CredentialHeadReconstruction,
                    }),
                    source_credential,
                ));
            }
        };

        if let Err(check_err) = self.engine.check_credential(
            CheckCredentialParams,
            CheckCredentialPayload {
                public_parameters: &verified_pp.public_parameters,
                credential: &unpacked_cred,
            },
        ) {
            drop(unpacked_cred);
            return Err(box_reissue_err(
                C12MpCat5Error::from(C12MpCat5RefusalDetail::AlgebraicInvariant {
                    operation: KemOperation::Reissue,
                    reason: classify_check_credential_error(&check_err),
                }),
                source_credential,
            ));
        }

        let reissue_coin = match self
            .draw_entropy_coin(DrawEntropyCoinParams {
                parent_key: &idempotency_key,
                child_label: C12_MP_CAT5_CHILD_ENTROPY_REISSUE_LABEL,
                draw_byte_length: C12_MP_CAT5_REISSUE_SEED_BYTES,
                operation: KemOperation::Reissue,
                output_slot: KemOutputSlot::ReissuedCredential,
            })
            .await
        {
            Ok(coin) => coin,
            Err(err) => {
                drop(unpacked_cred);
                return Err(box_reissue_err(err, source_credential));
            }
        };

        let mut reissue_context =
            Vec::with_capacity(3_usize.saturating_add(deployment_bytes.len()));
        reissue_context.push(self.parameter_profile.tag());
        reissue_context.extend_from_slice(&purpose_wire_code.to_le_bytes());
        reissue_context.extend_from_slice(&deployment_bytes);

        let reissued_res = self.engine.reissue(
            ReissueCredentialParams {
                identity_scope: IdentityScope::Asset,
                purpose: reissue_purpose,
            },
            ReissueCredentialPayload {
                public_parameters: &verified_pp.public_parameters,
                credential: &unpacked_cred,
                reissue_coin,
                domain_tag: C12_MP_CAT5_REISSUE_SAMPLER_DOMAIN_TAG,
                transcript_context: &reissue_context,
            },
        );
        reissue_context.zeroize();
        drop(unpacked_cred);
        let reissued = match reissued_res {
            Ok(out) => out,
            Err(_) => {
                return Err(box_reissue_err(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::AlgebraicInvariant {
                        operation: KemOperation::Reissue,
                        reason: C12MpCat5AlgebraicReason::CosetReissueSampling,
                    }),
                    source_credential,
                ));
            }
        };

        let reissued_e_rest = match self.engine.pack_credential_e_rest(
            PackCredentialERestParams,
            PackCredentialERestPayload {
                credential: &reissued.credential,
            },
        ) {
            Ok(out) => out.secret_wrapper,
            Err(_) => {
                drop(reissued);
                return Err(box_reissue_err(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                        operation: KemOperation::Reissue,
                        slot: KemOutputSlot::ReissuedCredential,
                    }),
                    source_credential,
                ));
            }
        };

        let packed_witness = match self.engine.pack_transfer_witness(
            PackTransferWitnessParams,
            PackTransferWitnessPayload {
                transfer_witness: &reissued.transfer_witness,
            },
        ) {
            Ok(out) => out,
            Err(_) => {
                drop(reissued);
                return Err(box_reissue_err(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                        operation: KemOperation::Reissue,
                        slot: KemOutputSlot::ReissueWitness,
                    }),
                    source_credential,
                ));
            }
        };
        drop(reissued);

        let reissued_credential =
            match CredentialProduct::try_new(CredentialProductConstructorParams {
                form_descriptor: CredentialProductFormDescriptor::C12MpCat5Asset,
                view: CredentialView::C12MpCat5Asset(C12MpCredentialMaterialView {
                    parameter_set_digest: verified_pp.parameter_set_digest.clone(),
                    e_rest: reissued_e_rest,
                }),
            }) {
                Ok(prod) => prod,
                Err(_) => {
                    return Err(box_reissue_err(
                        C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                            operation: KemOperation::Reissue,
                            slot: KemOutputSlot::ReissuedCredential,
                        }),
                        source_credential,
                    ));
                }
            };

        let reissue_witness =
            match ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                form_descriptor: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
                view: ReissueWitnessView::C12MpCat5AssetTransfer(
                    C12MpTransferWitnessMaterialView {
                        parameter_set_digest: verified_pp.parameter_set_digest,
                        credential_e_rest: packed_witness.credential_e_rest,
                        coset_perturbation_r: packed_witness.coset_perturbation_r,
                    },
                ),
            }) {
                Ok(prod) => prod,
                Err(_) => {
                    return Err(box_reissue_err(
                        C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                            operation: KemOperation::Reissue,
                            slot: KemOutputSlot::ReissueWitness,
                        }),
                        source_credential,
                    ));
                }
            };

        let source_credential_commit_receipt =
            match source_credential.commit(SingleUseCommitParams { mode: commit_mode }) {
                Ok(receipt) => receipt,
                Err(commit_err) => {
                    return Err(box_reissue_err(
                        C12MpCat5Error::from(C12MpCat5RefusalDetail::SingleUseCustody {
                            operation: KemOperation::Reissue,
                            product_kind: KemSingleUseProductKind::Credential,
                        }),
                        commit_err.into_unconsumed(),
                    ));
                }
            };

        Ok(KemReissueOutput {
            source_credential_commit_receipt,
            reissued_credential,
            reissue_witness,
        })
    }
}

impl IKemPort for C12MpCat5Kem {
    fn setup<'a>(
        &'a self,
        params: KemSetupParams,
        payload: KemSetupPayload,
    ) -> KemSetupCallFuture<'a> {
        self.execute_setup(params, payload)
    }

    fn issue<'a>(
        &'a self,
        params: KemIssueParams,
        payload: KemIssuePayload,
    ) -> KemIssueCallFuture<'a> {
        self.execute_issue(params, payload)
    }

    fn reissue<'a>(
        &'a self,
        params: KemReissueParams,
        payload: KemReissuePayload,
    ) -> KemReissueCallFuture<'a> {
        self.execute_reissue(params, payload)
    }

    fn encapsulate<'a>(
        &'a self,
        params: KemEncapsulateParams,
        payload: KemEncapsulatePayload,
    ) -> KemEncapsulateCallFuture<'a> {
        self.execute_encapsulate(params, payload)
    }

    fn decapsulate<'a>(
        &'a self,
        params: KemDecapsulateParams,
        payload: KemDecapsulatePayload,
    ) -> KemDecapsulateCallFuture<'a> {
        self.execute_decapsulate(params, payload)
    }
}
