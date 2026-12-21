//! `issue` execution for [`super::C12MpCat5Kem`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use kem_port::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, accept_kem_forms,
};
use kem_port::declaration::{
    KemCrossSlotRelation, KemInputSlot, KemInputSlotForms, KemOperation, KemOutputSlot,
};
use kem_port::error::{KemError, KemSingleUseProductKind, KemUnconsumedInput};
use kem_port::port::{KemIssueCallFuture, KemIssueOutput, KemIssueParams, KemIssuePayload};
use lattice_capability::c12_mp_kem::{
    IC12MpKemCapability, IssueCredentialParams, IssueCredentialPayload, PackCredentialERestParams,
    PackCredentialERestPayload, PackIssuanceSecretParams, PackIssuanceSecretPayload,
    PackMintWitnessParams, PackMintWitnessPayload, UnpackIssuanceSecretParams,
    UnpackIssuanceSecretPayload,
};
use protocol_products::credential_forms::{
    C12MpCredentialMaterialView, C12MpIssuanceSecretMaterialView, C12MpMintWitnessMaterialView,
    CredentialProduct, CredentialProductConstructorParams, CredentialProductFormDescriptor,
    CredentialView, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParams, IssuanceSecretView, ReissueWitnessFormDescriptor,
    ReissueWitnessProduct, ReissueWitnessProductConstructorParams, ReissueWitnessView,
};
use tracing::Instrument;
use zeroize::Zeroize;

use crate::error::{C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5RefusalDetail};

use super::collaborators::{
    decode_asset_deployment_bytes, decode_c12_mp_cat5_issuance_secret,
    decode_c12_mp_cat5_parameter_set, decode_digest_bytes, digests_ct_eq,
    project_identity_binding_form,
};
use super::interface::{
    BoxedKemError, C12_MP_CAT5_CHILD_ENTROPY_ISSUE_LABEL, C12_MP_CAT5_ISSUE_SAMPLER_DOMAIN_TAG,
    C12_MP_CAT5_ISSUE_SEED_BYTES, C12MpCat5Kem, DrawEntropyCoinParams, InternalIssueReturn,
    VerifiedPublicParametersInput,
};
use super::telemetry::{
    TelemetryTimer, build_op_span, classify_composition_refusal_slot, emit_err_event, emit_ok_event,
};

fn box_issue_err(err: C12MpCat5Error, issuance_secret: IssuanceSecretProduct) -> BoxedKemError {
    Box::new(err.into_kem_error(Some(KemUnconsumedInput::IssuanceSecret(issuance_secret))))
}

impl C12MpCat5Kem {
    pub(super) fn execute_issue<'a>(
        &'a self,
        params: KemIssueParams,
        payload: KemIssuePayload,
    ) -> KemIssueCallFuture<'a> {
        let span = build_op_span(
            &payload.idempotency_key,
            self.member_identifier(),
            self.parameter_profile,
            KemOperation::Issue,
            params.plan_params,
        );
        Box::pin(
            async move {
                let timer = TelemetryTimer::start();
                let outcome = self.execute_issue_inner(params, payload).await;
                match &outcome {
                    Ok(_) => emit_ok_event(
                        self.member_identifier(),
                        self.parameter_profile,
                        KemOperation::Issue,
                        CredentialProductFormDescriptor::C12MpCat5Asset.name(),
                        timer.elapsed_micros(),
                    ),
                    Err(err) => emit_err_event(
                        self.member_identifier(),
                        self.parameter_profile,
                        KemOperation::Issue,
                        err,
                        timer.elapsed_micros(),
                    ),
                }
                outcome.map_err(|boxed| *boxed)
            }
            .instrument(span),
        )
    }

    async fn execute_issue_inner(
        &self,
        params: KemIssueParams,
        payload: KemIssuePayload,
    ) -> InternalIssueReturn {
        let KemIssuePayload {
            idempotency_key,
            input,
        } = payload;
        let parameter_set = input.parameter_set;
        let issuance_secret = input.issuance_secret;
        let identity_binding = input.identity_binding;

        let input_forms = KemInputSlotForms::Issue {
            parameter_set_form: parameter_set.form_descriptor(),
            issuance_secret_form: issuance_secret.form_descriptor(),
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
                Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
            )));
        }

        let ps_view = match decode_c12_mp_cat5_parameter_set(KemOperation::Issue, &parameter_set) {
            Ok(view) => view,
            Err(err) => return Err(box_issue_err(err, issuance_secret)),
        };

        let deployment_bytes =
            match decode_asset_deployment_bytes(KemOperation::Issue, &identity_binding) {
                Ok(bytes) => bytes,
                Err(err) => return Err(box_issue_err(err, issuance_secret)),
            };

        let is_view =
            match decode_c12_mp_cat5_issuance_secret(KemOperation::Issue, &issuance_secret) {
                Ok(view) => view,
                Err(err) => return Err(box_issue_err(err, issuance_secret)),
            };

        let ps_digest_bytes = match decode_digest_bytes(
            KemOperation::Issue,
            KemInputSlot::ParameterSet,
            &ps_view.parameter_set_digest,
        ) {
            Ok(bytes) => bytes,
            Err(err) => return Err(box_issue_err(err, issuance_secret)),
        };
        let is_digest_bytes = match decode_digest_bytes(
            KemOperation::Issue,
            KemInputSlot::IssuanceSecret,
            &is_view.parameter_set_digest,
        ) {
            Ok(bytes) => bytes,
            Err(err) => return Err(box_issue_err(err, issuance_secret)),
        };
        if !digests_ct_eq(&ps_digest_bytes, &is_digest_bytes) {
            return Err(box_issue_err(
                C12MpCat5Error::from(C12MpCat5RefusalDetail::CrossSlotBinding {
                    operation: KemOperation::Issue,
                    relation: KemCrossSlotRelation::MatchingParameterSetDigestAndIdentityScope,
                    slot: KemInputSlot::IssuanceSecret,
                }),
                issuance_secret,
            ));
        }

        let verified_pp =
            match self.verify_public_parameters_and_digest(VerifiedPublicParametersInput {
                operation: KemOperation::Issue,
                idempotency_key,
                view: &ps_view,
            }) {
                Ok(pp) => pp,
                Err(err) => return Err(box_issue_err(err, issuance_secret)),
            };

        let unpacked_t0 = match self.engine.unpack_issuance_secret(
            UnpackIssuanceSecretParams {
                expected_descriptor: self.parameter_descriptor.clone(),
            },
            UnpackIssuanceSecretPayload {
                secret_wrapper: &is_view.trapdoor_t0,
            },
        ) {
            Ok(out) => out.issuance_secret,
            Err(_) => {
                return Err(box_issue_err(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::AlgebraicInvariant {
                        operation: KemOperation::Issue,
                        reason: C12MpCat5AlgebraicReason::IssuanceTrapdoorGeometry,
                    }),
                    issuance_secret,
                ));
            }
        };

        if unpacked_t0.trapdoor().seed_a_bar()
            != verified_pp.public_parameters.parity_matrix().seed_a_bar()
        {
            drop(unpacked_t0);
            return Err(box_issue_err(
                C12MpCat5Error::from(C12MpCat5RefusalDetail::AlgebraicInvariant {
                    operation: KemOperation::Issue,
                    reason: C12MpCat5AlgebraicReason::IssuanceTrapdoorGeometry,
                }),
                issuance_secret,
            ));
        }

        let issuance_coin = match self
            .draw_entropy_coin(DrawEntropyCoinParams {
                parent_key: &idempotency_key,
                child_label: C12_MP_CAT5_CHILD_ENTROPY_ISSUE_LABEL,
                draw_byte_length: C12_MP_CAT5_ISSUE_SEED_BYTES,
                operation: KemOperation::Issue,
                output_slot: KemOutputSlot::IssuedCredential,
            })
            .await
        {
            Ok(coin) => coin,
            Err(err) => {
                drop(unpacked_t0);
                return Err(box_issue_err(err, issuance_secret));
            }
        };

        let purpose_code = params
            .plan_params
            .delivery_purpose
            .map_or(0_u16, |purpose| purpose.wire_code());
        let mut issue_context = Vec::with_capacity(3_usize.saturating_add(deployment_bytes.len()));
        issue_context.push(self.parameter_profile.tag());
        issue_context.extend_from_slice(&purpose_code.to_le_bytes());
        issue_context.extend_from_slice(&deployment_bytes);

        let issued_res = self.engine.issue(
            IssueCredentialParams,
            IssueCredentialPayload {
                public_parameters: &verified_pp.public_parameters,
                issuance_secret: &unpacked_t0,
                issuance_coin,
                domain_tag: C12_MP_CAT5_ISSUE_SAMPLER_DOMAIN_TAG,
                transcript_context: &issue_context,
            },
        );
        issue_context.zeroize();
        let issued = match issued_res {
            Ok(out) => out,
            Err(_) => {
                drop(unpacked_t0);
                return Err(box_issue_err(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::AlgebraicInvariant {
                        operation: KemOperation::Issue,
                        reason: C12MpCat5AlgebraicReason::PreimageGaussianSampling,
                    }),
                    issuance_secret,
                ));
            }
        };

        let retained_t0_wrapper = match self.engine.pack_issuance_secret(
            PackIssuanceSecretParams,
            PackIssuanceSecretPayload {
                issuance_secret: &unpacked_t0,
            },
        ) {
            Ok(out) => out.secret_wrapper,
            Err(_) => {
                drop(unpacked_t0);
                drop(issued);
                return Err(box_issue_err(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                        operation: KemOperation::Issue,
                        slot: KemOutputSlot::RetainedIssuanceSecret,
                    }),
                    issuance_secret,
                ));
            }
        };
        drop(unpacked_t0);

        let cred_wrapper = match self.engine.pack_credential_e_rest(
            PackCredentialERestParams,
            PackCredentialERestPayload {
                credential: &issued.credential,
            },
        ) {
            Ok(out) => out.secret_wrapper,
            Err(_) => {
                drop(issued);
                return Err(box_issue_err(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                        operation: KemOperation::Issue,
                        slot: KemOutputSlot::IssuedCredential,
                    }),
                    issuance_secret,
                ));
            }
        };

        let mint_wit_wrapper = match self.engine.pack_mint_witness(
            PackMintWitnessParams,
            PackMintWitnessPayload {
                mint_witness: &issued.mint_witness,
            },
        ) {
            Ok(out) => out.credential_e_rest,
            Err(_) => {
                drop(issued);
                return Err(box_issue_err(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                        operation: KemOperation::Issue,
                        slot: KemOutputSlot::ReissueWitness,
                    }),
                    issuance_secret,
                ));
            }
        };
        drop(issued);

        let retained_issuance_secret =
            match IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
                form_descriptor: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                view: IssuanceSecretView::C12MpCat5Asset(C12MpIssuanceSecretMaterialView {
                    parameter_set_digest: verified_pp.parameter_set_digest.clone(),
                    trapdoor_t0: retained_t0_wrapper,
                }),
            }) {
                Ok(prod) => prod,
                Err(_) => {
                    return Err(box_issue_err(
                        C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                            operation: KemOperation::Issue,
                            slot: KemOutputSlot::RetainedIssuanceSecret,
                        }),
                        issuance_secret,
                    ));
                }
            };

        let issued_credential =
            match CredentialProduct::try_new(CredentialProductConstructorParams {
                form_descriptor: CredentialProductFormDescriptor::C12MpCat5Asset,
                view: CredentialView::C12MpCat5Asset(C12MpCredentialMaterialView {
                    parameter_set_digest: verified_pp.parameter_set_digest.clone(),
                    e_rest: cred_wrapper,
                }),
            }) {
                Ok(prod) => prod,
                Err(_) => {
                    return Err(box_issue_err(
                        C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                            operation: KemOperation::Issue,
                            slot: KemOutputSlot::IssuedCredential,
                        }),
                        issuance_secret,
                    ));
                }
            };

        let reissue_witness =
            match ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                form_descriptor: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                view: ReissueWitnessView::C12MpCat5AssetMint(C12MpMintWitnessMaterialView {
                    parameter_set_digest: verified_pp.parameter_set_digest,
                    credential_e_rest: mint_wit_wrapper,
                }),
            }) {
                Ok(prod) => prod,
                Err(_) => {
                    return Err(box_issue_err(
                        C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                            operation: KemOperation::Issue,
                            slot: KemOutputSlot::ReissueWitness,
                        }),
                        issuance_secret,
                    ));
                }
            };

        let issuance_secret_commit_receipt = match issuance_secret.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                return Err(box_issue_err(
                    C12MpCat5Error::from(C12MpCat5RefusalDetail::SingleUseCustody {
                        operation: KemOperation::Issue,
                        product_kind: KemSingleUseProductKind::IssuanceSecret,
                    }),
                    commit_err.into_unconsumed(),
                ));
            }
        };

        Ok(KemIssueOutput {
            issuance_secret_commit_receipt,
            retained_issuance_secret,
            issued_credential,
            reissue_witness,
        })
    }
}
