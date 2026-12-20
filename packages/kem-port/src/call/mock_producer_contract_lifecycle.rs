//! Five-operation single-round producer lifecycle verification for [`super::mock_producer_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use protocol_products::credential_forms::{
    CredentialProductReceiptParams, IdentityScope, IssuanceSecretProductReceiptParams,
    ParameterSetProductReceiptParams, ReissueWitnessProductReceiptParams, WitnessOrigin,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigestReceiptParams};
use protocol_products::piece_geometry::{GroupIndex, GroupIndexConstructorParams, MAX_GROUP_INDEX};

use crate::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, accept_kem_forms,
};
use crate::declaration::{
    KemIdentifier, KemInputSlotForms, KemMemberDeclaration, KemOperation, KemOutputSlot,
    KemOutputSlotForms, KemStagePlanParams,
};
use crate::error::KemError;
use crate::port::{
    KemEncapsulateCoinSource, KemIdentityBinding, KemIssueInput, KemPortInput, KemPortOutput,
    KemPublisherCapsuleSeed, KemSetupInput,
};

use super::interface::{
    KemCallDeps, KemCallParams, KemCallPayload, KemContractCaseKind, KemContractRegressionCase,
    KemInvocationEnvelope, KemProducerContractCheck, KemProducerContractError,
    ProducerExpectedOutputsReturn, ProducerInvokeReturn, ProducerSetupAndIssueReturn,
    ProducerShrinkFailure, SetupAndIssueArtifacts,
};
use super::mock_generators::{
    arb_kem_identity_binding_for_member_scope, arb_kem_setup_input, arb_publisher_seed_wrapper,
};
use super::mock_member_port::project_binding_form;

#[derive(Debug)]
pub(super) struct ProducerLifecycleSample {
    pub(super) setup_input: KemSetupInput,
    pub(super) identity_binding: KemIdentityBinding,
    pub(super) coin_source: KemEncapsulateCoinSource,
}

pub(super) fn extract_deployment_id(binding: &KemIdentityBinding) -> DeploymentId {
    match binding {
        KemIdentityBinding::AssetDeployment(asset) => asset.deployment_id.clone(),
        KemIdentityBinding::EntitlementToken(entitlement) => entitlement.deployment_id.clone(),
    }
}

pub(super) fn arb_producer_lifecycle_sample(
    identifier: KemIdentifier,
    identity_scope: IdentityScope,
) -> BoxedStrategy<ProducerLifecycleSample> {
    let coin_strategy = prop_oneof![
        Just(KemEncapsulateCoinSource::FreshEntropy),
        (
            arb_publisher_seed_wrapper(),
            prop_oneof![
                Just(0_u64),
                Just(1_u64),
                Just(MAX_GROUP_INDEX),
                0_u64..=1024_u64
            ],
        )
            .prop_map(|(asset_derivation_seed, index)| {
                let piece_group_index = GroupIndex::try_new(GroupIndexConstructorParams { index })
                    .expect("bounded GroupIndex constructs validly");
                KemEncapsulateCoinSource::PublisherDerived(KemPublisherCapsuleSeed {
                    asset_derivation_seed,
                    piece_group_index,
                })
            }),
    ];
    (
        arb_kem_setup_input(),
        arb_kem_identity_binding_for_member_scope(identifier, identity_scope),
        coin_strategy,
    )
        .prop_map(
            |(setup_input, identity_binding, coin_source)| ProducerLifecycleSample {
                setup_input,
                identity_binding,
                coin_source,
            },
        )
        .boxed()
}

pub(super) struct ProducerRoundCtx<'a> {
    pub(super) call_deps: &'a KemCallDeps,
    pub(super) declaration: &'a KemMemberDeclaration,
    pub(super) identifier: KemIdentifier,
    pub(super) identity_scope: IdentityScope,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) sample_seed: u64,
    pub(super) shrink_step: u32,
    pub(super) advanced_all: bool,
}

impl ProducerRoundCtx<'_> {
    pub(super) fn reg(
        &self,
        operation: KemOperation,
        delivery_purpose: Option<DeliveryPurpose>,
    ) -> Box<KemContractRegressionCase> {
        Box::new(KemContractRegressionCase {
            case_kind: KemContractCaseKind::ValidLifecycleAndRelatedTuples,
            operation,
            identity_scope: self.identity_scope,
            delivery_purpose,
            target_slot: None,
            sample_seed: self.sample_seed,
            shrink_step: self.shrink_step,
        })
    }

    pub(super) fn fail_conformance(
        &self,
        check: KemProducerContractCheck,
        output_slot: KemOutputSlot,
        operation: KemOperation,
        purpose: Option<DeliveryPurpose>,
    ) -> ProducerShrinkFailure {
        ProducerShrinkFailure {
            error: KemProducerContractError::OutputReceiptConformanceFailed {
                check,
                output_slot,
                minimized_regression: self.reg(operation, purpose),
            },
            advanced_all: self.advanced_all,
        }
    }

    pub(super) fn fail_provenance(
        &self,
        check: KemProducerContractCheck,
        output_slot: KemOutputSlot,
        operation: KemOperation,
        purpose: Option<DeliveryPurpose>,
    ) -> ProducerShrinkFailure {
        ProducerShrinkFailure {
            error: KemProducerContractError::CrossSlotProvenanceViolation {
                check,
                output_slot,
                minimized_regression: self.reg(operation, purpose),
            },
            advanced_all: self.advanced_all,
        }
    }

    fn fail_call(
        &self,
        check: KemProducerContractCheck,
        err: &KemError,
        operation: KemOperation,
        purpose: Option<DeliveryPurpose>,
    ) -> ProducerShrinkFailure {
        ProducerShrinkFailure {
            error: KemProducerContractError::UnexpectedCallFailure {
                check,
                disposition: err.disposition(),
                minimized_regression: self.reg(operation, purpose),
            },
            advanced_all: self.advanced_all,
        }
    }

    pub(super) fn expected_outputs(
        &self,
        plan_params: KemStagePlanParams,
        input_forms: KemInputSlotForms,
        check: KemProducerContractCheck,
    ) -> ProducerExpectedOutputsReturn {
        accept_kem_forms(
            &KemAcceptanceDeps {},
            KemAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params,
                suite_expectations: None,
            },
            KemAcceptancePayload {
                input_forms,
                single_use_input_form: None,
            },
        )
        .map_err(|refusal| ProducerShrinkFailure {
            error: KemProducerContractError::AcceptanceComputationFailed { check, refusal },
            advanced_all: self.advanced_all,
        })
    }

    pub(super) async fn invoke(
        &self,
        plan_params: KemStagePlanParams,
        input: KemPortInput,
        check: KemProducerContractCheck,
    ) -> ProducerInvokeReturn {
        super::call_kem(
            self.call_deps,
            KemCallParams {
                identifier: self.identifier,
                plan_params,
            },
            KemCallPayload {
                idempotency_key: self.idempotency_key,
                envelope: KemInvocationEnvelope::Fresh(input),
            },
        )
        .await
        .map_err(|err| {
            self.fail_call(
                check,
                &err,
                plan_params.operation,
                plan_params.delivery_purpose,
            )
        })
    }
}

pub(super) async fn run_setup_and_issue_checks(
    ctx: &ProducerRoundCtx<'_>,
    setup_input: KemSetupInput,
    identity_binding: &KemIdentityBinding,
) -> ProducerSetupAndIssueReturn {
    let setup_check = KemProducerContractCheck::SetupEmitsConformingProducts;
    let setup_plan = KemStagePlanParams {
        operation: KemOperation::Setup,
        identity_scope: ctx.identity_scope,
        delivery_purpose: None,
    };
    let KemOutputSlotForms::Setup {
        parameter_set_form,
        issuance_secret_form,
        parameter_set_digest_form,
    } = ctx.expected_outputs(setup_plan, KemInputSlotForms::Setup, setup_check)?
    else {
        return Err(ctx.fail_provenance(
            setup_check,
            KemOutputSlot::ParameterSet,
            KemOperation::Setup,
            None,
        ));
    };
    let KemPortOutput::Setup(setup_out) = ctx
        .invoke(setup_plan, KemPortInput::Setup(setup_input), setup_check)
        .await?
    else {
        return Err(ctx.fail_conformance(
            setup_check,
            KemOutputSlot::ParameterSet,
            KemOperation::Setup,
            None,
        ));
    };
    let ps_view = setup_out
        .parameter_set
        .decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: parameter_set_form,
        })
        .map_err(|_| {
            ctx.fail_conformance(
                setup_check,
                KemOutputSlot::ParameterSet,
                KemOperation::Setup,
                None,
            )
        })?;
    let is_view = setup_out
        .issuance_secret
        .decode_receipt(IssuanceSecretProductReceiptParams {
            accepted_form: issuance_secret_form,
        })
        .map_err(|_| {
            ctx.fail_conformance(
                setup_check,
                KemOutputSlot::IssuanceSecret,
                KemOperation::Setup,
                None,
            )
        })?;
    setup_out
        .parameter_set_digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: parameter_set_digest_form,
        })
        .map_err(|_| {
            ctx.fail_conformance(
                setup_check,
                KemOutputSlot::ParameterSetDigest,
                KemOperation::Setup,
                None,
            )
        })?;
    let setup_digest = setup_out.parameter_set_digest;
    if ps_view.parameter_set_digest() != &setup_digest {
        return Err(ctx.fail_provenance(
            setup_check,
            KemOutputSlot::ParameterSet,
            KemOperation::Setup,
            None,
        ));
    }
    if setup_out.issuance_secret.expose_for_custody().is_err()
        || is_view.parameter_set_digest() != &setup_digest
    {
        return Err(ctx.fail_provenance(
            setup_check,
            KemOutputSlot::IssuanceSecret,
            KemOperation::Setup,
            None,
        ));
    }

    let issue_check = KemProducerContractCheck::IssueEmitsConformingProductsAndRetainsSecret;
    let mut current_secret = setup_out.issuance_secret;
    let mut primary_credential = None;
    for purpose in [DeliveryPurpose::Mint, DeliveryPurpose::Replacement] {
        let issue_plan = KemStagePlanParams {
            operation: KemOperation::Issue,
            identity_scope: ctx.identity_scope,
            delivery_purpose: Some(purpose),
        };
        let KemOutputSlotForms::Issue {
            retained_issuance_secret_form,
            issued_credential_form,
            reissue_witness_form,
        } = ctx.expected_outputs(
            issue_plan,
            KemInputSlotForms::Issue {
                parameter_set_form: setup_out.parameter_set.form_descriptor(),
                issuance_secret_form: current_secret.form_descriptor(),
                identity_binding: project_binding_form(identity_binding),
            },
            issue_check,
        )?
        else {
            return Err(ctx.fail_provenance(
                issue_check,
                KemOutputSlot::IssuedCredential,
                KemOperation::Issue,
                Some(purpose),
            ));
        };
        let KemPortOutput::Issue(issue_out) = ctx
            .invoke(
                issue_plan,
                KemPortInput::Issue(KemIssueInput {
                    parameter_set: setup_out.parameter_set.clone(),
                    issuance_secret: current_secret,
                    identity_binding: identity_binding.clone(),
                }),
                issue_check,
            )
            .await?
        else {
            return Err(ctx.fail_conformance(
                issue_check,
                KemOutputSlot::IssuedCredential,
                KemOperation::Issue,
                Some(purpose),
            ));
        };
        let retained_view = issue_out
            .retained_issuance_secret
            .decode_receipt(IssuanceSecretProductReceiptParams {
                accepted_form: retained_issuance_secret_form,
            })
            .map_err(|_| {
                ctx.fail_conformance(
                    issue_check,
                    KemOutputSlot::RetainedIssuanceSecret,
                    KemOperation::Issue,
                    Some(purpose),
                )
            })?;
        let cred_view = issue_out
            .issued_credential
            .decode_receipt(CredentialProductReceiptParams {
                accepted_form: issued_credential_form,
            })
            .map_err(|_| {
                ctx.fail_conformance(
                    issue_check,
                    KemOutputSlot::IssuedCredential,
                    KemOperation::Issue,
                    Some(purpose),
                )
            })?;
        let witness_view = issue_out
            .reissue_witness
            .decode_receipt(ReissueWitnessProductReceiptParams {
                accepted_form: reissue_witness_form,
            })
            .map_err(|_| {
                ctx.fail_conformance(
                    issue_check,
                    KemOutputSlot::ReissueWitness,
                    KemOperation::Issue,
                    Some(purpose),
                )
            })?;
        if issue_out.issuance_secret_commit_receipt.commit_mode
            != SingleUseCommitMode::OutputEmission
            || issue_out
                .retained_issuance_secret
                .expose_for_custody()
                .is_err()
            || retained_view.parameter_set_digest() != &setup_digest
        {
            return Err(ctx.fail_provenance(
                issue_check,
                KemOutputSlot::RetainedIssuanceSecret,
                KemOperation::Issue,
                Some(purpose),
            ));
        }
        if issue_out.issued_credential.expose_for_custody().is_ok()
            || cred_view.parameter_set_digest() != &setup_digest
        {
            return Err(ctx.fail_provenance(
                issue_check,
                KemOutputSlot::IssuedCredential,
                KemOperation::Issue,
                Some(purpose),
            ));
        }
        if issue_out.reissue_witness.expose_for_custody().is_ok()
            || issue_out.reissue_witness.form_descriptor().witness_origin()
                != WitnessOrigin::MintIssuance
            || witness_view.parameter_set_digest() != &setup_digest
        {
            return Err(ctx.fail_provenance(
                issue_check,
                KemOutputSlot::ReissueWitness,
                KemOperation::Issue,
                Some(purpose),
            ));
        }
        current_secret = issue_out.retained_issuance_secret;
        primary_credential = Some(issue_out.issued_credential);
    }
    Ok(SetupAndIssueArtifacts {
        parameter_set: setup_out.parameter_set,
        setup_digest,
        issued_credential: primary_credential.expect("Mint and Replacement loop executes twice"),
    })
}
