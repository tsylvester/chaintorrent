//! Positive five-operation consumer lifecycle verification sourcing genuine member-emitted cryptographic artifacts for [`super::mock_consumer_contract`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::declaration::{KemMemberDeclaration, KemOperation, KemStagePlanParams};
use crate::error::KemDisposition;
use crate::port::{
    KemDecapsulateInput, KemDecapsulateParams, KemDecapsulatePayload, KemEncapsulateInput,
    KemEncapsulateParams, KemEncapsulatePayload, KemIssueInput, KemIssueParams, KemIssuePayload,
    KemReissueInput, KemReissueParams, KemReissuePayload, KemSetupInput, KemSetupParams,
    KemSetupPayload,
};

use super::interface::{
    ConsumerShrinkFailure, ConsumerStepOutcomeReturn, KemConsumerContractCheck,
    KemConsumerContractError, KemContractRegressionCase, KemPortMember, ValidEncapsulateStepReturn,
    ValidIssueStepReturn, ValidReissueStepReturn, ValidSetupStepReturn, ValidUnitStepReturn,
};
use super::mock_malformed_generators::sample_strategy_at_step;
use super::mock_producer_contract_lifecycle::{
    arb_producer_lifecycle_sample, extract_deployment_id,
};

struct ValidLifecycleCtx<'a> {
    member: &'a KemPortMember,
    idempotency_key: StageIdempotencyKey,
    regression: &'a KemContractRegressionCase,
    advanced_all: bool,
}

impl ValidLifecycleCtx<'_> {
    fn fail(&self, disposition: KemDisposition) -> ConsumerShrinkFailure {
        ConsumerShrinkFailure {
            error: KemConsumerContractError::AcceptedTupleRejected {
                check: KemConsumerContractCheck::AcceptedFormsAndRelatedTuplesSucceed,
                disposition,
                minimized_regression: Box::new(self.regression.clone()),
            },
            advanced_all: self.advanced_all,
        }
    }

    async fn setup(
        &self,
        plan_params: KemStagePlanParams,
        input: KemSetupInput,
    ) -> ValidSetupStepReturn {
        self.member
            .setup(
                KemSetupParams { plan_params },
                KemSetupPayload {
                    idempotency_key: self.idempotency_key,
                    input,
                },
            )
            .await
            .map_err(|err| self.fail(err.disposition()))
    }

    async fn issue(
        &self,
        plan_params: KemStagePlanParams,
        input: KemIssueInput,
    ) -> ValidIssueStepReturn {
        self.member
            .issue(
                KemIssueParams { plan_params },
                KemIssuePayload {
                    idempotency_key: self.idempotency_key,
                    input,
                },
            )
            .await
            .map_err(|err| self.fail(err.disposition()))
    }

    async fn reissue(
        &self,
        plan_params: KemStagePlanParams,
        input: KemReissueInput,
    ) -> ValidReissueStepReturn {
        self.member
            .reissue(
                KemReissueParams { plan_params },
                KemReissuePayload {
                    idempotency_key: self.idempotency_key,
                    input,
                },
            )
            .await
            .map_err(|err| self.fail(err.disposition()))
    }

    async fn encapsulate(
        &self,
        plan_params: KemStagePlanParams,
        input: KemEncapsulateInput,
    ) -> ValidEncapsulateStepReturn {
        self.member
            .encapsulate(
                KemEncapsulateParams { plan_params },
                KemEncapsulatePayload {
                    idempotency_key: self.idempotency_key,
                    input,
                },
            )
            .await
            .map_err(|err| self.fail(err.disposition()))
    }

    async fn decapsulate(
        &self,
        plan_params: KemStagePlanParams,
        input: KemDecapsulateInput,
    ) -> ValidUnitStepReturn {
        self.member
            .decapsulate(
                KemDecapsulateParams { plan_params },
                KemDecapsulatePayload {
                    idempotency_key: self.idempotency_key,
                    input,
                },
            )
            .await
            .map(|_| ())
            .map_err(|err| self.fail(err.disposition()))
    }
}

pub(super) async fn execute_valid_lifecycle_case(
    member: &KemPortMember,
    declaration: &KemMemberDeclaration,
    regression: &KemContractRegressionCase,
    idempotency_key: StageIdempotencyKey,
) -> ConsumerStepOutcomeReturn {
    let identifier = declaration.identifier();
    let scope = if declaration.admits_identity_scope(regression.identity_scope) {
        regression.identity_scope
    } else {
        declaration.supported_scopes().as_slice()[0]
    };
    let delivery_purpose = if !declaration.admits_identity_scope(regression.identity_scope)
        && regression.operation == KemOperation::Reissue
        && !scope.admits_holder_assisted_grant()
        && regression.delivery_purpose == Some(DeliveryPurpose::Grant)
    {
        Some(DeliveryPurpose::Resale)
    } else {
        regression.delivery_purpose
    };
    let plan_params = KemStagePlanParams {
        operation: regression.operation,
        identity_scope: scope,
        delivery_purpose,
    };
    let sampled = sample_strategy_at_step(
        arb_producer_lifecycle_sample(identifier, scope),
        regression.sample_seed,
        regression.shrink_step,
    );
    let advanced_all = sampled.advanced_all;
    let sample = sampled.value;
    let ctx = ValidLifecycleCtx {
        member,
        idempotency_key,
        regression,
        advanced_all,
    };

    let setup_plan = KemStagePlanParams {
        operation: KemOperation::Setup,
        identity_scope: scope,
        delivery_purpose: None,
    };
    let mint_plan = KemStagePlanParams {
        operation: KemOperation::Issue,
        identity_scope: scope,
        delivery_purpose: Some(DeliveryPurpose::Mint),
    };
    let resale_plan = KemStagePlanParams {
        operation: KemOperation::Reissue,
        identity_scope: scope,
        delivery_purpose: Some(DeliveryPurpose::Resale),
    };
    let encap_plan = KemStagePlanParams {
        operation: KemOperation::Encapsulate,
        identity_scope: scope,
        delivery_purpose: None,
    };

    match plan_params.operation {
        KemOperation::Setup => {
            ctx.setup(plan_params, sample.setup_input).await?;
        }
        KemOperation::Issue => {
            let setup_out = ctx.setup(setup_plan, sample.setup_input).await?;
            ctx.issue(
                plan_params,
                KemIssueInput {
                    parameter_set: setup_out.parameter_set,
                    issuance_secret: setup_out.issuance_secret,
                    identity_binding: sample.identity_binding,
                },
            )
            .await?;
        }
        KemOperation::Reissue => {
            let setup_out = ctx.setup(setup_plan, sample.setup_input).await?;
            let issue_out = ctx
                .issue(
                    mint_plan,
                    KemIssueInput {
                        parameter_set: setup_out.parameter_set.clone(),
                        issuance_secret: setup_out.issuance_secret,
                        identity_binding: sample.identity_binding.clone(),
                    },
                )
                .await?;
            let source_credential = issue_out
                .issued_credential
                .into_single_use()
                .map_err(|_| ctx.fail(KemDisposition::ValueRefusal))?;
            ctx.reissue(
                plan_params,
                KemReissueInput {
                    parameter_set: setup_out.parameter_set,
                    source_credential,
                    identity_binding: sample.identity_binding,
                },
            )
            .await?;
        }
        KemOperation::Encapsulate => {
            let setup_out = ctx.setup(setup_plan, sample.setup_input).await?;
            ctx.encapsulate(
                plan_params,
                KemEncapsulateInput {
                    parameter_set: setup_out.parameter_set,
                    deployment_id: extract_deployment_id(&sample.identity_binding),
                    coin_source: sample.coin_source,
                },
            )
            .await?;
        }
        KemOperation::Decapsulate => {
            let setup_out = ctx.setup(setup_plan, sample.setup_input).await?;
            let issue_out = ctx
                .issue(
                    mint_plan,
                    KemIssueInput {
                        parameter_set: setup_out.parameter_set.clone(),
                        issuance_secret: setup_out.issuance_secret,
                        identity_binding: sample.identity_binding.clone(),
                    },
                )
                .await?;
            let source_credential = issue_out
                .issued_credential
                .clone()
                .into_single_use()
                .map_err(|_| ctx.fail(KemDisposition::ValueRefusal))?;
            let reissue_out = ctx
                .reissue(
                    resale_plan,
                    KemReissueInput {
                        parameter_set: setup_out.parameter_set.clone(),
                        source_credential,
                        identity_binding: sample.identity_binding.clone(),
                    },
                )
                .await?;
            let encap_out = ctx
                .encapsulate(
                    encap_plan,
                    KemEncapsulateInput {
                        parameter_set: setup_out.parameter_set.clone(),
                        deployment_id: extract_deployment_id(&sample.identity_binding),
                        coin_source: sample.coin_source,
                    },
                )
                .await?;
            for credential in [issue_out.issued_credential, reissue_out.reissued_credential] {
                ctx.decapsulate(
                    plan_params,
                    KemDecapsulateInput {
                        parameter_set: setup_out.parameter_set.clone(),
                        credential,
                        capsule: encap_out.capsule.clone(),
                        identity_binding: sample.identity_binding.clone(),
                    },
                )
                .await?;
            }
        }
    }
    Ok(advanced_all)
}
