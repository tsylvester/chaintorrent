//! In-folder reference `IEnvelopePort` test implementation exercising real `accept_envelope`, receipt decoding, single-use `WrapCoinsProduct` commit and move recovery, and targeted fault injection for contract-runner tests.

#![allow(clippy::expect_used)]

use std::future::{pending, ready};
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams, PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyProductConstructorParamsOverrides,
    PopStatementProductConstructorParamsOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, build_envelope_public_key_product,
    build_envelope_secret_key_product, build_pop_statement_product, build_wrap_coins_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentReceiptParams,
};

use crate::acceptance::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope,
};
use crate::declaration::{
    EnvelopeIdentifier, EnvelopeMemberDeclaration,
    EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperation, EnvelopeOutputForms,
    EnvelopeStagePlanParams, build_envelope_member_declaration,
};
use crate::error::{
    EnvelopeDisposition, EnvelopeError, EnvelopeErrorCause, EnvelopeErrorConstructorParams,
    EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams, EnvelopeReceiptRefusalReason,
    EnvelopeSlotFormMismatch, EnvelopeUnconsumedSingleUseInputs,
    SampleEnvelopeMemberErrorOverrides, build_sample_envelope_member_error,
};
use crate::port::{
    EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation,
    EnvelopeGenerateKeysOutput, EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload,
    EnvelopeGenerateKeysPlanParams, EnvelopeUnwrapCallFuture, EnvelopeUnwrapInvocation,
    EnvelopeUnwrapParams, EnvelopeUnwrapPayload, EnvelopeUnwrapPlanParams,
    EnvelopeVerifyPopCallFuture, EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload,
    EnvelopeWrapCallFuture, EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapParams,
    EnvelopeWrapPayload, EnvelopeWrapPlanParams, IEnvelopePort, PairwiseGenerateKeysOutput,
    RecipientGenerateKeysOutput,
};

use super::{EnvelopeCallDeps, EnvelopeMemberMap, EnvelopePortHandle};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum TestPortFaultMode {
    Compliant,
    NeverResolve,
    FailAcceptedCall,
    WrongGenerateKeysRole,
    CorruptGeneratedPublicKeyForm,
    WrongVerifiedPopDescriptor,
    WrongWrapCommitMode,
    PairwiseUnwrapHolderSeedCustodyViolation,
    AcceptAllNegativeCalls,
    PreEffectFailureOnNegativeCalls,
    DropRecoveredWrapCoins,
    CorruptRecoveredWrapCoins,
}

pub(super) struct TestConcreteEnvelopePort {
    pub(super) declaration: EnvelopeMemberDeclaration,
    pub(super) fault_mode: TestPortFaultMode,
}

impl TestConcreteEnvelopePort {
    pub(super) fn new_handle(
        identifier: EnvelopeIdentifier,
        fault_mode: TestPortFaultMode,
    ) -> EnvelopePortHandle {
        let declaration = build_envelope_member_declaration(
            EnvelopeMemberDeclarationConstructorParamsOverrides {
                identifier: Some(identifier),
                ..EnvelopeMemberDeclarationConstructorParamsOverrides::default()
            },
        );
        Arc::new(Self {
            declaration,
            fault_mode,
        })
    }

    pub(super) fn build_deps_for(
        identifier: EnvelopeIdentifier,
        fault_mode: TestPortFaultMode,
    ) -> EnvelopeCallDeps {
        let mut members = EnvelopeMemberMap::new();
        members.insert(identifier, Self::new_handle(identifier, fault_mode));
        EnvelopeCallDeps { members }
    }

    fn apply_recovery_fault(
        &self,
        unconsumed: EnvelopeUnconsumedSingleUseInputs,
    ) -> EnvelopeUnconsumedSingleUseInputs {
        match self.fault_mode {
            TestPortFaultMode::DropRecoveredWrapCoins => EnvelopeUnconsumedSingleUseInputs::empty(),
            TestPortFaultMode::CorruptRecoveredWrapCoins => match unconsumed.wrap_coins_form() {
                Some(form) => {
                    let alt_form = if form == WrapCoinsFormDescriptor::C12MpCat5AssetMlwe {
                        WrapCoinsFormDescriptor::C12MpCat3AssetMlwe
                    } else {
                        WrapCoinsFormDescriptor::C12MpCat5AssetMlwe
                    };
                    EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(alt_form),
                            view: None,
                        },
                    ))
                }
                None => unconsumed,
            },
            TestPortFaultMode::Compliant
            | TestPortFaultMode::NeverResolve
            | TestPortFaultMode::FailAcceptedCall
            | TestPortFaultMode::WrongGenerateKeysRole
            | TestPortFaultMode::CorruptGeneratedPublicKeyForm
            | TestPortFaultMode::WrongVerifiedPopDescriptor
            | TestPortFaultMode::WrongWrapCommitMode
            | TestPortFaultMode::PairwiseUnwrapHolderSeedCustodyViolation
            | TestPortFaultMode::AcceptAllNegativeCalls
            | TestPortFaultMode::PreEffectFailureOnNegativeCalls => unconsumed,
        }
    }

    pub(super) fn receipt_refusal_err(
        &self,
        reason: EnvelopeReceiptRefusalReason,
        unconsumed: EnvelopeUnconsumedSingleUseInputs,
    ) -> EnvelopeError {
        let adjusted = self.apply_recovery_fault(unconsumed);
        if self.fault_mode == TestPortFaultMode::PreEffectFailureOnNegativeCalls {
            return EnvelopeError::new(EnvelopeInfallibleErrorParams::PreEffectFailure {
                cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason },
                unconsumed_single_use_inputs: adjusted,
            });
        }
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason },
            unconsumed_single_use_inputs: adjusted,
        })
    }

    pub(super) fn member_decode_err<E: std::error::Error + Send + Sync + 'static>(
        &self,
        err: E,
        unconsumed: EnvelopeUnconsumedSingleUseInputs,
    ) -> EnvelopeError {
        let adjusted = self.apply_recovery_fault(unconsumed);
        if self.fault_mode == TestPortFaultMode::PreEffectFailureOnNegativeCalls {
            return EnvelopeError::try_new(EnvelopeErrorConstructorParams {
                disposition: EnvelopeDisposition::PreEffectFailure,
                cause: EnvelopeErrorCause::from_member_error(err),
                unconsumed_single_use_inputs: adjusted,
            })
            .expect("PreEffectFailure admits unconsumed single-use recovery");
        }
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(err)),
            unconsumed_single_use_inputs: adjusted,
        })
    }

    pub(super) fn forced_member_failure(&self, operation: EnvelopeOperation) -> EnvelopeError {
        let sample = build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(self.declaration.identifier()),
            operation: Some(operation),
        });
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(sample)),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    }

    pub(super) fn refusal_reason_for_plan(
        &self,
        operation: EnvelopeOperation,
    ) -> EnvelopeReceiptRefusalReason {
        let _ = operation;
        EnvelopeReceiptRefusalReason::SlotFormMismatch {
            mismatch: EnvelopeSlotFormMismatch::KeyGenerationSeed(
                SecretFormDescriptor::HolderSeed {
                    declared_byte_length: 32,
                },
            ),
            violated_relation: None,
        }
    }

    fn canned_generate_keys_output(&self) -> EnvelopeGenerateKeysOutput {
        EnvelopeGenerateKeysOutput::RecipientDelivery(RecipientGenerateKeysOutput {
            generated_public_key: build_envelope_public_key_product(
                EnvelopePublicKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(self.declaration.public_key_form()),
                    view: None,
                },
            ),
            generated_secret_key: build_envelope_secret_key_product(
                EnvelopeSecretKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(self.declaration.secret_key_form()),
                    view: None,
                },
            ),
            registration_pop: build_pop_statement_product(
                PopStatementProductConstructorParamsOverrides {
                    form_descriptor: Some(self.declaration.pop_statement_form()),
                    view: None,
                },
            ),
        })
    }
}

impl IEnvelopePort for TestConcreteEnvelopePort {
    fn generate_keys<'a>(
        &'a self,
        params: EnvelopeGenerateKeysParams,
        payload: EnvelopeGenerateKeysPayload,
    ) -> EnvelopeGenerateKeysCallFuture<'a> {
        if self.fault_mode == TestPortFaultMode::NeverResolve {
            return Box::pin(pending());
        }
        if self.fault_mode == TestPortFaultMode::FailAcceptedCall {
            return Box::pin(ready(Err(
                self.forced_member_failure(EnvelopeOperation::GenerateKeys)
            )));
        }
        let stage_plan = match params.plan_params {
            EnvelopeGenerateKeysPlanParams::RecipientDelivery(p) => {
                EnvelopeStagePlanParams::RecipientGenerateKeys(p)
            }
            EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(p) => {
                EnvelopeStagePlanParams::PairwiseGenerateKeys(p)
            }
        };
        let EnvelopeGenerateKeysInvocation::Fresh(gen_input) = payload.invocation else {
            if self.fault_mode == TestPortFaultMode::AcceptAllNegativeCalls {
                return Box::pin(ready(Ok(self.canned_generate_keys_output())));
            }
            return Box::pin(ready(Err(self.receipt_refusal_err(
                EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::GenerateKeys,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ))));
        };

        let call_in = super::EnvelopeCallInput::GenerateKeys(gen_input);
        let accepted = accept_envelope(
            &EnvelopeAcceptanceDeps,
            EnvelopeAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: stage_plan,
            },
            EnvelopeAcceptancePayload {
                input_forms: call_in.input_forms(),
            },
        );
        let Ok(output_forms) = accepted else {
            if self.fault_mode == TestPortFaultMode::AcceptAllNegativeCalls {
                return Box::pin(ready(Ok(self.canned_generate_keys_output())));
            }
            return Box::pin(ready(Err(self.receipt_refusal_err(
                self.refusal_reason_for_plan(EnvelopeOperation::GenerateKeys),
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ))));
        };

        let super::EnvelopeCallInput::GenerateKeys(gen_input) = call_in else {
            return Box::pin(ready(Err(
                self.forced_member_failure(EnvelopeOperation::GenerateKeys)
            )));
        };

        match (stage_plan, gen_input, output_forms) {
            (
                EnvelopeStagePlanParams::RecipientGenerateKeys(plan),
                EnvelopeGenerateKeysInput::RecipientDelivery(rec),
                EnvelopeOutputForms::RecipientGenerateKeys(forms),
            ) => {
                if let Err(e) =
                    rec.compatibility_suite
                        .decode_receipt(CompatibilitySuiteIdReceiptParams {
                            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                        })
                {
                    if self.fault_mode == TestPortFaultMode::AcceptAllNegativeCalls {
                        return Box::pin(ready(Ok(self.canned_generate_keys_output())));
                    }
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                if let Err(e) = rec
                    .recipient_principal
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: plan.chain_forms.principal_form(),
                    })
                {
                    if self.fault_mode == TestPortFaultMode::AcceptAllNegativeCalls {
                        return Box::pin(ready(Ok(self.canned_generate_keys_output())));
                    }
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                if let Err(e) =
                    rec.signer_key_commitment
                        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                            accepted_form: plan.signer_commitment_form,
                        })
                {
                    if self.fault_mode == TestPortFaultMode::AcceptAllNegativeCalls {
                        return Box::pin(ready(Ok(self.canned_generate_keys_output())));
                    }
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                if self.fault_mode == TestPortFaultMode::WrongGenerateKeysRole {
                    return Box::pin(ready(Ok(
                        EnvelopeGenerateKeysOutput::PairwiseDevicePairing(
                            PairwiseGenerateKeysOutput {
                                generated_public_key: build_envelope_public_key_product(
                                    EnvelopePublicKeyProductConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                                        ),
                                        view: None,
                                    },
                                ),
                                generated_secret_key: build_envelope_secret_key_product(
                                    EnvelopeSecretKeyProductConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            crate::declaration::EnvelopeIdentifier::MlKem1024
                                                .secret_key_form(),
                                        ),
                                        view: None,
                                    },
                                ),
                            },
                        ),
                    )));
                }
                let pk_form = if self.fault_mode == TestPortFaultMode::CorruptGeneratedPublicKeyForm
                {
                    EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
                } else {
                    forms.public_key_form
                };
                Box::pin(ready(Ok(EnvelopeGenerateKeysOutput::RecipientDelivery(
                    RecipientGenerateKeysOutput {
                        generated_public_key: build_envelope_public_key_product(
                            EnvelopePublicKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(pk_form),
                                view: None,
                            },
                        ),
                        generated_secret_key: build_envelope_secret_key_product(
                            EnvelopeSecretKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(forms.secret_key_form),
                                view: None,
                            },
                        ),
                        registration_pop: build_pop_statement_product(
                            PopStatementProductConstructorParamsOverrides {
                                form_descriptor: Some(forms.pop_statement_form),
                                view: None,
                            },
                        ),
                    },
                ))))
            }
            (
                EnvelopeStagePlanParams::PairwiseGenerateKeys(_plan),
                EnvelopeGenerateKeysInput::PairwiseDevicePairing(pw),
                EnvelopeOutputForms::PairwiseGenerateKeys(forms),
            ) => {
                if let Err(e) = pw
                    .reader_pq_anchor
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    })
                {
                    if self.fault_mode == TestPortFaultMode::AcceptAllNegativeCalls {
                        return Box::pin(ready(Ok(self.canned_generate_keys_output())));
                    }
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                let pk_form = if self.fault_mode == TestPortFaultMode::CorruptGeneratedPublicKeyForm
                {
                    EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
                } else {
                    forms.public_key_form
                };
                Box::pin(ready(Ok(
                    EnvelopeGenerateKeysOutput::PairwiseDevicePairing(PairwiseGenerateKeysOutput {
                        generated_public_key: build_envelope_public_key_product(
                            EnvelopePublicKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(pk_form),
                                view: None,
                            },
                        ),
                        generated_secret_key: build_envelope_secret_key_product(
                            EnvelopeSecretKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(forms.secret_key_form),
                                view: None,
                            },
                        ),
                    }),
                )))
            }
            (
                EnvelopeStagePlanParams::RecipientGenerateKeys(_)
                | EnvelopeStagePlanParams::PairwiseGenerateKeys(_)
                | EnvelopeStagePlanParams::RecipientVerifyPop(_)
                | EnvelopeStagePlanParams::PairwiseVerifyPop(_)
                | EnvelopeStagePlanParams::RecipientWrap(_)
                | EnvelopeStagePlanParams::PairwiseWrap(_)
                | EnvelopeStagePlanParams::RecipientUnwrap(_)
                | EnvelopeStagePlanParams::PairwiseUnwrap(_),
                EnvelopeGenerateKeysInput::RecipientDelivery(_)
                | EnvelopeGenerateKeysInput::PairwiseDevicePairing(_),
                EnvelopeOutputForms::RecipientGenerateKeys(_)
                | EnvelopeOutputForms::PairwiseGenerateKeys(_)
                | EnvelopeOutputForms::RecipientVerifyPop(_)
                | EnvelopeOutputForms::PairwiseVerifyPop(_)
                | EnvelopeOutputForms::RecipientWrap(_)
                | EnvelopeOutputForms::PairwiseWrap(_)
                | EnvelopeOutputForms::RecipientUnwrap(_)
                | EnvelopeOutputForms::PairwiseUnwrap(_),
            ) => Box::pin(ready(Err(
                self.forced_member_failure(EnvelopeOperation::GenerateKeys)
            ))),
        }
    }

    fn verify_pop<'a>(
        &'a self,
        params: EnvelopeVerifyPopParams,
        payload: EnvelopeVerifyPopPayload,
    ) -> EnvelopeVerifyPopCallFuture<'a> {
        self.execute_verify_pop(params, payload)
    }

    fn wrap<'a>(
        &'a self,
        params: EnvelopeWrapParams,
        payload: EnvelopeWrapPayload,
    ) -> EnvelopeWrapCallFuture<'a> {
        if self.fault_mode == TestPortFaultMode::NeverResolve {
            return Box::pin(pending());
        }
        let stage_plan = match params.plan_params {
            EnvelopeWrapPlanParams::RecipientDelivery(p) => {
                EnvelopeStagePlanParams::RecipientWrap(p)
            }
            EnvelopeWrapPlanParams::PairwiseDevicePairing(p) => {
                EnvelopeStagePlanParams::PairwiseWrap(p)
            }
        };
        let EnvelopeWrapInvocation::Fresh(boxed_wrap) = payload.invocation else {
            return Box::pin(ready(Err(self.receipt_refusal_err(
                EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::Wrap,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ))));
        };
        if self.fault_mode == TestPortFaultMode::FailAcceptedCall {
            let unconsumed = match *boxed_wrap {
                EnvelopeWrapInput::RecipientDelivery(r) => {
                    EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(r.wrap_coins)
                }
                EnvelopeWrapInput::PairwiseDevicePairing(p) => {
                    EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(p.wrap_coins)
                }
            };
            let sample = build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
                member: Some(self.declaration.identifier()),
                operation: Some(EnvelopeOperation::Wrap),
            });
            return Box::pin(ready(Err(EnvelopeError::new(
                EnvelopeInfallibleErrorParams::ValueRefusal {
                    cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(sample)),
                    unconsumed_single_use_inputs: unconsumed,
                },
            ))));
        }

        let call_in = super::EnvelopeCallInput::Wrap(boxed_wrap);
        let Ok(output_forms) = accept_envelope(
            &EnvelopeAcceptanceDeps,
            EnvelopeAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: stage_plan,
            },
            EnvelopeAcceptancePayload {
                input_forms: call_in.input_forms(),
            },
        ) else {
            let unconsumed = call_in.into_unconsumed_single_use_inputs();
            return Box::pin(ready(Err(self.receipt_refusal_err(
                self.refusal_reason_for_plan(EnvelopeOperation::Wrap),
                unconsumed,
            ))));
        };
        let super::EnvelopeCallInput::Wrap(boxed_wrap) = call_in else {
            return Box::pin(ready(Err(
                self.forced_member_failure(EnvelopeOperation::Wrap)
            )));
        };

        self.execute_admitted_wrap(stage_plan, *boxed_wrap, output_forms)
    }

    fn unwrap<'a>(
        &'a self,
        params: EnvelopeUnwrapParams,
        payload: EnvelopeUnwrapPayload,
    ) -> EnvelopeUnwrapCallFuture<'a> {
        if self.fault_mode == TestPortFaultMode::NeverResolve {
            return Box::pin(pending());
        }
        if self.fault_mode == TestPortFaultMode::FailAcceptedCall {
            return Box::pin(ready(Err(
                self.forced_member_failure(EnvelopeOperation::Unwrap)
            )));
        }
        let stage_plan = match params.plan_params {
            EnvelopeUnwrapPlanParams::RecipientDelivery(p) => {
                EnvelopeStagePlanParams::RecipientUnwrap(p)
            }
            EnvelopeUnwrapPlanParams::PairwiseDevicePairing(p) => {
                EnvelopeStagePlanParams::PairwiseUnwrap(p)
            }
        };
        let EnvelopeUnwrapInvocation::Fresh(unwrap_input) = payload.invocation else {
            return Box::pin(ready(Err(self.receipt_refusal_err(
                EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::Unwrap,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ))));
        };
        let call_in = super::EnvelopeCallInput::Unwrap(unwrap_input);
        let Ok(output_forms) = accept_envelope(
            &EnvelopeAcceptanceDeps,
            EnvelopeAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: stage_plan,
            },
            EnvelopeAcceptancePayload {
                input_forms: call_in.input_forms(),
            },
        ) else {
            return Box::pin(ready(Err(self.receipt_refusal_err(
                self.refusal_reason_for_plan(EnvelopeOperation::Unwrap),
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ))));
        };
        let super::EnvelopeCallInput::Unwrap(unwrap_input) = call_in else {
            return Box::pin(ready(Err(
                self.forced_member_failure(EnvelopeOperation::Unwrap)
            )));
        };

        self.execute_admitted_unwrap(unwrap_input, output_forms)
    }
}
