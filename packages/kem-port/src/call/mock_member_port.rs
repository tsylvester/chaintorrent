//! `IKemPort` implementation for [`DeterministicTestKemMember`] across healthy execution and all [`TestKemFaultMode`] fault injections.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceiptOverrides,
    build_single_use_commit_receipt,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    IssuanceSecretProductReceiptParams, ParameterSetFormDescriptor,
    ParameterSetProductReceiptParams, SingleUseCredentialProductReceiptParams, WitnessOrigin,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, EntitlementIdReceiptParams,
};

use crate::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, KemCompositionRefusal,
    accept_kem_forms,
};
use crate::declaration::{
    KemIdentityBindingForm, KemInputSlot, KemInputSlotForms, KemStagePlanParams,
};
use crate::error::{KemError, KemUnconsumedInput, SampleKemMemberError};
use crate::port::{
    IKemPort, KemDecapsulateCallFuture, KemDecapsulateParams, KemDecapsulatePayload,
    KemEncapsulateCallFuture, KemEncapsulateParams, KemEncapsulatePayload, KemIdentityBinding,
    KemIssueCallFuture, KemIssueOutput, KemIssueParams, KemIssuePayload, KemReissueCallFuture,
    KemReissueOutput, KemReissueParams, KemReissuePayload, KemSetupCallFuture, KemSetupOutput,
    KemSetupParams, KemSetupPayload, KemSetupSeedSource,
};

use super::interface::{
    DecodedDeploymentBytesReturn, DeterministicTestKemMember, PreDecodeAcceptReturn,
    SingleUseFormAndScope, TestKemFaultMode,
};
use super::mock_member::{
    foreign_credential_form, make_credential_for_form, make_digest_from_tag,
    make_issuance_secret_for_form, make_parameter_set_for_form, make_witness_for_form,
    non_zero_byte,
};

pub(super) const fn classify_composition_refusal_slot(
    refusal: &KemCompositionRefusal,
) -> Option<KemInputSlot> {
    match refusal {
        KemCompositionRefusal::InvalidOperationDeliveryPurpose { .. }
        | KemCompositionRefusal::OperationInputSlotsDisagreement { .. }
        | KemCompositionRefusal::Declaration(_)
        | KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope { .. }
        | KemCompositionRefusal::SuiteKemConstructionMismatch { .. }
        | KemCompositionRefusal::CompatibilityStatementFormMismatch { .. }
        | KemCompositionRefusal::CollaboratorSetMismatch { .. }
        | KemCompositionRefusal::CollaboratorProfileMismatch { .. }
        | KemCompositionRefusal::UnsupportedSuiteKdf { .. }
        | KemCompositionRefusal::UnsupportedSidecarWrapSuite { .. }
        | KemCompositionRefusal::UnsupportedChainForms { .. }
        | KemCompositionRefusal::UnsupportedVerifierForm { .. }
        | KemCompositionRefusal::UnexpectedSingleUseInputForOperation { .. } => None,
        KemCompositionRefusal::ParameterSetSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::IssuanceSecretSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::CredentialSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::CapsuleSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::SourceSingleUseScopeMismatch { slot, .. }
        | KemCompositionRefusal::IdentityBindingScopeMismatch { slot, .. }
        | KemCompositionRefusal::IdentityBindingCapabilityMismatch { slot, .. }
        | KemCompositionRefusal::EntitlementIdChainFormsMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputPayloadKindMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputScopeMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputSecretMaterialMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds { slot, .. } => Some(*slot),
    }
}

pub(super) fn project_binding_form(binding: &KemIdentityBinding) -> KemIdentityBindingForm {
    match binding {
        KemIdentityBinding::AssetDeployment(asset) => KemIdentityBindingForm::AssetDeployment {
            deployment_id_form: asset.deployment_id.form_descriptor(),
        },
        KemIdentityBinding::EntitlementToken(entitlement) => {
            KemIdentityBindingForm::EntitlementToken {
                deployment_id_form: entitlement.deployment_id.form_descriptor(),
                entitlement_id_form: entitlement.entitlement_id.form_descriptor(),
            }
        }
    }
}

pub(super) fn decode_identity_binding_deployment_bytes(
    binding: &KemIdentityBinding,
) -> DecodedDeploymentBytesReturn {
    match binding {
        KemIdentityBinding::AssetDeployment(asset) => asset
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map(|view| view.bytes)
            .map_err(|_| SampleKemMemberError::AlgebraicInvariantRefused),
        KemIdentityBinding::EntitlementToken(entitlement) => {
            let deployment = entitlement
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
                .map_err(|_| SampleKemMemberError::AlgebraicInvariantRefused)?;
            entitlement
                .entitlement_id
                .decode_receipt(EntitlementIdReceiptParams {
                    accepted_form: entitlement.entitlement_id.form_descriptor(),
                })
                .map_err(|_| SampleKemMemberError::AlgebraicInvariantRefused)?;
            Ok(deployment.bytes)
        }
    }
}

impl DeterministicTestKemMember {
    fn maybe_recover(&self, unconsumed: Option<KemUnconsumedInput>) -> Option<KemUnconsumedInput> {
        match self.fault_mode {
            TestKemFaultMode::DropSingleUseOnRefusal => None,
            TestKemFaultMode::Healthy
            | TestKemFaultMode::ReturnMemberValueRefusal
            | TestKemFaultMode::AdmitUnacceptedInput
            | TestKemFaultMode::CorruptEmittedOutputForm
            | TestKemFaultMode::MismatchDecapsulatedKey => unconsumed,
        }
    }

    pub(super) fn fallback_form(&self, scope: IdentityScope) -> CredentialForm {
        self.identifier
            .resolve_credential_form(scope)
            .unwrap_or_else(|_| self.identifier.admitted_credential_forms()[0])
    }

    pub(super) fn emit_form(&self, resolved: CredentialForm) -> CredentialForm {
        match self.fault_mode {
            TestKemFaultMode::CorruptEmittedOutputForm => foreign_credential_form(resolved),
            TestKemFaultMode::Healthy
            | TestKemFaultMode::ReturnMemberValueRefusal
            | TestKemFaultMode::DropSingleUseOnRefusal
            | TestKemFaultMode::AdmitUnacceptedInput
            | TestKemFaultMode::MismatchDecapsulatedKey => resolved,
        }
    }

    pub(super) fn pre_decode_accept(
        &self,
        plan_params: KemStagePlanParams,
        input_forms: KemInputSlotForms,
        single_use_byte_len: Option<SingleUseFormAndScope>,
    ) -> PreDecodeAcceptReturn {
        let declaration = self.identifier.canonical_declaration().map_err(|_| None)?;
        let single_use_input_form = single_use_byte_len.map(|meta| {
            meta.identity_scope
                .to_single_use_form_descriptor(meta.secret_form)
        });
        accept_kem_forms(
            &KemAcceptanceDeps {},
            KemAcceptanceParams {
                declaration,
                plan_params,
                suite_expectations: None,
            },
            KemAcceptancePayload {
                input_forms,
                single_use_input_form,
            },
        )
        .map_err(|refusal| classify_composition_refusal_slot(&refusal))
    }
}

impl IKemPort for DeterministicTestKemMember {
    fn setup<'a>(
        &'a self,
        params: KemSetupParams,
        payload: KemSetupPayload,
    ) -> KemSetupCallFuture<'a> {
        Box::pin(async move {
            if self.fault_mode == TestKemFaultMode::AdmitUnacceptedInput {
                let form = self.fallback_form(params.plan_params.identity_scope);
                let digest = make_digest_from_tag(self.identifier.wire_code(), b"admit_setup");
                return Ok(KemSetupOutput {
                    parameter_set: make_parameter_set_for_form(form, digest.clone(), 0x21),
                    issuance_secret: make_issuance_secret_for_form(form, digest.clone(), 0x22),
                    parameter_set_digest: digest,
                });
            }
            let output_forms =
                match self.pre_decode_accept(params.plan_params, KemInputSlotForms::Setup, None) {
                    Ok(forms) => forms,
                    Err(slot) => {
                        return Err(KemError::from_receipt_form_refusal(
                            params.plan_params.operation,
                            slot,
                            None,
                        ));
                    }
                };
            let seed_mix: Vec<u8> = match &payload.input.seed_source {
                KemSetupSeedSource::FreshEntropy => {
                    payload.idempotency_key.stage_identity_digest().to_vec()
                }
                KemSetupSeedSource::PublisherDerived(seed) => {
                    if seed.asset_derivation_seed.form_descriptor().material_kind()
                        != SecretMaterialKind::PublisherDerivationSeed
                    {
                        return Err(KemError::from_value_refusal_member(
                            SampleKemMemberError::AlgebraicInvariantRefused,
                            None,
                        ));
                    }
                    seed.asset_derivation_seed.expose_secret_bytes().to_vec()
                }
            };
            if self.fault_mode == TestKemFaultMode::ReturnMemberValueRefusal {
                return Err(KemError::from_value_refusal_member(
                    SampleKemMemberError::AlgebraicInvariantRefused,
                    None,
                ));
            }
            let emit = self.emit_form(output_forms.credential_form());
            let tag = non_zero_byte(
                self.identifier
                    .wire_code()
                    .wrapping_add(seed_mix.first().copied().unwrap_or(0x31)),
            );
            let digest = make_digest_from_tag(tag, &seed_mix);
            Ok(KemSetupOutput {
                parameter_set: make_parameter_set_for_form(emit, digest.clone(), tag),
                issuance_secret: make_issuance_secret_for_form(
                    emit,
                    digest.clone(),
                    tag.wrapping_add(1),
                ),
                parameter_set_digest: digest,
            })
        })
    }

    fn issue<'a>(
        &'a self,
        params: KemIssueParams,
        payload: KemIssuePayload,
    ) -> KemIssueCallFuture<'a> {
        Box::pin(async move {
            if self.fault_mode == TestKemFaultMode::AdmitUnacceptedInput {
                let form = self.fallback_form(params.plan_params.identity_scope);
                let digest = make_digest_from_tag(self.identifier.wire_code(), b"admit_issue");
                return Ok(KemIssueOutput {
                    issuance_secret_commit_receipt: build_single_use_commit_receipt(
                        SingleUseCommitReceiptOverrides {
                            commit_mode: Some(SingleUseCommitMode::OutputEmission),
                            ..SingleUseCommitReceiptOverrides::default()
                        },
                    ),
                    retained_issuance_secret: make_issuance_secret_for_form(
                        form,
                        digest.clone(),
                        0x32,
                    ),
                    issued_credential: make_credential_for_form(form, digest.clone(), 0x33),
                    reissue_witness: make_witness_for_form(
                        form,
                        WitnessOrigin::MintIssuance,
                        digest,
                        0x34,
                    ),
                });
            }
            let input = payload.input;
            let input_forms = KemInputSlotForms::Issue {
                parameter_set_form: input.parameter_set.form_descriptor(),
                issuance_secret_form: input.issuance_secret.form_descriptor(),
                identity_binding: project_binding_form(&input.identity_binding),
            };
            let single_use_meta =
                input
                    .issuance_secret
                    .expose_for_custody()
                    .ok()
                    .map(|b| SingleUseFormAndScope {
                        secret_form: SecretFormDescriptor::IssuanceSecret {
                            declared_byte_length: b.len(),
                        },
                        identity_scope: input.issuance_secret.form_descriptor().identity_scope(),
                    });
            let output_forms =
                match self.pre_decode_accept(params.plan_params, input_forms, single_use_meta) {
                    Ok(forms) => forms,
                    Err(slot) => {
                        let unconsumed = self.maybe_recover(Some(
                            KemUnconsumedInput::IssuanceSecret(input.issuance_secret),
                        ));
                        return Err(KemError::from_receipt_form_refusal(
                            params.plan_params.operation,
                            slot,
                            unconsumed,
                        ));
                    }
                };
            let resolved_form = output_forms.credential_form();
            let ps_view =
                match input
                    .parameter_set
                    .decode_receipt(ParameterSetProductReceiptParams {
                        accepted_form: ParameterSetFormDescriptor::from_credential_form(
                            resolved_form,
                        ),
                    }) {
                    Ok(view) => view,
                    Err(_) => {
                        return Err(KemError::from_value_refusal_member(
                            SampleKemMemberError::AlgebraicInvariantRefused,
                            self.maybe_recover(Some(KemUnconsumedInput::IssuanceSecret(
                                input.issuance_secret,
                            ))),
                        ));
                    }
                };
            let is_view =
                match input
                    .issuance_secret
                    .decode_receipt(IssuanceSecretProductReceiptParams {
                        accepted_form: IssuanceSecretFormDescriptor::from_credential_form(
                            resolved_form,
                        ),
                    }) {
                    Ok(view) => view,
                    Err(_) => {
                        return Err(KemError::from_value_refusal_member(
                            SampleKemMemberError::AlgebraicInvariantRefused,
                            self.maybe_recover(Some(KemUnconsumedInput::IssuanceSecret(
                                input.issuance_secret,
                            ))),
                        ));
                    }
                };
            let dep_bytes = match decode_identity_binding_deployment_bytes(&input.identity_binding)
            {
                Ok(bytes) => bytes,
                Err(err) => {
                    return Err(KemError::from_value_refusal_member(
                        err,
                        self.maybe_recover(Some(KemUnconsumedInput::IssuanceSecret(
                            input.issuance_secret,
                        ))),
                    ));
                }
            };
            if ps_view.parameter_set_digest() != is_view.parameter_set_digest()
                || self.fault_mode == TestKemFaultMode::ReturnMemberValueRefusal
            {
                return Err(KemError::from_value_refusal_member(
                    SampleKemMemberError::AlgebraicInvariantRefused,
                    self.maybe_recover(Some(KemUnconsumedInput::IssuanceSecret(
                        input.issuance_secret,
                    ))),
                ));
            }
            let digest = ps_view.parameter_set_digest().clone();
            let receipt = match input.issuance_secret.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            }) {
                Ok(receipt) => receipt,
                Err(commit_err) => {
                    return Err(KemError::from_value_refusal_member(
                        SampleKemMemberError::AlgebraicInvariantRefused,
                        self.maybe_recover(Some(KemUnconsumedInput::IssuanceSecret(
                            commit_err.into_unconsumed(),
                        ))),
                    ));
                }
            };
            let emit = self.emit_form(resolved_form);
            let tag = non_zero_byte(dep_bytes[0].wrapping_add(self.identifier.wire_code()));
            Ok(KemIssueOutput {
                issuance_secret_commit_receipt: receipt,
                retained_issuance_secret: make_issuance_secret_for_form(
                    emit,
                    digest.clone(),
                    tag.wrapping_add(1),
                ),
                issued_credential: make_credential_for_form(
                    emit,
                    digest.clone(),
                    tag.wrapping_add(2),
                ),
                reissue_witness: make_witness_for_form(
                    emit,
                    WitnessOrigin::MintIssuance,
                    digest,
                    tag.wrapping_add(3),
                ),
            })
        })
    }

    fn reissue<'a>(
        &'a self,
        params: KemReissueParams,
        payload: KemReissuePayload,
    ) -> KemReissueCallFuture<'a> {
        Box::pin(async move {
            if self.fault_mode == TestKemFaultMode::AdmitUnacceptedInput {
                let form = self.fallback_form(params.plan_params.identity_scope);
                let digest = make_digest_from_tag(self.identifier.wire_code(), b"admit_reissue");
                return Ok(KemReissueOutput {
                    source_credential_commit_receipt: build_single_use_commit_receipt(
                        SingleUseCommitReceiptOverrides {
                            commit_mode: Some(SingleUseCommitMode::OutputEmission),
                            ..SingleUseCommitReceiptOverrides::default()
                        },
                    ),
                    reissued_credential: make_credential_for_form(form, digest.clone(), 0x42),
                    reissue_witness: make_witness_for_form(
                        form,
                        WitnessOrigin::TransferReissue,
                        digest,
                        0x43,
                    ),
                });
            }
            let input = payload.input;
            let src_form = input.source_credential.form_descriptor();
            let input_forms = KemInputSlotForms::Reissue {
                parameter_set_form: input.parameter_set.form_descriptor(),
                source_credential_form: src_form,
                source_single_use_scope: src_form.identity_scope().to_single_use_scope(),
                identity_binding: project_binding_form(&input.identity_binding),
            };
            let output_forms = match self.pre_decode_accept(params.plan_params, input_forms, None) {
                Ok(forms) => forms,
                Err(slot) => {
                    let unconsumed = self.maybe_recover(Some(KemUnconsumedInput::Credential(
                        input.source_credential,
                    )));
                    return Err(KemError::from_receipt_form_refusal(
                        params.plan_params.operation,
                        slot,
                        unconsumed,
                    ));
                }
            };
            let resolved_form = output_forms.credential_form();
            let ps_view =
                match input
                    .parameter_set
                    .decode_receipt(ParameterSetProductReceiptParams {
                        accepted_form: ParameterSetFormDescriptor::from_credential_form(
                            resolved_form,
                        ),
                    }) {
                    Ok(view) => view,
                    Err(_) => {
                        return Err(KemError::from_value_refusal_member(
                            SampleKemMemberError::AlgebraicInvariantRefused,
                            self.maybe_recover(Some(KemUnconsumedInput::Credential(
                                input.source_credential,
                            ))),
                        ));
                    }
                };
            let src_view = match input.source_credential.decode_receipt(
                SingleUseCredentialProductReceiptParams {
                    accepted_form: CredentialProductFormDescriptor::from_credential_form(
                        resolved_form,
                    ),
                },
            ) {
                Ok(view) => view,
                Err(_) => {
                    return Err(KemError::from_value_refusal_member(
                        SampleKemMemberError::AlgebraicInvariantRefused,
                        self.maybe_recover(Some(KemUnconsumedInput::Credential(
                            input.source_credential,
                        ))),
                    ));
                }
            };
            let dep_bytes = match decode_identity_binding_deployment_bytes(&input.identity_binding)
            {
                Ok(bytes) => bytes,
                Err(err) => {
                    return Err(KemError::from_value_refusal_member(
                        err,
                        self.maybe_recover(Some(KemUnconsumedInput::Credential(
                            input.source_credential,
                        ))),
                    ));
                }
            };
            let Some(commit_mode) = params.plan_params.expected_single_use_commit_mode() else {
                return Err(KemError::from_receipt_form_refusal(
                    params.plan_params.operation,
                    None,
                    self.maybe_recover(Some(KemUnconsumedInput::Credential(
                        input.source_credential,
                    ))),
                ));
            };
            if ps_view.parameter_set_digest() != src_view.parameter_set_digest()
                || self.fault_mode == TestKemFaultMode::ReturnMemberValueRefusal
            {
                return Err(KemError::from_value_refusal_member(
                    SampleKemMemberError::AlgebraicInvariantRefused,
                    self.maybe_recover(Some(KemUnconsumedInput::Credential(
                        input.source_credential,
                    ))),
                ));
            }
            let digest = ps_view.parameter_set_digest().clone();
            let receipt = match input
                .source_credential
                .commit(SingleUseCommitParams { mode: commit_mode })
            {
                Ok(receipt) => receipt,
                Err(commit_err) => {
                    return Err(KemError::from_value_refusal_member(
                        SampleKemMemberError::AlgebraicInvariantRefused,
                        self.maybe_recover(Some(KemUnconsumedInput::Credential(
                            commit_err.into_unconsumed(),
                        ))),
                    ));
                }
            };
            let emit = self.emit_form(resolved_form);
            let tag = non_zero_byte(dep_bytes[1].wrapping_add(self.identifier.wire_code()));
            Ok(KemReissueOutput {
                source_credential_commit_receipt: receipt,
                reissued_credential: make_credential_for_form(
                    emit,
                    digest.clone(),
                    tag.wrapping_add(4),
                ),
                reissue_witness: make_witness_for_form(
                    emit,
                    WitnessOrigin::TransferReissue,
                    digest,
                    tag.wrapping_add(5),
                ),
            })
        })
    }

    fn encapsulate<'a>(
        &'a self,
        params: KemEncapsulateParams,
        payload: KemEncapsulatePayload,
    ) -> KemEncapsulateCallFuture<'a> {
        self.run_encapsulate(params, payload)
    }

    fn decapsulate<'a>(
        &'a self,
        params: KemDecapsulateParams,
        payload: KemDecapsulatePayload,
    ) -> KemDecapsulateCallFuture<'a> {
        self.run_decapsulate(params, payload)
    }
}
