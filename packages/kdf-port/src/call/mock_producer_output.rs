//! Output descriptor, receipt-decoder conformance, custody-class persistence gating, single-use `OutputEmission` commit, and bound provenance-inheritance helpers for [`super::run_kdf_producer_contract`].

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretCustodyClass, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyProductReceiptParams, EncapsulatedKeyView, PieceGroupKeyProductReceiptParams,
    PieceGroupKeyView, SingleUseEncapsulatedKeyProductReceiptParams,
    SingleUsePieceGroupKeyProductReceiptParams,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigest, ParameterSetDigestReceiptParams,
};
use protocol_products::piece_geometry::DecodeGroupIndexReceiptParams;

use crate::acceptance::KdfAcceptedForms;
use crate::declaration::{KdfInheritedSlotProperty, KdfOutputFormDescriptor, KdfSlotForms};
use crate::port::{KdfContextInput, KdfOutput};

use super::interface::{
    InternalUnitRunnerReturn, InternalValidatedKeyReturn, KdfContractFreshSample,
    KdfContractInvocationSample, KdfContractKeySample, KdfContractRegressionCase,
    KdfContractRunnerError, KdfOutputConformanceSource, KdfProducerContractCheck,
};

const CONFORMANCE_DIGEST_KEY: &[u8] = b"kdf-port-producer-conformance-digest-key-v1";
const CONFORMANCE_DIGEST_CUSTOMIZATION: &[u8] = b"kdf-port.producer.conformance.v1";
const CONFORMANCE_DIGEST_CONTEXT: &[u8] = b"producer-receipt-conformance";

pub(super) struct OutputValidationContext<'a> {
    pub(super) accepted: &'a KdfAcceptedForms,
    pub(super) fresh: &'a KdfContractFreshSample,
    pub(super) slot_forms: KdfSlotForms,
    pub(super) case_label: &'a str,
    pub(super) sample: &'a KdfContractInvocationSample,
}

pub(super) fn make_regression_box(
    case_label: &str,
    sample: &KdfContractInvocationSample,
) -> Box<KdfContractRegressionCase> {
    Box::new(KdfContractRegressionCase {
        case_label: case_label.to_owned(),
        sample: sample.clone(),
    })
}

fn digests_match(lhs: &ParameterSetDigest, rhs: &ParameterSetDigest) -> bool {
    let lhs_decoded = lhs.decode_receipt(ParameterSetDigestReceiptParams {
        accepted_form: lhs.form_descriptor(),
    });
    let rhs_decoded = rhs.decode_receipt(ParameterSetDigestReceiptParams {
        accepted_form: rhs.form_descriptor(),
    });
    match (lhs_decoded, rhs_decoded) {
        (Ok(left), Ok(right)) => left == right,
        (Err(_), Ok(_) | Err(_)) | (Ok(_), Err(_)) => false,
    }
}

fn verify_piece_group_provenance(
    ctx: &OutputValidationContext<'_>,
    view: &PieceGroupKeyView,
) -> InternalUnitRunnerReturn {
    let has_piece_group_prop =
        ctx.accepted.inherited_slot_provenance.iter().any(|item| {
            item.property == KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity
        });
    if !has_piece_group_prop {
        return Ok(());
    }
    let KdfContextInput::DeploymentPieceGroup(dep_ctx) = &ctx.fresh.derivation_context else {
        return Err(KdfContractRunnerError::BoundProvenanceInheritanceMismatch {
            check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
            inherited_property: KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity,
            minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
        });
    };
    let expected_dep = dep_ctx
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: dep_ctx.deployment_id.form_descriptor(),
        });
    let actual_dep = view
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: view.deployment_id.form_descriptor(),
        });
    let expected_grp = dep_ctx
        .group_index
        .decode_receipt(DecodeGroupIndexReceiptParams {
            accepted_form: dep_ctx.group_index.form(),
        });
    let matches = match (expected_dep, actual_dep, expected_grp) {
        (Ok(exp_d), Ok(act_d), Ok(exp_g)) => {
            exp_d == act_d
                && exp_g.group_index == view.group_index
                && dep_ctx.counter_layout == view.counter_layout
        }
        (Err(_), Ok(_) | Err(_), Ok(_) | Err(_))
        | (Ok(_), Err(_), Ok(_) | Err(_))
        | (Ok(_), Ok(_), Err(_)) => false,
    };
    if !matches {
        return Err(KdfContractRunnerError::BoundProvenanceInheritanceMismatch {
            check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
            inherited_property: KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity,
            minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
        });
    }
    Ok(())
}

fn verify_encapsulated_key_provenance(
    ctx: &OutputValidationContext<'_>,
    view: &EncapsulatedKeyView,
) -> InternalUnitRunnerReturn {
    for item in ctx.accepted.inherited_slot_provenance {
        match item.property {
            KdfInheritedSlotProperty::ParameterSetDigestBinding => {
                if let KdfContextInput::SidecarParameterSetGroup(sidecar_ctx) =
                    &ctx.fresh.derivation_context
                    && !digests_match(
                        &sidecar_ctx.parameter_set_digest,
                        &view.parameter_set_digest,
                    )
                {
                    return Err(KdfContractRunnerError::BoundProvenanceInheritanceMismatch {
                        check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
                        inherited_property: KdfInheritedSlotProperty::ParameterSetDigestBinding,
                        minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                    });
                }
            }
            KdfInheritedSlotProperty::DualKemEntitlementScopeAndCapability => {
                let KdfContextInput::DualKemCapsuleTranscript(dual_ctx) =
                    &ctx.fresh.derivation_context
                else {
                    return Err(KdfContractRunnerError::BoundProvenanceInheritanceMismatch {
                        check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
                        inherited_property:
                            KdfInheritedSlotProperty::DualKemEntitlementScopeAndCapability,
                        minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                    });
                };
                let mut ok =
                    digests_match(&dual_ctx.parameter_set_digest, &view.parameter_set_digest);
                if let KdfContractKeySample::SecretMaterial(sec) = &ctx.fresh.primary_key
                    && let Some(key_dig) = &sec.parameter_set_digest
                {
                    ok = ok && digests_match(key_dig, &view.parameter_set_digest);
                }
                if !ok {
                    return Err(KdfContractRunnerError::BoundProvenanceInheritanceMismatch {
                        check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
                        inherited_property:
                            KdfInheritedSlotProperty::DualKemEntitlementScopeAndCapability,
                        minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                    });
                }
            }
            KdfInheritedSlotProperty::SingleUseIdentityScope
            | KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity => {}
        }
    }
    Ok(())
}

fn wrap_extracted_key(raw_bytes: &[u8]) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: raw_bytes.len(),
        }),
        secret_bytes: Some(raw_bytes.to_vec()),
    })
}

pub(super) fn validate_and_consume_emitted_output(
    ctx: &OutputValidationContext<'_>,
    output: KdfOutput,
) -> InternalValidatedKeyReturn {
    let actual_form = output.form_descriptor();
    let actual_bytes = output.declared_output_byte_length();
    let expected_form = ctx.accepted.output_form;
    let expected_bytes = ctx.accepted.output_width.byte_length();
    if actual_form != expected_form || actual_bytes != expected_bytes {
        return Err(KdfContractRunnerError::OutputFormOrWidthMismatch {
            check: KdfProducerContractCheck::AcceptedFormsEmitTargetDescriptor,
            expected_form,
            actual_form,
            expected_bytes,
            actual_bytes,
            minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
        });
    }

    if ctx
        .accepted
        .inherited_slot_provenance
        .iter()
        .any(|item| item.property == KdfInheritedSlotProperty::SingleUseIdentityScope)
        && output.identity_scope() != ctx.slot_forms.primary_key.identity_scope()
    {
        return Err(KdfContractRunnerError::BoundProvenanceInheritanceMismatch {
            check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
            inherited_property: KdfInheritedSlotProperty::SingleUseIdentityScope,
            minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
        });
    }

    match output {
        KdfOutput::MultiUseSecret(wrapper) => {
            wrapper
                .keyed_digest(KeyedDigestParams {
                    digest_key: CONFORMANCE_DIGEST_KEY,
                    customization: CONFORMANCE_DIGEST_CUSTOMIZATION,
                    context: CONFORMANCE_DIGEST_CONTEXT,
                })
                .map_err(|err| KdfContractRunnerError::OutputConformanceFailure {
                    check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
                    source: KdfOutputConformanceSource::SecretWrapper(err),
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                })?;
            match ctx.accepted.output_custody_class {
                SecretCustodyClass::MemoryOnly => {
                    if wrapper.expose_for_custody().is_ok() {
                        return Err(KdfContractRunnerError::MemoryOnlyOutputAdmittedToCustody {
                            check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
                            output_form: actual_form,
                            minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                        });
                    }
                }
                SecretCustodyClass::CustodyProtected => {
                    wrapper.expose_for_custody().map_err(|err| {
                        KdfContractRunnerError::OutputConformanceFailure {
                            check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
                            source: KdfOutputConformanceSource::SecretWrapper(err),
                            minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                        }
                    })?;
                }
            }
            Ok(wrap_extracted_key(wrapper.expose_secret_bytes()))
        }
        KdfOutput::SingleUseSecret(wrapper) => {
            let accepted_su_form = match expected_form {
                KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => single_use_form,
                KdfOutputFormDescriptor::MultiUseSecret { .. }
                | KdfOutputFormDescriptor::MultiUsePieceGroupKey { .. }
                | KdfOutputFormDescriptor::SingleUsePieceGroupKey { .. }
                | KdfOutputFormDescriptor::MultiUseEncapsulatedKey { .. }
                | KdfOutputFormDescriptor::SingleUseEncapsulatedKey { .. } => {
                    wrapper.form_descriptor()
                }
            };
            let extracted = {
                let bytes = wrapper
                    .inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: accepted_su_form,
                    })
                    .map_err(|err| KdfContractRunnerError::OutputConformanceFailure {
                        check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
                        source: KdfOutputConformanceSource::SingleUseWrapper(err),
                        minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                    })?;
                wrap_extracted_key(bytes)
            };
            match ctx.accepted.output_custody_class {
                SecretCustodyClass::MemoryOnly => {
                    if wrapper.expose_for_custody().is_ok() {
                        return Err(KdfContractRunnerError::MemoryOnlyOutputAdmittedToCustody {
                            check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
                            output_form: actual_form,
                            minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                        });
                    }
                }
                SecretCustodyClass::CustodyProtected => {
                    wrapper.expose_for_custody().map_err(|err| {
                        KdfContractRunnerError::OutputConformanceFailure {
                            check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
                            source: KdfOutputConformanceSource::SingleUseWrapper(err),
                            minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                        }
                    })?;
                }
            }
            wrapper
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .map_err(|err| KdfContractRunnerError::OutputConformanceFailure {
                    check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
                    source: KdfOutputConformanceSource::SingleUseCommit(Box::new(err)),
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                })?;
            Ok(extracted)
        }
        KdfOutput::MultiUsePieceGroupKey(product) => {
            let accepted_pg_form = product.form_descriptor();
            let view = product
                .decode_receipt(PieceGroupKeyProductReceiptParams {
                    accepted_form: accepted_pg_form,
                })
                .map_err(|err| KdfContractRunnerError::OutputConformanceFailure {
                    check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
                    source: KdfOutputConformanceSource::CapsuleAndKeyForms(err),
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                })?;
            verify_piece_group_provenance(ctx, &view)?;
            if product.expose_for_custody().is_ok() {
                return Err(KdfContractRunnerError::MemoryOnlyOutputAdmittedToCustody {
                    check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
                    output_form: actual_form,
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                });
            }
            Ok(wrap_extracted_key(view.key_material.expose_secret_bytes()))
        }
        KdfOutput::SingleUsePieceGroupKey(product) => {
            let accepted_pg_form = product.form_descriptor();
            let view = product
                .decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                    accepted_form: accepted_pg_form,
                })
                .map_err(|err| KdfContractRunnerError::OutputConformanceFailure {
                    check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
                    source: KdfOutputConformanceSource::CapsuleAndKeyForms(err),
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                })?;
            verify_piece_group_provenance(ctx, &view)?;
            if product.expose_for_custody().is_ok() {
                return Err(KdfContractRunnerError::MemoryOnlyOutputAdmittedToCustody {
                    check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
                    output_form: actual_form,
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                });
            }
            product
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .map_err(|err| KdfContractRunnerError::OutputConformanceFailure {
                    check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
                    source: KdfOutputConformanceSource::PieceGroupKeyCommit(Box::new(err)),
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                })?;
            Ok(wrap_extracted_key(view.key_material.expose_secret_bytes()))
        }
        KdfOutput::MultiUseEncapsulatedKey(product) => {
            let accepted_ek_form = product.form_descriptor();
            let view = product
                .decode_receipt(EncapsulatedKeyProductReceiptParams {
                    accepted_form: accepted_ek_form,
                })
                .map_err(|err| KdfContractRunnerError::OutputConformanceFailure {
                    check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
                    source: KdfOutputConformanceSource::CapsuleAndKeyForms(err),
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                })?;
            verify_encapsulated_key_provenance(ctx, &view)?;
            if product.expose_for_custody().is_ok() {
                return Err(KdfContractRunnerError::MemoryOnlyOutputAdmittedToCustody {
                    check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
                    output_form: actual_form,
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                });
            }
            Ok(wrap_extracted_key(view.key_material.expose_secret_bytes()))
        }
        KdfOutput::SingleUseEncapsulatedKey(product) => {
            let accepted_ek_form = product.form_descriptor();
            let view = product
                .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                    accepted_form: accepted_ek_form,
                })
                .map_err(|err| KdfContractRunnerError::OutputConformanceFailure {
                    check: KdfProducerContractCheck::EmittedOutputPassesReceiptConformance,
                    source: KdfOutputConformanceSource::CapsuleAndKeyForms(err),
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                })?;
            verify_encapsulated_key_provenance(ctx, &view)?;
            if product.expose_for_custody().is_ok() {
                return Err(KdfContractRunnerError::MemoryOnlyOutputAdmittedToCustody {
                    check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
                    output_form: actual_form,
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                });
            }
            product
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .map_err(|err| KdfContractRunnerError::OutputConformanceFailure {
                    check: KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline,
                    source: KdfOutputConformanceSource::EncapsulatedKeyCommit(Box::new(err)),
                    minimized_regression: make_regression_box(ctx.case_label, ctx.sample),
                })?;
            Ok(wrap_extracted_key(view.key_material.expose_secret_bytes()))
        }
    }
}
