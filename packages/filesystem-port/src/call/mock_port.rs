//! In-memory deterministic [`MockFilesystemPort`] implementing [`IFilesystemPort`] across all six [`MockFilesystemPortMode`] simulation postures without touching OS disk state.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use protocol_products::deployment_identity::{DeploymentIdReceiptParams, PrincipalIdReceiptParams};
use protocol_products::merkle_commitment::DecodeMerkleRootParams;

use crate::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, accept_filesystem_stage,
};
use crate::declaration::{
    FilesystemDeclaration, FilesystemInputSlot, FilesystemOutputFormDescriptor,
    build_filesystem_declaration,
};
use crate::error::{
    BoxedFilesystemMemberError, FilesystemDisposition, FilesystemError, FilesystemErrorNewParams,
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition, FilesystemRecoveredInputs,
    FilesystemStageErrorContext, FilesystemTypedFailure, SyntheticFilesystemMemberErrorOverrides,
    build_synthetic_filesystem_member_error,
};
use crate::port::{
    FilesystemInvocationEnvelope, FilesystemOutput, FilesystemOutputOverrides,
    FilesystemPortCallFuture, FilesystemPortCallParams, FilesystemPortCallPayload,
    FilesystemResumeOperationDirective, FilesystemSingleUseToken, FilesystemTargetPathSpec,
    FilesystemWriteContent, IFilesystemPort, build_filesystem_output,
};

use super::interface::{MockFilesystemPortMode, StageContextInputs};
use super::mock_port_output::{synthesize_conformant_output, synthesize_mismatched_output};
use super::pre_dispatch_and_audit::{
    build_stage_error_context, extract_merkle_root_from_view, project_acceptance_payload,
};

/// Deterministic in-memory [`IFilesystemPort`] test double enforcing full pre-effect acceptance, bound, receipt-decoder, cross-slot value, and recovery invariants under [`MockFilesystemPortMode::ConformantEcho`] and simulating error/conformance faults across modes `1_u8..=6_u8`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockFilesystemPort {
    declaration: FilesystemDeclaration,
    mode: MockFilesystemPortMode,
    synthetic_disposition: FilesystemDisposition,
    output_override: Option<FilesystemOutput>,
}

impl MockFilesystemPort {
    /// Borrows the [`FilesystemDeclaration`] governing pre-effect acceptance and ceiling checks on this mock port.
    #[must_use]
    pub const fn declaration(&self) -> &FilesystemDeclaration {
        &self.declaration
    }

    /// Returns the active [`MockFilesystemPortMode`].
    #[must_use]
    pub const fn mode(&self) -> MockFilesystemPortMode {
        self.mode
    }

    /// Returns the [`FilesystemDisposition`] used when `self.mode()` is [`MockFilesystemPortMode::PropagateSyntheticMemberFailure`].
    #[must_use]
    pub const fn synthetic_disposition(&self) -> FilesystemDisposition {
        self.synthetic_disposition
    }

    /// Borrows any explicit [`FilesystemOutput`] override returned after pre-effect validation succeeds.
    #[must_use]
    pub const fn output_override(&self) -> Option<&FilesystemOutput> {
        self.output_override.as_ref()
    }
}

/// Optional field overrides for [`build_mock_filesystem_port`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MockFilesystemPortOverrides {
    /// Optional replacement [`FilesystemDeclaration`] (defaults to `ConfigurationStore` admitting all operations).
    pub declaration: Option<FilesystemDeclaration>,
    /// Optional replacement [`MockFilesystemPortMode`] (defaults to [`MockFilesystemPortMode::ConformantEcho`]).
    pub mode: Option<MockFilesystemPortMode>,
    /// Optional replacement [`FilesystemDisposition`] for [`MockFilesystemPortMode::PropagateSyntheticMemberFailure`].
    pub synthetic_disposition: Option<FilesystemDisposition>,
    /// Optional canned [`FilesystemOutput`] returned after pre-effect validation succeeds.
    pub output_override: Option<FilesystemOutput>,
}

/// Builds a deterministic [`MockFilesystemPort`] defaulting to [`MockFilesystemPortMode::ConformantEcho`].
#[must_use]
pub fn build_mock_filesystem_port(overrides: MockFilesystemPortOverrides) -> MockFilesystemPort {
    MockFilesystemPort {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_filesystem_declaration(Default::default())),
        mode: overrides
            .mode
            .unwrap_or(MockFilesystemPortMode::ConformantEcho),
        synthetic_disposition: overrides
            .synthetic_disposition
            .unwrap_or(FilesystemDisposition::PreEffectFailure),
        output_override: overrides.output_override,
    }
}

fn finish_member_refusal(
    mode: MockFilesystemPortMode,
    stage_context: FilesystemStageErrorContext,
    source: BoxedFilesystemMemberError,
    recovered: Option<FilesystemRecoveredInputs>,
) -> FilesystemError {
    if mode == MockFilesystemPortMode::DropRecoveryOrWrongDisposition {
        if recovered.is_some() {
            return FilesystemError::new(FilesystemErrorNewParams {
                stage_context,
                failure: FilesystemTypedFailure::PreCustodyMember {
                    disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                    source,
                    optional_recovered_inputs: None,
                },
            });
        }
        return FilesystemError::new(FilesystemErrorNewParams {
            stage_context,
            failure: FilesystemTypedFailure::PreCustodyMember {
                disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
                source,
                optional_recovered_inputs: None,
            },
        });
    }
    FilesystemError::new(FilesystemErrorNewParams {
        stage_context,
        failure: FilesystemTypedFailure::PreCustodyMember {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            source,
            optional_recovered_inputs: recovered,
        },
    })
}

fn finish_slot_refusal(
    mode: MockFilesystemPortMode,
    stage_context: FilesystemStageErrorContext,
    expected_slot: FilesystemInputSlot,
    recovered: Option<FilesystemRecoveredInputs>,
) -> FilesystemError {
    if mode == MockFilesystemPortMode::DropRecoveryOrWrongDisposition {
        if recovered.is_some() {
            return FilesystemError::new(FilesystemErrorNewParams {
                stage_context,
                failure: FilesystemTypedFailure::ReceiptFormRefusal {
                    expected_slot,
                    optional_recovered_inputs: None,
                },
            });
        }
        return FilesystemError::new(FilesystemErrorNewParams {
            stage_context,
            failure: FilesystemTypedFailure::PreCustodyMember {
                disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
                source: Box::new(build_synthetic_filesystem_member_error(
                    SyntheticFilesystemMemberErrorOverrides {
                        label: Some("mock-wrong-disposition-on-slot-refusal".to_owned()),
                        code: Some(61),
                    },
                )),
                optional_recovered_inputs: None,
            },
        });
    }
    FilesystemError::new(FilesystemErrorNewParams {
        stage_context,
        failure: FilesystemTypedFailure::ReceiptFormRefusal {
            expected_slot,
            optional_recovered_inputs: recovered,
        },
    })
}

fn validate_mock_values(payload: &FilesystemPortCallPayload) -> Option<BoxedFilesystemMemberError> {
    let mut path_dep_bytes = None;
    if let FilesystemTargetPathSpec::IdentityPartitioned {
        principal_id,
        optional_deployment_id,
        ..
    } = payload.envelope.target_path().spec()
    {
        if let Err(err) = principal_id.decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal_id.form_descriptor(),
        }) {
            return Some(Box::new(err));
        }
        if let Some(dep_id) = optional_deployment_id {
            match dep_id.decode_receipt(DeploymentIdReceiptParams {
                accepted_form: dep_id.form_descriptor(),
            }) {
                Ok(dep_view) => {
                    path_dep_bytes = Some(dep_view.bytes);
                }
                Err(err) => return Some(Box::new(err)),
            }
        }
    }

    if let FilesystemInvocationEnvelope::Fresh(fresh) = &payload.envelope
        && let Some(token) = fresh.optional_single_use_token()
    {
        match token {
            FilesystemSingleUseToken::Wrapper(wrapper) => {
                if let Err(err) = wrapper.inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: wrapper.form_descriptor(),
                }) {
                    return Some(Box::new(err));
                }
                if let Err(err) = wrapper.expose_for_custody() {
                    return Some(Box::new(err));
                }
            }
            FilesystemSingleUseToken::DeploymentAllocation(su_dep) => {
                match su_dep.decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: su_dep.form_descriptor(),
                }) {
                    Ok(su_view) => {
                        if let Some(expected_dep_bytes) = path_dep_bytes
                            && su_view.bytes != expected_dep_bytes
                        {
                            return Some(Box::new(build_synthetic_filesystem_member_error(
                                SyntheticFilesystemMemberErrorOverrides {
                                    label: Some(
                                        "mock-single-use-deployment-disagreement".to_owned(),
                                    ),
                                    code: Some(71),
                                },
                            )));
                        }
                    }
                    Err(err) => return Some(Box::new(err)),
                }
            }
        }
    }

    let optional_merkle = match &payload.envelope {
        FilesystemInvocationEnvelope::Fresh(f) => f.optional_merkle_root(),
        FilesystemInvocationEnvelope::ResumeByKey(r) => r.optional_merkle_root(),
    };
    if let Some(merkle_product) = optional_merkle {
        let decoded = match merkle_product.decode_receipt(DecodeMerkleRootParams {
            accepted_form: merkle_product.form(),
        }) {
            Ok(decoded) => decoded,
            Err(err) => return Some(Box::new(err)),
        };
        if let FilesystemTargetPathSpec::ContentAddressedMerkle {
            merkle_root: path_root,
            ..
        } = payload.envelope.target_path().spec()
            && extract_merkle_root_from_view(decoded.view) != Some(*path_root)
        {
            return Some(Box::new(build_synthetic_filesystem_member_error(
                SyntheticFilesystemMemberErrorOverrides {
                    label: Some("mock-content-addressed-merkle-disagreement".to_owned()),
                    code: Some(72),
                },
            )));
        }
    }

    None
}

impl IFilesystemPort for MockFilesystemPort {
    fn invoke<'a>(
        &'a self,
        params: FilesystemPortCallParams,
        payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a> {
        let plan_params = params.plan_params;
        let mode = self.mode;

        if mode == MockFilesystemPortMode::AdmitUnacceptedOrOutsideBound {
            let lax_form = FilesystemOutputFormDescriptor::from_admitted_stage(&plan_params);
            let out = build_filesystem_output(FilesystemOutputOverrides {
                output_form: Some(lax_form),
                ..Default::default()
            });
            return Box::pin(async move { Ok(out) });
        }

        let stage_context = build_stage_error_context(StageContextInputs {
            holder_scope: plan_params.holder_scope(),
            operation_kind: plan_params.operation_kind(),
            target_path: payload.envelope.target_path(),
            idempotency_key: payload.idempotency_key,
            optional_fencing_token: payload.optional_fencing_token,
            optional_member_identifier: Some(self.declaration.identifier()),
        });

        if payload.envelope.is_resume_by_key()
            && !plan_params.effect_declaration().is_irreversible()
        {
            let err = finish_member_refusal(
                mode,
                stage_context,
                Box::new(build_synthetic_filesystem_member_error(
                    SyntheticFilesystemMemberErrorOverrides {
                        label: Some("mock-read-only-disallows-resume".to_owned()),
                        code: Some(62),
                    },
                )),
                None,
            );
            return Box::pin(async move { Err(err) });
        }

        let staging_key_opt = match payload.validate_execution_context(plan_params.operation_kind())
        {
            Ok(key_opt) => key_opt,
            Err(port_err) => {
                let recovered = payload.into_recovered_inputs();
                let err = finish_member_refusal(mode, stage_context, Box::new(port_err), recovered);
                return Box::pin(async move { Err(err) });
            }
        };

        if let FilesystemInvocationEnvelope::ResumeByKey(ref resume) = payload.envelope
            && let FilesystemResumeOperationDirective::AtomicWrite {
                replacement_policy,
                settled_output_custody,
                ..
            } = resume.directive()
        {
            let matches_write = plan_params
                .expected_input_forms()
                .atomic_write_form()
                .is_some_and(|wf| {
                    wf.replacement_policy() == *replacement_policy
                        && wf.settled_output_custody() == *settled_output_custody
                });
            if !matches_write {
                let err = finish_slot_refusal(
                    mode,
                    stage_context,
                    FilesystemInputSlot::AtomicWritePayload,
                    None,
                );
                return Box::pin(async move { Err(err) });
            }
        }

        let accept_payload = project_acceptance_payload(&plan_params, &payload);
        let expected_output_form = match accept_filesystem_stage(
            &AcceptFilesystemStageDeps,
            AcceptFilesystemStageParams {
                declaration: &self.declaration,
                plan_params,
            },
            accept_payload,
        ) {
            Ok(form) => form,
            Err(refusal) => {
                let recovered = payload.into_recovered_inputs();
                let err = match refusal.offending_slot() {
                    Some(slot) => finish_slot_refusal(mode, stage_context, slot, recovered),
                    None => {
                        finish_member_refusal(mode, stage_context, Box::new(refusal), recovered)
                    }
                };
                return Box::pin(async move { Err(err) });
            }
        };

        match &payload.envelope {
            FilesystemInvocationEnvelope::Fresh(fresh) => {
                if let Some(write_payload) = fresh.optional_write_payload() {
                    if let FilesystemWriteContent::CustodyProtectedSecret(secret) =
                        write_payload.content()
                        && let Err(sec_err) = secret.expose_for_custody()
                    {
                        let recovered = payload.into_recovered_inputs();
                        let err = finish_member_refusal(
                            mode,
                            stage_context,
                            Box::new(sec_err),
                            recovered,
                        );
                        return Box::pin(async move { Err(err) });
                    }
                    if !write_payload.is_within_declared_max_bytes()
                        || write_payload.payload_byte_length() > plan_params.max_io_bytes()
                    {
                        let recovered = payload.into_recovered_inputs();
                        let err = finish_member_refusal(
                            mode,
                            stage_context,
                            Box::new(build_synthetic_filesystem_member_error(
                                SyntheticFilesystemMemberErrorOverrides {
                                    label: Some("mock-write-bytes-exceed-ceiling".to_owned()),
                                    code: Some(63),
                                },
                            )),
                            recovered,
                        );
                        return Box::pin(async move { Err(err) });
                    }
                }
            }
            FilesystemInvocationEnvelope::ResumeByKey(resume) => {
                if let FilesystemResumeOperationDirective::AtomicWrite {
                    optional_expected_byte_length: Some(expected_bytes),
                    ..
                } = resume.directive()
                    && let Some(wf) = plan_params.expected_input_forms().atomic_write_form()
                    && (*expected_bytes > wf.max_payload_bytes()
                        || *expected_bytes > plan_params.max_io_bytes())
                {
                    let err = finish_member_refusal(
                        mode,
                        stage_context,
                        Box::new(build_synthetic_filesystem_member_error(
                            SyntheticFilesystemMemberErrorOverrides {
                                label: Some("mock-resume-bytes-exceed-ceiling".to_owned()),
                                code: Some(64),
                            },
                        )),
                        None,
                    );
                    return Box::pin(async move { Err(err) });
                }
            }
        }

        if mode != MockFilesystemPortMode::AdmitMalformedOrMismatchedValue
            && let Some(value_err) = validate_mock_values(&payload)
        {
            let recovered = payload.into_recovered_inputs();
            let err = finish_member_refusal(mode, stage_context, value_err, recovered);
            return Box::pin(async move { Err(err) });
        }

        if mode == MockFilesystemPortMode::PropagateSyntheticMemberFailure {
            let source: BoxedFilesystemMemberError =
                Box::new(build_synthetic_filesystem_member_error(Default::default()));
            let err = match self.synthetic_disposition {
                FilesystemDisposition::ValueRefusal => {
                    let recovered = payload.into_recovered_inputs();
                    FilesystemError::new(FilesystemErrorNewParams {
                        stage_context,
                        failure: FilesystemTypedFailure::PreCustodyMember {
                            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                            source,
                            optional_recovered_inputs: recovered,
                        },
                    })
                }
                FilesystemDisposition::PreEffectFailure => {
                    let recovered = payload.into_recovered_inputs();
                    FilesystemError::new(FilesystemErrorNewParams {
                        stage_context,
                        failure: FilesystemTypedFailure::PreCustodyMember {
                            disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
                            source,
                            optional_recovered_inputs: recovered,
                        },
                    })
                }
                FilesystemDisposition::SettledPostEffectFailure => {
                    FilesystemError::new(FilesystemErrorNewParams {
                        stage_context,
                        failure: FilesystemTypedFailure::PostCustodyMember {
                            disposition: FilesystemPostCustodyDisposition::SettledPostEffect,
                            source,
                        },
                    })
                }
                FilesystemDisposition::AmbiguousInFlightFailure => {
                    FilesystemError::new(FilesystemErrorNewParams {
                        stage_context,
                        failure: FilesystemTypedFailure::PostCustodyMember {
                            disposition: FilesystemPostCustodyDisposition::AmbiguousInFlight,
                            source,
                        },
                    })
                }
            };
            return Box::pin(async move { Err(err) });
        }

        if mode == MockFilesystemPortMode::EmitMismatchedOutputForm {
            let mismatched = synthesize_mismatched_output(expected_output_form);
            return Box::pin(async move { Ok(mismatched) });
        }

        if let Some(ref canned) = self.output_override {
            let cloned = canned.clone();
            return Box::pin(async move { Ok(cloned) });
        }

        let conformant = synthesize_conformant_output(
            expected_output_form,
            plan_params,
            staging_key_opt,
            payload,
        );
        Box::pin(async move { Ok(conformant) })
    }
}
