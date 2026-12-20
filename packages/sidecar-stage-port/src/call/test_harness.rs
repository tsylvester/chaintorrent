//! Private `#[cfg(test)]` reference `ISidecarStagePort` implementation with fault-injection modes and pure-`std` bounded future polling for [`super`] unit tests.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, CapsuleProductReceiptParams,
    EncapsulatedKeyProductReceiptParams, PieceGroupKeyProductReceiptParams,
    SidecarEntryFormDescriptor, SidecarEntryProductReceiptParams,
    SingleUseEncapsulatedKeyProductReceiptParams, SingleUsePieceGroupKeyProductReceiptParams,
    WrappedPieceGroupKeyFormDescriptor, WrappedPieceGroupKeyProductConstructorParamsOverrides,
    WrappedPieceGroupKeyProductReceiptParams, WrappedPieceGroupKeyViewOverrides,
    build_wrapped_piece_group_key_product, build_wrapped_piece_group_key_view,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams,
};
use protocol_products::piece_geometry::{DecodeGroupIndexReceiptParams, GroupIndex};

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarEncapsulatedKeyInput, SidecarPieceGroupKeyInput,
    SidecarStageIdentifier, SidecarStageMemberDeclaration, SidecarStageOperationKind,
    SidecarUnconsumedSingleUseItem, build_sidecar_stage_member_declaration,
};
use crate::error::{
    PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams, PreEffectSidecarDisposition,
    PreEffectSidecarRefusalDetail, SidecarStageError, SyntheticSidecarMemberErrorOverrides,
    build_synthetic_sidecar_member_error,
};
use crate::port::{
    BuildHeaderSidecarFuture, BuildHeaderSidecarParams, BuildHeaderSidecarPayload,
    ISidecarStagePort, SharedSidecarStagePort, SidecarUnwrapSourceInput, UnwrapPieceGroupKeyFuture,
    UnwrapPieceGroupKeyOutput, UnwrapPieceGroupKeyParams, UnwrapPieceGroupKeyPayload,
    ValidateManifestAndSidecarFuture, ValidateManifestAndSidecarParams,
    ValidateManifestAndSidecarPayload, WrapPieceGroupKeyFuture, WrapPieceGroupKeyOutput,
    WrapPieceGroupKeyParams, WrapPieceGroupKeyPayload,
};

use super::interface::{SidecarStageCallDeps, SidecarStageRegisteredMember};
use super::mock_fixtures::{build_piece_group_key_output_carrier, build_sidecar_entry_for_params};
use super::test_harness_build::execute_build;
use super::test_harness_validate::execute_validate;

/// Pure-`std` bounded future poller for unit tests (`4_096` max polls).
pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..4_096_u32 {
        if let Poll::Ready(val) = Pin::as_mut(&mut pinned).poll(&mut cx) {
            return val;
        }
    }
    unreachable!("test future must resolve within bounded poll count")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FaultMode {
    Conformant,
    PropagateOpaqueMemberError,
    EmitWrongWrapWrappedKeyForm,
    EmitWrongWrapEntryForm,
    EmitWrongUnwrapKeyLayout,
    EmitWrongUnwrapCustodyMode,
    EmitWrongBuildBundleForm,
    EmitWrongValidateGateForm,
    EmitCorruptWrapReceipt,
    AcceptNegativeValidate,
    ReturnPreEffectFailureInsteadOfValueRefusal,
    ReturnWrongValidationPhase,
    DropSingleUseOnRefusal,
    RefuseValidWrapCall,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ReferenceSidecarStagePort {
    pub(super) fault: FaultMode,
}

impl ReferenceSidecarStagePort {
    pub(super) fn shared(fault: FaultMode) -> SharedSidecarStagePort {
        Arc::new(Self { fault })
    }
}

pub(super) fn registered_deps_with_decl(
    declaration: SidecarStageMemberDeclaration,
    fault: FaultMode,
) -> SidecarStageCallDeps {
    let id = declaration.identifier();
    let mut members = BTreeMap::new();
    members.insert(
        id,
        SidecarStageRegisteredMember {
            declaration,
            port: ReferenceSidecarStagePort::shared(fault),
        },
    );
    SidecarStageCallDeps { members }
}

pub(super) fn default_registered_deps(fault: FaultMode) -> SidecarStageCallDeps {
    registered_deps_with_decl(
        build_sidecar_stage_member_declaration(Default::default()),
        fault,
    )
}

pub(super) fn value_refusal(
    op: SidecarStageOperationKind,
    detail: PreEffectSidecarRefusalDetail,
    items: Vec<SidecarUnconsumedSingleUseItem>,
    fault: FaultMode,
) -> Box<SidecarStageError> {
    let disposition = if fault == FaultMode::ReturnPreEffectFailureInsteadOfValueRefusal {
        PreEffectSidecarDisposition::PreEffectFailure
    } else {
        PreEffectSidecarDisposition::ValueRefusal
    };
    let unconsumed_single_use_inputs = if fault == FaultMode::DropSingleUseOnRefusal {
        Vec::new()
    } else {
        items
    };
    Box::new(SidecarStageError::from_pre_effect_refusal(
        PreEffectRefusalErrorParams {
            disposition,
            operation: Some(op),
            member_identifier: Some(SidecarStageIdentifier::SidecarStage),
            detail,
            unconsumed_single_use_inputs,
        },
    ))
}

pub(super) fn member_source_err(
    op: SidecarStageOperationKind,
    items: Vec<SidecarUnconsumedSingleUseItem>,
) -> Box<SidecarStageError> {
    Box::new(SidecarStageError::from_pre_effect_member_source(
        PreEffectMemberSourceErrorParams {
            disposition: PreEffectSidecarDisposition::PreEffectFailure,
            operation: Some(op),
            member_identifier: Some(SidecarStageIdentifier::SidecarStage),
            source: Box::new(build_synthetic_sidecar_member_error(
                SyntheticSidecarMemberErrorOverrides {
                    operation: Some(op),
                    group_index: None,
                },
            )),
            unconsumed_single_use_inputs: items,
        },
    ))
}

fn flip_layout(
    layout: protocol_products::piece_geometry::CounterLayout,
) -> protocol_products::piece_geometry::CounterLayout {
    match layout {
        protocol_products::piece_geometry::CounterLayout::SixtyFourIvSixtyFour => {
            protocol_products::piece_geometry::CounterLayout::NinetySixIvThirtyTwo
        }
        protocol_products::piece_geometry::CounterLayout::NinetySixIvThirtyTwo => {
            protocol_products::piece_geometry::CounterLayout::SixtyFourIvSixtyFour
        }
    }
}

fn check_encap_receipt(
    encap: &SidecarEncapsulatedKeyInput,
) -> Result<(), Box<PreEffectSidecarRefusalDetail>> {
    match encap {
        SidecarEncapsulatedKeyInput::MultiUseInMemory(p) => p
            .decode_receipt(EncapsulatedKeyProductReceiptParams {
                accepted_form: p.form_descriptor(),
            })
            .map(|_| ())
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(e))),
        SidecarEncapsulatedKeyInput::SingleUseMoveOnly(p) => p
            .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                accepted_form: p.form_descriptor(),
            })
            .map(|_| ())
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(e))),
    }
}

pub(super) fn check_pgk_receipt(
    pgk: &SidecarPieceGroupKeyInput,
) -> Result<(), Box<PreEffectSidecarRefusalDetail>> {
    match pgk {
        SidecarPieceGroupKeyInput::MultiUseInMemory(p) => p
            .decode_receipt(PieceGroupKeyProductReceiptParams {
                accepted_form: p.form_descriptor(),
            })
            .map(|_| ())
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(e))),
        SidecarPieceGroupKeyInput::SingleUseMoveOnly(p) => p
            .decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                accepted_form: p.form_descriptor(),
            })
            .map(|_| ())
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(e))),
    }
}

fn execute_wrap(
    fault: FaultMode,
    params: WrapPieceGroupKeyParams,
    payload: WrapPieceGroupKeyPayload,
) -> Result<WrapPieceGroupKeyOutput, Box<SidecarStageError>> {
    let op = SidecarStageOperationKind::WrapPieceGroupKey;
    if fault == FaultMode::PropagateOpaqueMemberError {
        return Err(member_source_err(
            op,
            payload.into_unconsumed_single_use_items(),
        ));
    }
    if fault == FaultMode::RefuseValidWrapCall {
        return Err(value_refusal(
            op,
            PreEffectSidecarRefusalDetail::LiveLeaseConflict,
            payload.into_unconsumed_single_use_items(),
            fault,
        ));
    }
    let input = payload.input;
    let check_res: Result<GroupIndex, Box<PreEffectSidecarRefusalDetail>> = (|| {
        input
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::DeploymentIdentity(e)))?;
        input
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::DeploymentIdentity(e)))?;
        let g_view = input
            .group_index
            .decode_receipt(DecodeGroupIndexReceiptParams {
                accepted_form: input.group_index.form(),
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::PieceGeometry(e)))?;
        input
            .capsule
            .decode_receipt(CapsuleProductReceiptParams {
                accepted_form: input.capsule.form_descriptor(),
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(e)))?;
        check_encap_receipt(&input.encapsulated_key)?;
        check_pgk_receipt(&input.piece_group_key)?;
        Ok(g_view.group_index)
    })();
    let g_idx = match check_res {
        Ok(idx) => idx,
        Err(detail) => {
            return Err(value_refusal(
                op,
                *detail,
                input.into_unconsumed_single_use_items(),
                fault,
            ));
        }
    };
    let plan = params.plan_params;
    let wrapped_layout = if fault == FaultMode::EmitWrongWrapWrappedKeyForm {
        flip_layout(plan.counter_layout)
    } else {
        plan.counter_layout
    };
    let wrapped_form = WrappedPieceGroupKeyFormDescriptor::resolve(plan.wrap_suite, wrapped_layout);
    let mut wrapped_piece_group_key = build_wrapped_piece_group_key_product(
        WrappedPieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(wrapped_form),
            view: Some(build_wrapped_piece_group_key_view(
                WrappedPieceGroupKeyViewOverrides {
                    wrap_suite: Some(plan.wrap_suite),
                    counter_layout: Some(wrapped_layout),
                    deployment_id: Some(input.deployment_id.clone()),
                    parameter_set_digest: Some(input.parameter_set_digest.clone()),
                    group_index: Some(g_idx),
                    wrapped_key_bytes: Some([0x5B; AES_256_PIECE_GROUP_KEY_BYTES]),
                },
            )),
        },
    );
    if fault == FaultMode::EmitCorruptWrapReceipt {
        let mut runner = proptest::test_runner::TestRunner::new_with_rng(
            proptest::test_runner::Config::default(),
            proptest::test_runner::TestRng::from_seed(
                proptest::test_runner::RngAlgorithm::ChaCha,
                &[0x19_u8; 32],
            ),
        );
        let strat =
            protocol_products::capsule_and_key_forms::arb_malformed_wrapped_piece_group_key_product(
                wrapped_form,
            );
        if let Ok(tree) = proptest::strategy::Strategy::new_tree(&strat, &mut runner) {
            wrapped_piece_group_key = proptest::strategy::ValueTree::current(&tree);
        }
    }
    let entry_cf = if fault == FaultMode::EmitWrongWrapEntryForm {
        if plan.credential_form
            == protocol_products::credential_forms::CredentialForm::C12MpCat5Asset
        {
            protocol_products::credential_forms::CredentialForm::C12MpCat3Asset
        } else {
            protocol_products::credential_forms::CredentialForm::C12MpCat5Asset
        }
    } else {
        plan.credential_form
    };
    let entry_form = SidecarEntryFormDescriptor::resolve(entry_cf, plan.wrap_suite)
        .expect("entry_cf and wrap_suite resolve SidecarEntryFormDescriptor");
    let sidecar_entry = build_sidecar_entry_for_params(
        entry_form,
        plan.counter_layout,
        &input.deployment_id,
        &input.parameter_set_digest,
        g_idx,
        0x5C,
    );
    Ok(WrapPieceGroupKeyOutput {
        wrapped_piece_group_key,
        sidecar_entry,
    })
}

fn execute_unwrap(
    fault: FaultMode,
    params: UnwrapPieceGroupKeyParams,
    payload: UnwrapPieceGroupKeyPayload,
) -> Result<UnwrapPieceGroupKeyOutput, Box<SidecarStageError>> {
    let op = SidecarStageOperationKind::UnwrapPieceGroupKey;
    if fault == FaultMode::PropagateOpaqueMemberError {
        return Err(member_source_err(
            op,
            payload.into_unconsumed_single_use_items(),
        ));
    }
    let input = payload.input;
    let check_res: Result<GroupIndex, Box<PreEffectSidecarRefusalDetail>> = (|| {
        input
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::DeploymentIdentity(e)))?;
        input
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::DeploymentIdentity(e)))?;
        let g_view = input
            .group_index
            .decode_receipt(DecodeGroupIndexReceiptParams {
                accepted_form: input.group_index.form(),
            })
            .map_err(|e| Box::new(PreEffectSidecarRefusalDetail::PieceGeometry(e)))?;
        check_encap_receipt(&input.encapsulated_key)?;
        match &input.unwrap_source {
            SidecarUnwrapSourceInput::SidecarEntry(e) => {
                e.decode_receipt(SidecarEntryProductReceiptParams {
                    accepted_form: e.form_descriptor(),
                })
                .map_err(|err| Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(err)))?;
            }
            SidecarUnwrapSourceInput::StandaloneWrappedKey { wrapped_key, .. } => {
                wrapped_key
                    .decode_receipt(WrappedPieceGroupKeyProductReceiptParams {
                        accepted_form: wrapped_key.form_descriptor(),
                    })
                    .map_err(|err| {
                        Box::new(PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(err))
                    })?;
            }
        }
        Ok(g_view.group_index)
    })();
    let g_idx = match check_res {
        Ok(idx) => idx,
        Err(detail) => {
            return Err(value_refusal(
                op,
                *detail,
                input.into_unconsumed_single_use_items(),
                fault,
            ));
        }
    };
    let plan = params.plan_params;
    let out_layout = if fault == FaultMode::EmitWrongUnwrapKeyLayout {
        flip_layout(plan.counter_layout)
    } else {
        plan.counter_layout
    };
    let out_custody = if fault == FaultMode::EmitWrongUnwrapCustodyMode {
        match plan.emitted_piece_group_key_custody {
            KeyCustodyLifecycleMode::MultiUseInMemory => KeyCustodyLifecycleMode::SingleUseMoveOnly,
            KeyCustodyLifecycleMode::SingleUseMoveOnly => KeyCustodyLifecycleMode::MultiUseInMemory,
        }
    } else {
        plan.emitted_piece_group_key_custody
    };
    Ok(UnwrapPieceGroupKeyOutput {
        piece_group_key: build_piece_group_key_output_carrier(
            out_layout,
            out_custody,
            input.deployment_id,
            g_idx,
            0x6B,
        ),
    })
}

impl ISidecarStagePort for ReferenceSidecarStagePort {
    fn wrap_piece_group_key<'a>(
        &'a self,
        params: WrapPieceGroupKeyParams,
        payload: WrapPieceGroupKeyPayload,
    ) -> WrapPieceGroupKeyFuture<'a> {
        let fault = self.fault;
        Box::pin(async move { execute_wrap(fault, params, payload).map_err(|e| *e) })
    }

    fn unwrap_piece_group_key<'a>(
        &'a self,
        params: UnwrapPieceGroupKeyParams,
        payload: UnwrapPieceGroupKeyPayload,
    ) -> UnwrapPieceGroupKeyFuture<'a> {
        let fault = self.fault;
        Box::pin(async move { execute_unwrap(fault, params, payload).map_err(|e| *e) })
    }

    fn build_header_sidecar<'a>(
        &'a self,
        params: BuildHeaderSidecarParams,
        payload: BuildHeaderSidecarPayload,
    ) -> BuildHeaderSidecarFuture<'a> {
        let fault = self.fault;
        Box::pin(async move { execute_build(fault, params, payload).map_err(|e| *e) })
    }

    fn validate_manifest_and_sidecar<'a>(
        &'a self,
        params: ValidateManifestAndSidecarParams,
        payload: ValidateManifestAndSidecarPayload,
    ) -> ValidateManifestAndSidecarFuture<'a> {
        let fault = self.fault;
        Box::pin(async move { execute_validate(fault, params, payload).map_err(|e| *e) })
    }
}
