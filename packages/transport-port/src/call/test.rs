//! Shared `ITransportPort` test double, bounded future runner, and `TransportCallDeps` secret-free `Debug` unit tests for `transport-port::call` (`SW-01`).

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorViewOverrides, MerkleStreamLocatorView, SwarmCodecKind,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
    build_bit_torrent_v1_locator_view,
};

use crate::declaration::{
    PieceAcquisitionSelection, SwarmObjectIdentity, SwarmObjectTarget, TransportCapabilityField,
    TransportDeclaration, TransportFamilyOutput, TransportHolderScope, TransportIdentifier,
    TransportInputSlot, TransportLocatorTranslationConstructorParams,
    TransportLocatorTranslationForm, TransportLocatorTranslationProduct, TransportOperationKind,
    TransportTransferEnvelope, ValidateSwarmObjectTargetParams,
    ValidateTransportTransferEnvelopeParams, VerifiedPieceAcquisitionOutput,
    VerifiedPieceAcquisitionOutputConstructorParams, VerifiedSeedStagingOutput,
    VerifiedSeedStagingOutputConstructorParams, build_transport_declaration,
};
use crate::error::{
    SyntheticTransportMemberErrorOverrides, TransportDeclarationValidationRefusalParams,
    TransportDisposition, TransportError, TransportHolderScopeRefusalParams,
    TransportInputSlotCapabilityRefusalParams, TransportMemberSourceErrorParams,
    TransportReceiptBoundary, build_synthetic_transport_member_error,
};
use crate::port::{
    ITransportPort, SharedTransportPort, TransportPortCallFuture, TransportPortParams,
    TransportPortPayload,
};

use super::contract_synthesis::synthesize_verified_payload_for_indices;
use super::{TransportCallDepsOverrides, build_transport_call_deps};

pub(super) fn drive_bounded_future<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0_u8..16_u8 {
        if let Poll::Ready(outcome) = future.as_mut().poll(&mut cx) {
            return outcome;
        }
    }
    panic!("bounded test future did not resolve within 16 polls");
}

#[derive(Clone)]
pub(super) enum TestPortBehavior {
    Conformant,
    FailWithSyntheticMemberError {
        disposition: TransportDisposition,
        detail_code: u32,
    },
    EmitFixedOutput(Box<TransportFamilyOutput>),
    AcceptInvalidPayloadWithFallbackOutput,
    MisclassifyRefusalAsPreEffectFailure,
}

pub(super) struct ConformantTestTransportPort {
    declaration: TransportDeclaration,
    holder_scope: Option<TransportHolderScope>,
    behavior: TestPortBehavior,
    secret_marker: &'static str,
    invocation_count: Arc<AtomicUsize>,
}

impl ConformantTestTransportPort {
    pub(super) fn new(
        declaration: TransportDeclaration,
        holder_scope: Option<TransportHolderScope>,
        behavior: TestPortBehavior,
    ) -> Self {
        Self {
            declaration,
            holder_scope,
            behavior,
            secret_marker: "PRIVATE_ADAPTER_SECRET_SENTINEL_DO_NOT_LOG",
            invocation_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(super) fn invocation_count(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.invocation_count)
    }

    fn map_refusal(
        &self,
        idempotency_key: StageIdempotencyKey,
        operation_kind: TransportOperationKind,
        refusal: TransportError,
    ) -> TransportError {
        let _ = self.secret_marker;
        match &self.behavior {
            TestPortBehavior::MisclassifyRefusalAsPreEffectFailure => {
                TransportError::from_member_source(TransportMemberSourceErrorParams {
                    disposition: TransportDisposition::PreEffectFailure,
                    member_identifier: self.declaration.identifier(),
                    operation_kind: Some(operation_kind),
                    idempotency_key: Some(idempotency_key),
                    source: Box::new(build_synthetic_transport_member_error(
                        SyntheticTransportMemberErrorOverrides {
                            label: Some("misclassified_refusal"),
                            detail_code: Some(9_999),
                        },
                    )),
                })
            }
            TestPortBehavior::Conformant
            | TestPortBehavior::FailWithSyntheticMemberError { .. }
            | TestPortBehavior::EmitFixedOutput(_)
            | TestPortBehavior::AcceptInvalidPayloadWithFallbackOutput => refusal,
        }
    }

    fn check_pre_decode(
        &self,
        params: TransportPortParams,
        idempotency_key: StageIdempotencyKey,
    ) -> Option<TransportError> {
        let member = Some(self.declaration.identifier());
        let plan = params.plan_params;
        let op = plan.operation_kind();
        let target_form = plan.target_form();
        let locator_kind = plan.locator_kind();
        let swarm_codec_kind = plan.swarm_codec_kind();
        let policy = plan.peer_dial_policy();

        if let Some(ref scope) = self.holder_scope {
            let violated = if !scope.allowed_operations().contains(&op) {
                Some(TransportCapabilityField::AllowedOperations)
            } else if !scope
                .allowed_object_kinds()
                .contains(&target_form.object_kind)
            {
                Some(TransportCapabilityField::AllowedObjectKinds)
            } else if !scope.allowed_locator_kinds().contains(&locator_kind) {
                Some(TransportCapabilityField::AllowedLocatorKinds)
            } else if let Some(pol) = policy
                && !scope.allowed_peer_dial_policies().contains(&pol)
            {
                Some(TransportCapabilityField::AllowedPeerDialPolicies)
            } else {
                None
            };
            if let Some(violated_field) = violated {
                return Some(self.map_refusal(
                    idempotency_key,
                    op,
                    TransportError::holder_scope_refusal(TransportHolderScopeRefusalParams {
                        member_identifier: member,
                        idempotency_key: Some(idempotency_key),
                        violated_field,
                        operation_kind: op,
                        object_kind: target_form.object_kind,
                        locator_kind,
                        peer_dial_policy: policy,
                    }),
                ));
            }
        }

        let cap_violation = if !self
            .declaration
            .accepted_object_kinds()
            .contains(&target_form.object_kind)
        {
            Some((
                TransportInputSlot::ObjectTarget,
                TransportCapabilityField::AcceptedObjectKinds,
            ))
        } else if !self
            .declaration
            .accepted_commitment_schemes()
            .contains(&target_form.commitment_scheme_id)
        {
            Some((
                TransportInputSlot::ObjectTarget,
                TransportCapabilityField::AcceptedCommitmentSchemes,
            ))
        } else if !self
            .declaration
            .accepted_merkle_codecs()
            .contains(&target_form.merkle_codec_kind)
        {
            Some((
                TransportInputSlot::ObjectTarget,
                TransportCapabilityField::AcceptedMerkleCodecs,
            ))
        } else if !self
            .declaration
            .accepted_geometry_forms()
            .contains(&target_form.geometry_form)
        {
            Some((
                TransportInputSlot::ObjectTarget,
                TransportCapabilityField::AcceptedGeometryForms,
            ))
        } else if !self
            .declaration
            .accepted_locator_kinds()
            .contains(&locator_kind)
        {
            Some((
                TransportInputSlot::SwarmLocators,
                TransportCapabilityField::AcceptedLocatorKinds,
            ))
        } else if !self
            .declaration
            .accepted_swarm_codecs()
            .contains(&swarm_codec_kind)
        {
            Some((
                TransportInputSlot::SwarmLocators,
                TransportCapabilityField::AcceptedSwarmCodecs,
            ))
        } else if let Some(pol) = policy
            && !self
                .declaration
                .accepted_peer_dial_policies()
                .contains(&pol)
        {
            Some((
                TransportInputSlot::CandidatePeers,
                TransportCapabilityField::AcceptedPeerDialPolicies,
            ))
        } else {
            None
        };

        if let Some((slot, capability_field)) = cap_violation {
            return Some(self.map_refusal(
                idempotency_key,
                op,
                TransportError::input_slot_capability_refusal(
                    TransportInputSlotCapabilityRefusalParams {
                        member_identifier: member,
                        operation_kind: Some(op),
                        idempotency_key: Some(idempotency_key),
                        slot,
                        capability_field,
                    },
                ),
            ));
        }

        None
    }
}

pub(super) fn synthesize_locator_for_target(
    target: &SwarmObjectTarget,
    locator_kind: SwarmLocatorKind,
    swarm_codec_kind: SwarmCodecKind,
    relay_hint_uri: Option<String>,
    tag: u8,
) -> SwarmLocatorProduct {
    let form = target
        .form()
        .expected_swarm_locator_form(locator_kind, swarm_codec_kind);
    let locator_target = match target.identity() {
        SwarmObjectIdentity::RootScopedCiphertext => SwarmLocatorTargetView::RootOnly {
            object_root: target.decoded_root(),
        },
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: target.decoded_root(),
            }
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id: deployment_id.clone(),
            parameter_set_digest: parameter_set_digest.clone(),
            object_root: target.decoded_root(),
        },
    };
    let addressing = match locator_kind {
        SwarmLocatorKind::BitTorrentV1 => SwarmLocatorPayloadView::BitTorrentV1(
            build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                btih: Some([tag.max(1); BTIH_V1_BYTE_LENGTH]),
                magnet_uri: None,
            }),
        ),
        SwarmLocatorKind::MerkleStreamNative => {
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView { relay_hint_uri })
        }
    };
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form,
        view: SwarmLocatorView {
            target: locator_target,
            addressing,
        },
    })
    .expect("synthesized locator satisfies SwarmLocatorProduct::try_new")
}

pub(super) fn synthesize_output_for_envelope(
    params: TransportPortParams,
    envelope: &TransportTransferEnvelope,
) -> TransportFamilyOutput {
    let computed_form = params.plan_params.computed_output_form();
    match envelope {
        TransportTransferEnvelope::TranslateRootToLocator(req) => {
            let translation_form = TransportLocatorTranslationForm {
                target_form: req.target().form(),
                locator_kind: params.plan_params.locator_kind(),
                swarm_codec_kind: params.plan_params.swarm_codec_kind(),
            };
            let locator = synthesize_locator_for_target(
                req.target(),
                params.plan_params.locator_kind(),
                params.plan_params.swarm_codec_kind(),
                req.relay_hint_uri().map(str::to_owned),
                0x4B,
            );
            TransportFamilyOutput::LocatorTranslated(
                TransportLocatorTranslationProduct::try_new(
                    TransportLocatorTranslationConstructorParams {
                        form: translation_form,
                        target: req.target().clone(),
                        locator,
                    },
                )
                .expect("synthesized translation output is valid"),
            )
        }
        TransportTransferEnvelope::AcquireVerifiedPieces(req) => {
            let active_locator = req.locators()[0].clone();
            let (selected, delivered_count) = match req.selection() {
                PieceAcquisitionSelection::EmptyObjectRootLeaf => (None, 0_u64),
                PieceAcquisitionSelection::MissingPieces { piece_indices } => (
                    Some(piece_indices.as_slice()),
                    u64::try_from(piece_indices.len()).expect("batch len fits u64"),
                ),
            };
            let verified_payload =
                synthesize_verified_payload_for_indices(req.target(), selected, computed_form)
                    .expect("synthesized acquisition payload is valid");
            let remaining = req.target().piece_count().saturating_sub(delivered_count);
            TransportFamilyOutput::VerifiedPiecesAcquired(
                VerifiedPieceAcquisitionOutput::try_new(
                    VerifiedPieceAcquisitionOutputConstructorParams {
                        form: computed_form,
                        target: req.target().clone(),
                        active_locator,
                        verified_payload,
                        remaining_unfetched_piece_count: remaining,
                    },
                )
                .expect("synthesized acquisition output is valid"),
            )
        }
        TransportTransferEnvelope::StageVerifiedObjectForSeeding(req) => {
            TransportFamilyOutput::ObjectStagedForSeeding(
                VerifiedSeedStagingOutput::try_new(VerifiedSeedStagingOutputConstructorParams {
                    form: computed_form,
                    target: req.target().clone(),
                    registered_locators: req.locators().to_vec(),
                    staged_piece_count: req.target().piece_count(),
                    complete_object_staged: true,
                })
                .expect("synthesized seed-staging output is valid"),
            )
        }
    }
}

impl ITransportPort for ConformantTestTransportPort {
    fn invoke<'a>(
        &'a self,
        params: TransportPortParams,
        payload: TransportPortPayload,
    ) -> TransportPortCallFuture<'a> {
        self.invocation_count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match &self.behavior {
                TestPortBehavior::FailWithSyntheticMemberError {
                    disposition,
                    detail_code,
                } => {
                    return Err(TransportError::from_member_source(
                        TransportMemberSourceErrorParams {
                            disposition: *disposition,
                            member_identifier: self.declaration.identifier(),
                            operation_kind: Some(params.plan_params.operation_kind()),
                            idempotency_key: Some(payload.execution_context.idempotency_key),
                            source: Box::new(build_synthetic_transport_member_error(
                                SyntheticTransportMemberErrorOverrides {
                                    label: Some("synthetic_adapter_reset"),
                                    detail_code: Some(*detail_code),
                                },
                            )),
                        },
                    ));
                }
                TestPortBehavior::EmitFixedOutput(fixed) => {
                    return Ok((**fixed).clone());
                }
                TestPortBehavior::AcceptInvalidPayloadWithFallbackOutput => {
                    if payload
                        .envelope
                        .validate_receipt(ValidateTransportTransferEnvelopeParams {
                            accepted_form: params.plan_params.expected_input_form(),
                        })
                        .is_ok()
                    {
                        return Ok(synthesize_output_for_envelope(params, &payload.envelope));
                    }
                    if let TransportTransferEnvelope::TranslateRootToLocator(ref req) =
                        payload.envelope
                        && req
                            .target()
                            .validate_receipt(ValidateSwarmObjectTargetParams {
                                accepted_form: req.target().form(),
                            })
                            .is_ok()
                    {
                        let translation_form = TransportLocatorTranslationForm {
                            target_form: req.target().form(),
                            locator_kind: params.plan_params.locator_kind(),
                            swarm_codec_kind: params.plan_params.swarm_codec_kind(),
                        };
                        let locator = synthesize_locator_for_target(
                            req.target(),
                            params.plan_params.locator_kind(),
                            params.plan_params.swarm_codec_kind(),
                            None,
                            0x4B,
                        );
                        return Ok(TransportFamilyOutput::LocatorTranslated(
                            TransportLocatorTranslationProduct::try_new(
                                TransportLocatorTranslationConstructorParams {
                                    form: translation_form,
                                    target: req.target().clone(),
                                    locator,
                                },
                            )
                            .expect("fallback translation output for valid target"),
                        ));
                    }
                }
                TestPortBehavior::Conformant
                | TestPortBehavior::MisclassifyRefusalAsPreEffectFailure => {}
            }

            let key = payload.execution_context.idempotency_key;
            if let Some(refusal) = self.check_pre_decode(params, key) {
                return Err(refusal);
            }

            if let Err(error) =
                payload
                    .envelope
                    .validate_receipt(ValidateTransportTransferEnvelopeParams {
                        accepted_form: params.plan_params.expected_input_form(),
                    })
            {
                let refusal = TransportError::declaration_validation_refusal(
                    TransportDeclarationValidationRefusalParams {
                        member_identifier: Some(self.declaration.identifier()),
                        operation_kind: Some(params.plan_params.operation_kind()),
                        idempotency_key: Some(key),
                        boundary: TransportReceiptBoundary::InputEnvelope,
                        error,
                    },
                );
                return Err(self.map_refusal(key, params.plan_params.operation_kind(), refusal));
            }

            Ok(synthesize_output_for_envelope(params, &payload.envelope))
        })
    }
}

/// Covers: SW-01@v4, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS
/// Contract: TransportCallDeps::fmt renders deterministic ascending canonical TransportIdentifier::name() spellings across empty and populated member tables without exposing private adapter state.
/// Arrange: an empty TransportCallDeps and a populated TransportCallDeps holding a ConformantTestTransportPort carrying a private secret sentinel under TransportIdentifier::Rqbit.
/// Act: format both TransportCallDeps instances with std::fmt::Debug.
/// Assert: empty table formats as "TransportCallDeps { members: [] }", populated table formats as "TransportCallDeps { members: [\"rqbit\"] }", and neither string contains the private adapter sentinel.
#[test]
fn transport_call_deps_debug_renders_only_canonical_member_identifiers() {
    // Arrange
    let empty_deps = build_transport_call_deps(BTreeMap::new(), TransportCallDepsOverrides);
    let port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        build_transport_declaration(Default::default()),
        None,
        TestPortBehavior::Conformant,
    ));
    let populated_deps = build_transport_call_deps(
        BTreeMap::from([(TransportIdentifier::Rqbit, port)]),
        TransportCallDepsOverrides,
    );

    // Act
    let empty_debug = format!("{empty_deps:?}");
    let populated_debug = format!("{populated_deps:?}");

    // Assert
    assert_eq!(empty_debug, "TransportCallDeps { members: [] }");
    assert_eq!(
        populated_debug,
        "TransportCallDeps { members: [\"rqbit\"] }"
    );
    assert!(!empty_debug.contains("PRIVATE_ADAPTER_SECRET_SENTINEL_DO_NOT_LOG"));
    assert!(!populated_debug.contains("PRIVATE_ADAPTER_SECRET_SENTINEL_DO_NOT_LOG"));
} // transport_call_deps_debug_renders_only_canonical_member_identifiers
