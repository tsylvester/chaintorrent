//! Exhaustive `DiscoveryCompositionRefusal` mapping and malicious/endpoint batch encoding helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerProduct, CandidatePeerProductConstructorParams,
    CandidatePeerView, DiscoverySourceId, arb_malformed_candidate_peer_product_for_form,
};

use crate::acceptance::DiscoveryCompositionRefusal;
use crate::declaration::{
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryLocatorQueryForm,
    DiscoveryMemberCandidateBatch, DiscoveryMemberCandidateBatchConstructorParams,
    DiscoveryMemberOutputForm, DiscoveryOutputSlot, MAX_CANDIDATES_PER_SOURCE_LIMIT,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams,
    DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
};

use super::interface::{
    DiscoveryMaliciousBehavior, DiscoverySubstituteMemberError, InternalInvokeOutcomeReturn,
};

pub(super) fn map_composition_refusal_for_member(
    member: DiscoveryIdentifier,
    refusal: DiscoveryCompositionRefusal,
    query_form: DiscoveryLocatorQueryForm,
    idempotency_key: StageIdempotencyKey,
) -> DiscoveryError {
    let detail = match refusal {
        DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration { member: m }
        | DiscoveryCompositionRefusal::MissingConfiguredMemberDeclaration { member: m } => {
            DiscoveryRefusalDetail::UnselectedIdentifier { identifier: m }
        }
        DiscoveryCompositionRefusal::DeclarationKeyIdentifierMismatch {
            declared_identifier,
            ..
        } => DiscoveryRefusalDetail::UnselectedIdentifier {
            identifier: declared_identifier,
        },
        DiscoveryCompositionRefusal::UnexpectedSeederMapChainServiceWithoutSeederMapSource => {
            DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: DiscoveryIdentifier::SeederMap,
            }
        }
        DiscoveryCompositionRefusal::RootOnlyLocatorInChainServiceForms { offending_form } => {
            DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation {
                    offending_form,
                },
            )
        }
        DiscoveryCompositionRefusal::MissingSeederMapChainServiceForms
        | DiscoveryCompositionRefusal::EmptyChainServiceSettlementTiers
        | DiscoveryCompositionRefusal::EmptyChainServiceLocatorForms
        | DiscoveryCompositionRefusal::SeederMapSettlementTierBelowMemberMinimum { .. }
        | DiscoveryCompositionRefusal::SeederMapSettlementTierUnsupportedByChainService {
            ..
        }
        | DiscoveryCompositionRefusal::SeederMapChainLocatorFormUnaccepted { .. }
        | DiscoveryCompositionRefusal::UnsupportedMemberOutputCodec { .. }
        | DiscoveryCompositionRefusal::InvalidReceiptIdempotencyScope { .. } => {
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: query_form,
                },
            }
        }
        DiscoveryCompositionRefusal::SeederMapRequiresDeploymentScopedQuery {
            query_form: rejected_form,
        }
        | DiscoveryCompositionRefusal::SeederMapExpectationIncompatibleWithQuery {
            query_form: rejected_form,
        }
        | DiscoveryCompositionRefusal::SeederMapChainServiceLacksMatchingQueryLocatorForm {
            query_form: rejected_form,
        }
        | DiscoveryCompositionRefusal::ReceiptQueryFormMismatch {
            received_query_form: rejected_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                slot: DiscoveryInputSlot::LocatorQuery,
                received_form: rejected_form,
            },
        },
        DiscoveryCompositionRefusal::UnacceptedLocatorQueryForm {
            slot,
            rejected_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                slot,
                received_form: rejected_form,
            },
        },
        DiscoveryCompositionRefusal::UnsupportedResumeByKeyOnReadOnlyFamily { effect_posture } => {
            DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                idempotency_key,
                effect_posture,
            }
        }
        DiscoveryCompositionRefusal::ReceiptLocatorCountOutOfBounds {
            actual_count,
            max_count,
            ..
        } => {
            let decl_err = if actual_count == 0 {
                DiscoveryDeclarationError::EmptyQueryLocators
            } else {
                DiscoveryDeclarationError::TooManyQueryLocators {
                    actual_count,
                    max_count,
                }
            };
            DiscoveryRefusalDetail::Declaration(decl_err)
        }
        DiscoveryCompositionRefusal::ReceiptPrimaryLocatorFormMismatch {
            expected_locator_form,
            actual_locator_form,
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::PrimaryQueryLocatorFormMismatch {
                expected_form: expected_locator_form,
                actual_form: actual_locator_form,
            },
        ),
        DiscoveryCompositionRefusal::ReceiptSecondaryLocatorScopeOrSchemeMismatch {
            expected_scope,
            expected_scheme_id,
            offending_locator_form,
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::SecondaryQueryLocatorScopeOrSchemeMismatch {
                expected_scope,
                expected_scheme_id,
                actual_form: offending_locator_form,
            },
        ),
        DiscoveryCompositionRefusal::UnexpectedBatchSourceMember { received_member } => {
            DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: received_member,
            }
        }
        DiscoveryCompositionRefusal::MemberBatchOutputFormMismatch {
            expected_output_form,
            received_output_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch {
                slot: DiscoveryOutputSlot::CandidatePeerSet,
                expected_form: expected_output_form,
                received_form: received_output_form,
            },
        },
        DiscoveryCompositionRefusal::MemberBatchExceedsEffectiveLimit {
            actual_count,
            effective_limit,
            ..
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::MemberBatchExceedsSourceLimit {
                actual_count,
                max_count: effective_limit,
            },
        ),
        DiscoveryCompositionRefusal::MemberBatchCandidateFormMismatch {
            expected_candidate_form,
            offending_candidate_form,
            ..
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::MemberCandidateFormMismatch {
                expected_form: expected_candidate_form,
                actual_form: offending_candidate_form,
            },
        ),
    };
    DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
        disposition: DiscoveryDisposition::ValueRefusal,
        member: Some(member),
        detail,
    })
}

pub(super) struct EncodeEndpointBatchParams<'a> {
    pub(super) member: DiscoveryIdentifier,
    pub(super) source_id: DiscoverySourceId,
    pub(super) object_root: MerkleRoot,
    pub(super) output_form: DiscoveryMemberOutputForm,
    pub(super) endpoints: &'a [CandidatePeerEndpoint],
}

pub(super) fn encode_endpoint_batch(
    params: EncodeEndpointBatchParams<'_>,
) -> InternalInvokeOutcomeReturn {
    let candidate_form = params.output_form.candidate_peer_form();
    let mut candidates = Vec::with_capacity(params.endpoints.len());
    for endpoint in params.endpoints {
        let product = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
            form: candidate_form,
            view: CandidatePeerView {
                source_id: params.source_id,
                object_root: params.object_root,
                endpoint: endpoint.clone(),
            },
        })
        .map_err(|err| {
            DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(params.member),
                detail: DiscoveryRefusalDetail::SwarmLocators(err),
            })
        })?;
        candidates.push(product);
    }
    DiscoveryMemberCandidateBatch::try_new(DiscoveryMemberCandidateBatchConstructorParams {
        output_form: params.output_form,
        candidates,
    })
    .map_err(|err| {
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(params.member),
            detail: DiscoveryRefusalDetail::Declaration(err),
        })
    })
}

pub(super) struct MaliciousInjectionContext {
    pub(super) member: DiscoveryIdentifier,
    pub(super) invocation_sequence: u64,
    pub(super) expected_object_root: MerkleRoot,
    pub(super) expected_output_form: DiscoveryMemberOutputForm,
    pub(super) effective_limit: usize,
}

pub(super) fn build_malicious_batch(
    ctx: MaliciousInjectionContext,
    behavior: DiscoveryMaliciousBehavior,
) -> InternalInvokeOutcomeReturn {
    match behavior {
        DiscoveryMaliciousBehavior::MaliciousWireEndpoints { endpoints } => {
            encode_endpoint_batch(EncodeEndpointBatchParams {
                member: ctx.member,
                source_id: ctx.member.source_id(),
                object_root: ctx.expected_object_root,
                output_form: ctx.expected_output_form,
                endpoints: endpoints.endpoints(),
            })
        }
        DiscoveryMaliciousBehavior::ConflictingObjectRoot {
            poisoned_root,
            endpoints,
        } => encode_endpoint_batch(EncodeEndpointBatchParams {
            member: ctx.member,
            source_id: ctx.member.source_id(),
            object_root: poisoned_root,
            output_form: ctx.expected_output_form,
            endpoints: endpoints.endpoints(),
        }),
        DiscoveryMaliciousBehavior::SpoofedSourceAttribution {
            spoofed_source_id,
            endpoints,
        } => encode_endpoint_batch(EncodeEndpointBatchParams {
            member: ctx.member,
            source_id: spoofed_source_id,
            object_root: ctx.expected_object_root,
            output_form: ctx.expected_output_form,
            endpoints: endpoints.endpoints(),
        }),
        DiscoveryMaliciousBehavior::MismatchedBatchOutputForm {
            override_output_form,
            endpoints,
        } => encode_endpoint_batch(EncodeEndpointBatchParams {
            member: ctx.member,
            source_id: ctx.member.source_id(),
            object_root: ctx.expected_object_root,
            output_form: override_output_form,
            endpoints: endpoints.endpoints(),
        }),
        DiscoveryMaliciousBehavior::OversizedCandidateBatch { template_endpoint } => {
            let oversized_count = ctx
                .effective_limit
                .checked_add(1_usize)
                .filter(|&count| count <= MAX_CANDIDATES_PER_SOURCE_LIMIT);
            let Some(count) = oversized_count else {
                return Err(DiscoveryError::from_member_source(
                    DiscoveryMemberSourceErrorParams {
                        disposition: DiscoveryDisposition::ValueRefusal,
                        member: ctx.member,
                        source: Box::new(
                            DiscoverySubstituteMemberError::OversizedInjectionAtHardCeiling {
                                member: ctx.member,
                                invocation_sequence: ctx.invocation_sequence,
                                effective_limit: ctx.effective_limit,
                            },
                        ),
                    },
                ));
            };
            let repeated = vec![template_endpoint; count];
            encode_endpoint_batch(EncodeEndpointBatchParams {
                member: ctx.member,
                source_id: ctx.member.source_id(),
                object_root: ctx.expected_object_root,
                output_form: ctx.expected_output_form,
                endpoints: &repeated,
            })
        }
        DiscoveryMaliciousBehavior::MalformedCandidateEncoding { deterministic_seed } => {
            let mut seed_bytes = [0x5A_u8; 32];
            seed_bytes[0] = ctx.member.wire_code();
            seed_bytes[4..8].copy_from_slice(&deterministic_seed.to_le_bytes());
            let config = Config {
                cases: 1,
                failure_persistence: None,
                ..Config::default()
            };
            let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
            let mut runner = TestRunner::new_with_rng(config, rng);
            let strategy = arb_malformed_candidate_peer_product_for_form(
                ctx.expected_output_form.candidate_peer_form(),
            );
            let Ok(tree) = strategy.new_tree(&mut runner) else {
                return Err(DiscoveryError::from_member_source(
                    DiscoveryMemberSourceErrorParams {
                        disposition: DiscoveryDisposition::ValueRefusal,
                        member: ctx.member,
                        source: Box::new(
                            DiscoverySubstituteMemberError::MalformedCandidateGenerationFailed {
                                member: ctx.member,
                                invocation_sequence: ctx.invocation_sequence,
                                deterministic_seed,
                            },
                        ),
                    },
                ));
            };
            DiscoveryMemberCandidateBatch::try_new(DiscoveryMemberCandidateBatchConstructorParams {
                output_form: ctx.expected_output_form,
                candidates: vec![tree.current()],
            })
            .map_err(|err| {
                DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(ctx.member),
                    detail: DiscoveryRefusalDetail::Declaration(err),
                })
            })
        }
    }
}
