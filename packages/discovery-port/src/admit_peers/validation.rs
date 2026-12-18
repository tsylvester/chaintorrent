//! Private multi-homed query, prior candidate-set, batch-header, and per-candidate receipt/policy validation helpers for [`super::admit_peers`].

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerPolicy, CandidatePeerProduct,
    DecodeCandidatePeerParams, DecodeSwarmLocatorParams, SwarmLocatorsError,
};

use crate::declaration::{
    DiscoveryCandidatePeerSet, DiscoveryCandidatePeerSetForm, DiscoveryDeclarationError,
    DiscoveryIdentifier, DiscoveryLocatorQuery, DiscoveryMemberCandidateBatch, DiscoveryOutputSlot,
    DiscoveryStagePlanParams,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams,
};

use super::interface::{
    AdmitPeersParams, InternalAdmitPeersUnitReturn, InternalDecodedCandidateViewReturn,
    InternalValidatedExistingSeedReturn, InternalValidatedQueryRootReturn,
    ValidatedExistingPeerSeed,
};

/// Constructs a `DiscoveryDisposition::ValueRefusal` family-refusal [`DiscoveryError`].
pub(super) fn value_refusal_error(
    member: Option<DiscoveryIdentifier>,
    detail: DiscoveryRefusalDetail,
) -> DiscoveryError {
    DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
        disposition: DiscoveryDisposition::ValueRefusal,
        member,
        detail,
    })
}

/// Receipt-decodes every locator in `query` sequentially and verifies identical `64`-byte [`MerkleRoot`] identity across multi-homed locators.
pub(super) fn validate_query_locators(
    query: &DiscoveryLocatorQuery,
) -> InternalValidatedQueryRootReturn {
    let Some((primary, secondaries)) = query.locators().split_first() else {
        return Err(value_refusal_error(
            None,
            DiscoveryRefusalDetail::Declaration(DiscoveryDeclarationError::EmptyQueryLocators),
        ));
    };
    let primary_decoded = primary
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: query.query_form().swarm_locator_form(),
        })
        .map_err(|error| value_refusal_error(None, DiscoveryRefusalDetail::SwarmLocators(error)))?;
    let expected_root = *primary_decoded.view.target.object_root();

    let mut secondary_roots = Vec::with_capacity(secondaries.len());
    for secondary in secondaries {
        let decoded = secondary
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: secondary.form(),
            })
            .map_err(|error| {
                value_refusal_error(None, DiscoveryRefusalDetail::SwarmLocators(error))
            })?;
        secondary_roots.push(*decoded.view.target.object_root());
    }

    for actual_root in secondary_roots {
        if actual_root != expected_root {
            return Err(value_refusal_error(
                None,
                DiscoveryRefusalDetail::QueryObjectRootMismatch {
                    expected_root,
                    actual_root,
                },
            ));
        }
    }

    Ok(expected_root)
}

/// Validates an optional prior [`DiscoveryCandidatePeerSet`] against `stage_output_form`, configured sources, `max_aggregated_candidates`, and `expected_root`, seeding first-arrival deduplication state.
pub(super) fn validate_existing_peer_set(
    stage_plan: &DiscoveryStagePlanParams,
    stage_output_form: DiscoveryCandidatePeerSetForm,
    expected_root: MerkleRoot,
    existing_peer_set: Option<DiscoveryCandidatePeerSet>,
) -> InternalValidatedExistingSeedReturn {
    let Some(existing_set) = existing_peer_set else {
        return Ok(ValidatedExistingPeerSeed {
            seen_keys: BTreeSet::new(),
            contributing_sources: BTreeSet::new(),
            admitted_candidates: Vec::new(),
        });
    };

    let received_form = existing_set.output_form();
    if received_form != stage_output_form {
        return Err(value_refusal_error(
            None,
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::StageCandidatePeerSet {
                    slot: DiscoveryOutputSlot::CandidatePeerSet,
                    expected_form: stage_output_form,
                    received_form,
                },
            },
        ));
    }

    for &source in existing_set.contributing_sources() {
        if !stage_plan.includes_source(source) {
            return Err(value_refusal_error(
                Some(source),
                DiscoveryRefusalDetail::UnselectedIdentifier { identifier: source },
            ));
        }
    }

    let actual_count = existing_set.candidates().len();
    let max_count = stage_plan.max_aggregated_candidates();
    if actual_count > max_count {
        tracing::warn!(
            setting = "max_aggregated_candidates",
            actual_count,
            max_count,
            admitted_peer_policy = stage_plan.admitted_peer_policy().name(),
            scheme_id = stage_output_form.scheme_id().name(),
            output_codec_kind = stage_output_form.codec_kind().name(),
            "existing candidate peer set exceeds max_aggregated_candidates"
        );
        return Err(value_refusal_error(
            None,
            DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::AggregatedCandidateCountExceedsMaximum {
                    actual_count,
                    max_count,
                },
            ),
        ));
    }

    let contributing_sources = existing_set.contributing_sources().clone();
    let accepted_form = stage_output_form.candidate_peer_form();
    let mut seen_keys = BTreeSet::new();
    let mut admitted_candidates = Vec::with_capacity(actual_count);

    for existing_candidate in existing_set.candidates() {
        let decoded = existing_candidate
            .decode_receipt(DecodeCandidatePeerParams { accepted_form })
            .map_err(|error| {
                value_refusal_error(None, DiscoveryRefusalDetail::SwarmLocators(error))
            })?;
        let existing_source = DiscoveryIdentifier::from_source_id(decoded.view.source_id);
        if !stage_plan.includes_source(existing_source) {
            return Err(value_refusal_error(
                Some(existing_source),
                DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: existing_source,
                },
            ));
        }
        if decoded.view.object_root != expected_root {
            return Err(value_refusal_error(
                Some(existing_source),
                DiscoveryRefusalDetail::CandidateObjectRootMismatch {
                    source: existing_source,
                    expected_root,
                    actual_root: decoded.view.object_root,
                },
            ));
        }
        if seen_keys.insert(decoded.view.deduplication_key()) {
            admitted_candidates.push(existing_candidate.clone());
        }
    }

    Ok(ValidatedExistingPeerSeed {
        seen_keys,
        contributing_sources,
        admitted_candidates,
    })
}

/// Validates a per-source [`DiscoveryMemberCandidateBatch`] header against configured sources, optional `expected_member_forms`, inherited `expected_scheme_id`, and `max_candidates_per_source` ahead of candidate byte decoding.
pub(super) fn validate_batch_header(
    params: &AdmitPeersParams,
    expected_scheme_id: CommitmentSchemeId,
    batch: &DiscoveryMemberCandidateBatch,
) -> InternalAdmitPeersUnitReturn {
    let source = batch.source();
    if !params.stage_plan.includes_source(source) {
        return Err(value_refusal_error(
            Some(source),
            DiscoveryRefusalDetail::UnselectedIdentifier { identifier: source },
        ));
    }

    let received_form = batch.output_form();
    if let Some(&expected_form) = params.expected_member_forms.get(&source)
        && received_form != expected_form
    {
        return Err(value_refusal_error(
            Some(source),
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch {
                    slot: DiscoveryOutputSlot::CandidatePeerSet,
                    expected_form,
                    received_form,
                },
            },
        ));
    }

    let actual_scheme_id = received_form.scheme_id();
    if actual_scheme_id != expected_scheme_id {
        return Err(value_refusal_error(
            Some(source),
            DiscoveryRefusalDetail::CandidateCommitmentSchemeMismatch {
                source,
                expected_scheme_id,
                actual_scheme_id,
            },
        ));
    }

    let actual_count = batch.candidates().len();
    let max_count = params.stage_plan.max_candidates_per_source();
    if actual_count > max_count {
        tracing::warn!(
            setting = "max_candidates_per_source",
            source = source.name(),
            actual_count,
            max_count,
            scheme_id = expected_scheme_id.name(),
            output_codec_kind = received_form.codec_kind().name(),
            "member candidate batch exceeds max_candidates_per_source"
        );
        return Err(value_refusal_error(
            Some(source),
            DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::MemberBatchExceedsSourceLimit {
                    actual_count,
                    max_count,
                },
            ),
        ));
    }

    Ok(())
}

/// Receipt-decodes one [`CandidatePeerProduct`] and enforces source attribution, `expected_root` binding, and stage reachability policy with exhaustive [`SwarmLocatorsError`] classification.
pub(super) fn decode_and_validate_batch_candidate(
    source: DiscoveryIdentifier,
    accepted_form: CandidatePeerForm,
    expected_root: MerkleRoot,
    required_policy: CandidatePeerPolicy,
    candidate: &CandidatePeerProduct,
) -> InternalDecodedCandidateViewReturn {
    let decoded = candidate
        .decode_receipt(DecodeCandidatePeerParams { accepted_form })
        .map_err(|error| {
            value_refusal_error(Some(source), DiscoveryRefusalDetail::SwarmLocators(error))
        })?;
    let view = decoded.view;

    if view.source_id != source.source_id() {
        return Err(value_refusal_error(
            Some(source),
            DiscoveryRefusalDetail::CandidateSourceAttributionMismatch {
                expected_source: source,
                actual_source_id: view.source_id,
            },
        ));
    }

    if view.object_root != expected_root {
        return Err(value_refusal_error(
            Some(source),
            DiscoveryRefusalDetail::CandidateObjectRootMismatch {
                source,
                expected_root,
                actual_root: view.object_root,
            },
        ));
    }

    if let Err(policy_error) = view.endpoint.satisfies_policy(required_policy) {
        let detail = match policy_error {
            SwarmLocatorsError::DisallowedPeerIpReachability {
                actual_reachability,
                ..
            } => DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
                source,
                required_policy,
                endpoint_kind: view.endpoint.kind(),
                ip_reachability: Some(actual_reachability),
            },
            SwarmLocatorsError::InvalidOverlayRelayUri { byte_length } => {
                let is_overlay_relay = match &view.endpoint {
                    CandidatePeerEndpoint::OverlayRelay(_) => true,
                    CandidatePeerEndpoint::Ipv4(_) | CandidatePeerEndpoint::Ipv6(_) => false,
                };
                if is_overlay_relay
                    && required_policy == CandidatePeerPolicy::GlobalUnicastAdmitted
                    && view
                        .endpoint
                        .satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted)
                        .is_ok()
                {
                    DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
                        source,
                        required_policy,
                        endpoint_kind: view.endpoint.kind(),
                        ip_reachability: None,
                    }
                } else {
                    DiscoveryRefusalDetail::SwarmLocators(
                        SwarmLocatorsError::InvalidOverlayRelayUri { byte_length },
                    )
                }
            }
            malformed_error @ (SwarmLocatorsError::ZeroPeerPort
            | SwarmLocatorsError::AllZeroOverlayEndpointId
            | SwarmLocatorsError::CanonicalCodec(_)
            | SwarmLocatorsError::DeploymentIdentity(_)
            | SwarmLocatorsError::MerkleCommitment(_)
            | SwarmLocatorsError::EmptyCanonicalEncoding
            | SwarmLocatorsError::UnsupportedEncodingVersion { .. }
            | SwarmLocatorsError::UnknownIdentifierName { .. }
            | SwarmLocatorsError::UnknownWireCode { .. }
            | SwarmLocatorsError::LocatorFormMismatch { .. }
            | SwarmLocatorsError::LocatorViewDoesNotMatchForm
            | SwarmLocatorsError::EncodedHeaderTagMismatch
            | SwarmLocatorsError::NonCanonicalReencoding
            | SwarmLocatorsError::AllZeroBtih
            | SwarmLocatorsError::InvalidMagnetUri { .. }
            | SwarmLocatorsError::MagnetBtihMismatch
            | SwarmLocatorsError::ForbiddenPeerEndpointInLocator
            | SwarmLocatorsError::NonCanonicalEmptyRelayHint { .. }
            | SwarmLocatorsError::InvalidRelayHintUri { .. }
            | SwarmLocatorsError::CandidatePeerFormMismatch { .. }
            | SwarmLocatorsError::CandidatePeerSchemeMismatch { .. }
            | SwarmLocatorsError::NonZeroOverlayRelayPort { .. }
            | SwarmLocatorsError::InvalidEndpointPayloadLength { .. }) => {
                DiscoveryRefusalDetail::SwarmLocators(malformed_error)
            }
        };
        return Err(value_refusal_error(Some(source), detail));
    }

    Ok(view)
}
