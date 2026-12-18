//! Boundary query, invocation payload, per-member candidate-batch, aggregated candidate-peer-set, and typed error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerProduct, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorScope,
};

use super::interface::{
    DiscoveryCandidatePeerSetForm, DiscoveryDeclarationDomain, DiscoveryIdentifier,
    DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm,
};

/// Constructor parameters for [`DiscoveryLocatorQuery::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryLocatorQueryConstructorParams {
    pub query_form: DiscoveryLocatorQueryForm,
    pub locators: Vec<SwarmLocatorProduct>,
}

/// Two-arm return type for [`DiscoveryLocatorQuery::try_new`].
pub type DiscoveryLocatorQueryTryNewReturn =
    Result<DiscoveryLocatorQuery, DiscoveryDeclarationError>;

/// Infallible single-locator parameters for [`DiscoveryLocatorQuery::from_single_locator`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SingleDiscoveryLocatorQueryParams {
    pub locator: SwarmLocatorProduct,
}

/// Validated multi-homed locator query (`1..=MAX_DISCOVERY_LOCATORS_PER_QUERY`) entering `discovery-port`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryLocatorQuery {
    pub(super) query_form: DiscoveryLocatorQueryForm,
    pub(super) locators: Vec<SwarmLocatorProduct>,
}

/// Closed invocation envelope distinguishing fresh locator queries from key-only stage resumes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DiscoveryInvocationEnvelope {
    Fresh(DiscoveryLocatorQuery),
    ResumeByKey,
}

/// Family-call and port invocation payload pairing [`StageIdempotencyKey`] with [`DiscoveryInvocationEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryInvocationPayload {
    pub idempotency_key: StageIdempotencyKey,
    pub envelope: DiscoveryInvocationEnvelope,
}

/// Constructor parameters for [`DiscoveryMemberCandidateBatch::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryMemberCandidateBatchConstructorParams {
    pub output_form: DiscoveryMemberOutputForm,
    pub candidates: Vec<CandidatePeerProduct>,
}

/// Two-arm return type for [`DiscoveryMemberCandidateBatch::try_new`].
pub type DiscoveryMemberCandidateBatchTryNewReturn =
    Result<DiscoveryMemberCandidateBatch, DiscoveryDeclarationError>;

/// Infallible empty-batch parameters for [`DiscoveryMemberCandidateBatch::empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyDiscoveryMemberCandidateBatchParams {
    pub output_form: DiscoveryMemberOutputForm,
}

/// Infallible single-candidate parameters for [`DiscoveryMemberCandidateBatch::from_single_candidate`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SingleDiscoveryMemberCandidateBatchParams {
    pub source: DiscoveryIdentifier,
    pub candidate: CandidatePeerProduct,
}

/// Validated per-member source-tagged candidate peer batch (`0..=MAX_CANDIDATES_PER_SOURCE_LIMIT`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryMemberCandidateBatch {
    pub(super) output_form: DiscoveryMemberOutputForm,
    pub(super) candidates: Vec<CandidatePeerProduct>,
}

/// Constructor parameters for [`DiscoveryCandidatePeerSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryCandidatePeerSetConstructorParams {
    pub output_form: DiscoveryCandidatePeerSetForm,
    pub contributing_sources: BTreeSet<DiscoveryIdentifier>,
    pub candidates: Vec<CandidatePeerProduct>,
}

/// Two-arm return type for [`DiscoveryCandidatePeerSet::try_new`].
pub type DiscoveryCandidatePeerSetTryNewReturn =
    Result<DiscoveryCandidatePeerSet, DiscoveryDeclarationError>;

/// Infallible empty-set parameters for [`DiscoveryCandidatePeerSet::empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyDiscoveryCandidatePeerSetParams {
    pub output_form: DiscoveryCandidatePeerSetForm,
}

/// Validated stage-admitted multi-source candidate peer set (`0..=MAX_AGGREGATED_CANDIDATE_PEERS`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryCandidatePeerSet {
    pub(super) output_form: DiscoveryCandidatePeerSetForm,
    pub(super) contributing_sources: BTreeSet<DiscoveryIdentifier>,
    pub(super) candidates: Vec<CandidatePeerProduct>,
}

/// Uniquely owned thread-safe error surfaced by [`super`] identifier, form, declaration, plan, query, batch, and candidate-set constructors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveryDeclarationError {
    UnknownIdentifierName {
        domain: DiscoveryDeclarationDomain,
        unrecognized_name: String,
    },
    UnknownWireCode {
        domain: DiscoveryDeclarationDomain,
        wire_code: u8,
    },
    EmptyExpectedChainLocatorForms,
    RootOnlyLocatorInChainDeploymentExpectation {
        offending_form: SwarmLocatorForm,
    },
    EmptySupportedEndpointKinds,
    MissingOverlayRelaySupportOnSeederMap,
    EmptyAcceptedQueryForms,
    EmptySupportedOutputCodecs,
    CandidateLimitOutOfBounds {
        actual_limit: usize,
        min_limit: usize,
        max_limit: usize,
    },
    UnexpectedInnerServiceOnNonSeederMap {
        member: DiscoveryIdentifier,
    },
    MissingSeederMapInnerChainExpectation,
    PostAdmissionFailureFlagDisabled {
        member: DiscoveryIdentifier,
    },
    EmptyConfiguredSources,
    AggregatedCandidateLimitOutOfBounds {
        actual_limit: usize,
        min_limit: usize,
        max_limit: usize,
    },
    EmptyQueryLocators,
    TooManyQueryLocators {
        actual_count: usize,
        max_count: usize,
    },
    PrimaryQueryLocatorFormMismatch {
        expected_form: SwarmLocatorForm,
        actual_form: SwarmLocatorForm,
    },
    SecondaryQueryLocatorScopeOrSchemeMismatch {
        expected_scope: SwarmLocatorScope,
        expected_scheme_id: CommitmentSchemeId,
        actual_form: SwarmLocatorForm,
    },
    MemberBatchExceedsSourceLimit {
        actual_count: usize,
        max_count: usize,
    },
    MemberCandidateFormMismatch {
        expected_form: CandidatePeerForm,
        actual_form: CandidatePeerForm,
    },
    AggregatedCandidateCountExceedsMaximum {
        actual_count: usize,
        max_count: usize,
    },
    AggregatedCandidateFormMismatch {
        expected_form: CandidatePeerForm,
        actual_form: CandidatePeerForm,
    },
}
