//! Constructors and projections for boundary query, per-member candidate batch, and aggregated candidate-peer-set value objects in [`super`].

use std::collections::BTreeSet;

use protocol_products::swarm_locators::{CandidatePeerProduct, SwarmLocatorProduct};

use super::interface::{
    DiscoveryCandidatePeerSet, DiscoveryCandidatePeerSetConstructorParams,
    DiscoveryCandidatePeerSetForm, DiscoveryCandidatePeerSetTryNewReturn,
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm,
    DiscoveryLocatorQueryTryNewReturn, DiscoveryMemberCandidateBatch,
    DiscoveryMemberCandidateBatchConstructorParams, DiscoveryMemberCandidateBatchTryNewReturn,
    DiscoveryMemberOutputForm, EmptyDiscoveryCandidatePeerSetParams,
    EmptyDiscoveryMemberCandidateBatchParams, MAX_AGGREGATED_CANDIDATE_PEERS,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MAX_DISCOVERY_LOCATORS_PER_QUERY,
    SingleDiscoveryLocatorQueryParams, SingleDiscoveryMemberCandidateBatchParams,
};

impl DiscoveryLocatorQuery {
    /// Validates and constructs a bounded multi-homed [`DiscoveryLocatorQuery`].
    pub fn try_new(
        params: DiscoveryLocatorQueryConstructorParams,
    ) -> DiscoveryLocatorQueryTryNewReturn {
        let Some((primary, secondaries)) = params.locators.split_first() else {
            return Err(DiscoveryDeclarationError::EmptyQueryLocators);
        };
        if params.locators.len() > MAX_DISCOVERY_LOCATORS_PER_QUERY {
            return Err(DiscoveryDeclarationError::TooManyQueryLocators {
                actual_count: params.locators.len(),
                max_count: MAX_DISCOVERY_LOCATORS_PER_QUERY,
            });
        }
        let expected_primary_form = params.query_form.swarm_locator_form();
        let actual_primary_form = primary.form();
        if actual_primary_form != expected_primary_form {
            return Err(DiscoveryDeclarationError::PrimaryQueryLocatorFormMismatch {
                expected_form: expected_primary_form,
                actual_form: actual_primary_form,
            });
        }
        let expected_scope = params.query_form.scope();
        let expected_scheme_id = params.query_form.scheme_id();
        for secondary in secondaries {
            let actual_form = secondary.form();
            if actual_form.scope() != expected_scope
                || actual_form.scheme_id() != expected_scheme_id
            {
                return Err(
                    DiscoveryDeclarationError::SecondaryQueryLocatorScopeOrSchemeMismatch {
                        expected_scope,
                        expected_scheme_id,
                        actual_form,
                    },
                );
            }
        }
        Ok(Self {
            query_form: params.query_form,
            locators: params.locators,
        })
    }

    /// Returns the primary [`DiscoveryLocatorQueryForm`].
    #[must_use]
    pub const fn query_form(&self) -> DiscoveryLocatorQueryForm {
        self.query_form
    }

    /// Borrows the validated non-empty sequence of [`SwarmLocatorProduct`] entries.
    #[must_use]
    pub fn locators(&self) -> &[SwarmLocatorProduct] {
        &self.locators
    }

    /// Constructs a single-locator [`DiscoveryLocatorQuery`] infallibly by deriving `query_form` from `params.locator.form()`.
    #[must_use]
    pub fn from_single_locator(params: SingleDiscoveryLocatorQueryParams) -> Self {
        let query_form = DiscoveryLocatorQueryForm::from_swarm_locator_form(params.locator.form());
        Self {
            query_form,
            locators: vec![params.locator],
        }
    }
}

impl DiscoveryMemberCandidateBatch {
    /// Validates and constructs a per-member source-tagged candidate peer batch.
    pub fn try_new(
        params: DiscoveryMemberCandidateBatchConstructorParams,
    ) -> DiscoveryMemberCandidateBatchTryNewReturn {
        if params.candidates.len() > MAX_CANDIDATES_PER_SOURCE_LIMIT {
            return Err(DiscoveryDeclarationError::MemberBatchExceedsSourceLimit {
                actual_count: params.candidates.len(),
                max_count: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            });
        }
        let expected_form = params.output_form.candidate_peer_form();
        for candidate in &params.candidates {
            let actual_form = candidate.form();
            if actual_form != expected_form {
                return Err(DiscoveryDeclarationError::MemberCandidateFormMismatch {
                    expected_form,
                    actual_form,
                });
            }
        }
        Ok(Self {
            output_form: params.output_form,
            candidates: params.candidates,
        })
    }

    /// Projects the emitting [`DiscoveryIdentifier`] from `self.output_form`.
    #[must_use]
    pub const fn source(&self) -> DiscoveryIdentifier {
        self.output_form.source()
    }

    /// Returns this batch's [`DiscoveryMemberOutputForm`].
    #[must_use]
    pub const fn output_form(&self) -> DiscoveryMemberOutputForm {
        self.output_form
    }

    /// Borrows the ordered slice of [`CandidatePeerProduct`] items observed from `self.source()`.
    #[must_use]
    pub fn candidates(&self) -> &[CandidatePeerProduct] {
        &self.candidates
    }

    /// Constructs an empty `0`-candidate [`DiscoveryMemberCandidateBatch`] infallibly under `params.output_form`.
    #[must_use]
    pub const fn empty(params: EmptyDiscoveryMemberCandidateBatchParams) -> Self {
        Self {
            output_form: params.output_form,
            candidates: Vec::new(),
        }
    }

    /// Constructs a single-candidate [`DiscoveryMemberCandidateBatch`] infallibly by deriving `output_form` from `params.source` and `params.candidate.form()`.
    #[must_use]
    pub fn from_single_candidate(params: SingleDiscoveryMemberCandidateBatchParams) -> Self {
        let candidate_form = params.candidate.form();
        let output_form = DiscoveryMemberOutputForm::from_member_policy(
            params.source,
            candidate_form.policy(),
            candidate_form.scheme_id(),
            candidate_form.codec_kind(),
        );
        Self {
            output_form,
            candidates: vec![params.candidate],
        }
    }
}

impl DiscoveryCandidatePeerSet {
    /// Validates and constructs an admitted multi-source candidate peer set.
    pub fn try_new(
        params: DiscoveryCandidatePeerSetConstructorParams,
    ) -> DiscoveryCandidatePeerSetTryNewReturn {
        if params.candidates.len() > MAX_AGGREGATED_CANDIDATE_PEERS {
            return Err(
                DiscoveryDeclarationError::AggregatedCandidateCountExceedsMaximum {
                    actual_count: params.candidates.len(),
                    max_count: MAX_AGGREGATED_CANDIDATE_PEERS,
                },
            );
        }
        let expected_form = params.output_form.candidate_peer_form();
        for candidate in &params.candidates {
            let actual_form = candidate.form();
            if actual_form != expected_form {
                return Err(DiscoveryDeclarationError::AggregatedCandidateFormMismatch {
                    expected_form,
                    actual_form,
                });
            }
        }
        Ok(Self {
            output_form: params.output_form,
            contributing_sources: params.contributing_sources,
            candidates: params.candidates,
        })
    }

    /// Returns this candidate set's [`DiscoveryCandidatePeerSetForm`].
    #[must_use]
    pub const fn output_form(&self) -> DiscoveryCandidatePeerSetForm {
        self.output_form
    }

    /// Borrows the deduplicated [`DiscoveryIdentifier`] set of contributing discovery adapters.
    #[must_use]
    pub const fn contributing_sources(&self) -> &BTreeSet<DiscoveryIdentifier> {
        &self.contributing_sources
    }

    /// Borrows the first-arrival-ordered slice of admitted [`CandidatePeerProduct`] items.
    #[must_use]
    pub fn candidates(&self) -> &[CandidatePeerProduct] {
        &self.candidates
    }

    /// Constructs an empty `0`-candidate / `0`-source [`DiscoveryCandidatePeerSet`] infallibly under `params.output_form`.
    #[must_use]
    pub const fn empty(params: EmptyDiscoveryCandidatePeerSetParams) -> Self {
        Self {
            output_form: params.output_form,
            contributing_sources: BTreeSet::new(),
            candidates: Vec::new(),
        }
    }
}
