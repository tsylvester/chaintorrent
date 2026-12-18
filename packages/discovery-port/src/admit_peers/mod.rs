//! Candidate peer-address validation and first-arrival deduplication helper refusing bogon, disallowed-reachability, and malformed endpoints over [`crate::declaration`], [`crate::error`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This folder sits above [`crate::declaration`] and [`crate::error`] inside `discovery-port` as a pure deterministic synchronous peer-admission helper with zero injected process-boundary ports and zero concrete or adapter dependencies.
//! Receipt-decoding member candidate batches (`ObservedUnfiltered`, `LocalNetwork`, or `GlobalUnicast`) and enforcing the stage's `DiscoveryAdmittedPeerPolicy` (`LocalNetwork` or `GlobalUnicast`) at family admission lets untrusted wire observations cross `discovery-port` with source attribution intact (so concurrent non-authoritative aggregation isolates a failing or poisoned source under `DiscoveryDisposition::ValueRefusal` without losing honest sibling sources) while guaranteeing that IANA bogons, zero-port sockets, all-zero `OverlayRelay` commitments, malformed encodings or URIs, spoofed `DiscoverySourceId` attributions, cross-scheme descriptors, and wrong-object `MerkleRoot` announcements never enter `DiscoveryCandidatePeerSet` or exit the family.
//! Accepting an optional prior `DiscoveryCandidatePeerSet` alongside arrival-ordered `DiscoveryMemberCandidateBatch` sequences preserves first-arrival `(object_root, endpoint)` deduplication priority and prior `contributing_sources` across incremental concurrent source completions without sharing any transport engine handle with `transport-port` and without admitting Layer-1 raw `ip:port` locators (`BX09`) or static on-chain seeder snapshots (`BX12`).
//!
//! Requirements:
//! - `SW-02`
//!
//! Architectural surface and owned types:
//! - Named collection, two-arm outcome, and function-signature aliases:
//!   - `ExpectedDiscoveryMemberOutputFormMap` (`BTreeMap<DiscoveryIdentifier, DiscoveryMemberOutputForm>` over [`crate::declaration`], deterministically ordered by `DiscoveryIdentifier` with zero `HashMap` iteration variance).
//!   - `AdmitPeersReturn` (`Result<AdmitPeersSuccessReturn, DiscoveryError>` over [`crate::error`]).
//!   - `AdmitPeersFn` (`fn(&AdmitPeersDeps, AdmitPeersParams, AdmitPeersPayload) -> AdmitPeersReturn`).
//! - Standalone four-slot signature structs and primary entrypoint:
//!   - `AdmitPeersDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` fieldless unit struct `pub struct AdmitPeersDeps;`, holding zero collaborators because `admit_peers` performs pure deterministic synchronous in-memory product verification and deduplication without accessing OS clocks, entropy, filesystems, or process-boundary ports).
//!   - `AdmitPeersParams` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `pub stage_plan: DiscoveryStagePlanParams` — validated stage plan parameters from [`crate::declaration`] fixing `configured_sources`, `admitted_peer_policy` (`LocalNetwork` or `GlobalUnicast`), `output_codec_kind`, `max_candidates_per_source`, and `max_aggregated_candidates`.
//!     - `pub expected_member_forms: ExpectedDiscoveryMemberOutputFormMap` — `DiscoveryIdentifier`-keyed map of expected `DiscoveryMemberOutputForm` descriptors computed from configured member declarations (`BTreeMap::new()` when per-member output forms are unconstrained beyond `stage_plan` and `query`; enforces exact `DiscoveryMemberOutputForm` agreement ahead of candidate decoding for every mapped `DiscoveryIdentifier`).
//!   - `AdmitPeersPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `pub query: DiscoveryLocatorQuery` — multi-homed swarm-locator query from [`crate::declaration`] whose receipt-decoded `SwarmLocatorProduct`s ([`protocol_products::swarm_locators`]) establish the single target `MerkleRoot` and `CommitmentSchemeId` ([`protocol_products::merkle_commitment`]) governing every candidate peer.
//!     - `pub existing_peer_set: Option<DiscoveryCandidatePeerSet>` — optional previously admitted stage `DiscoveryCandidatePeerSet` from earlier-arriving non-authoritative discovery sources, seeding `BTreeSet<CandidatePeerDeduplicationKey>` in first-arrival order and preserving prior `contributing_sources`.
//!     - `pub batches: Vec<DiscoveryMemberCandidateBatch>` — arrival-ordered sequence of per-source candidate peer batches from [`crate::declaration`], where `Vec` order carries first-arrival deduplication precedence across concurrent non-authoritative discovery sources and within each adapter's observation sequence (batches may be empty and a configured `DiscoveryIdentifier` may appear across multiple batches).
//!   - `AdmitPeersSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `pub candidate_peer_set: DiscoveryCandidatePeerSet` — validated stage-admitted `DiscoveryCandidatePeerSet` carrying `stage_plan.compute_stage_output_form(query.query_form())`, `contributing_sources` (every `DiscoveryIdentifier` from `existing_peer_set` unioned with every validated non-empty batch's `source()`), and first-arrival-ordered endpoint-deduplicated `CandidatePeerProduct`s encoded under the stage's admitted `CandidatePeerForm`.
//!     - `pub expected_object_root: MerkleRoot` — authenticated `64`-byte swarm-object `MerkleRoot` decoded and verified across all locators in `payload.query`.
//!     - `pub newly_admitted_count: usize` — count of distinct newly admitted `CandidatePeerProduct`s appended from `payload.batches` during this call.
//!     - `pub duplicate_count: usize` — count of valid duplicate candidate observations in `payload.batches` suppressed by first-arrival `CandidatePeerDeduplicationKey` deduplication against `payload.existing_peer_set`, earlier batches in `payload.batches`, or earlier observations in the same batch.
//!     - `pub capacity_dropped_count: usize` — count of valid unique candidate observations in `payload.batches` omitted after `candidate_peer_set.candidates().len()` reached `params.stage_plan.max_aggregated_candidates()`, conserving total validated batch candidates as `newly_admitted_count + duplicate_count + capacity_dropped_count`.
//!   - `pub fn admit_peers(deps: &AdmitPeersDeps, params: AdmitPeersParams, payload: AdmitPeersPayload) -> AdmitPeersReturn` — validates `payload.query`, optional `payload.existing_peer_set`, and `payload.batches`, emitting structured `tracing` events naming `"max_candidates_per_source"` or `"max_aggregated_candidates"` and canonical `.name()` identifier spellings (with zero `Debug` output and zero raw untrusted bytes) whenever either configured bound is reached.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct (`AdmitPeersDepsOverrides` and `build_admit_peers_deps`, `AdmitPeersParamsOverrides` and `build_admit_peers_params`, `AdmitPeersPayloadOverrides` and `build_admit_peers_payload`, `AdmitPeersSuccessReturnOverrides` and `build_admit_peers_success_return`), plus production-signature function mock `mock_admit_peers` (`AdmitPeersFn`).
//!
//! Branches (`admit_peers`):
//! - `BRANCH-QUERY-LOCATOR-DECODE-REFUSAL`: Condition: any `SwarmLocatorProduct` in `payload.query.locators()` (`locators[0]` decoded under `payload.query.query_form().swarm_locator_form()`, or any multi-homed `secondary` in `&payload.query.locators()[1..]` decoded under `secondary.form()`) fails `SwarmLocatorProduct::decode_receipt`.
//!   Decision: decodes `payload.query.locators()` sequentially ahead of existing-set or candidate-batch inspection and halts fail-closed on the first malformed or non-canonical locator encoding.
//!   Dependency: `DiscoveryLocatorQuery::query_form`, `DiscoveryLocatorQuery::locators`, `DiscoveryLocatorQueryForm::swarm_locator_form` from [`crate::declaration`], `SwarmLocatorProduct::form`, `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: None`, and `DiscoveryRefusalDetail::SwarmLocators(error)` carrying the underlying `SwarmLocatorsError` unchanged.
//! - `BRANCH-QUERY-MULTI-HOMED-ROOT-MISMATCH`: Condition: every `SwarmLocatorProduct` in `payload.query.locators()` passes `SwarmLocatorProduct::decode_receipt`, `payload.query.locators().len() >= 2`, and a secondary multi-homed locator decodes to `actual_root = *secondary_view.target.object_root()` unequal to `expected_root = *primary_view.target.object_root()`.
//!   Decision: enforces identical `64`-byte `MerkleRoot` target identity across all multi-homed query locators before peer admission begins.
//!   Dependency: `SwarmLocatorProduct::decode_receipt`, `SwarmLocatorTargetView::object_root` from [`protocol_products::swarm_locators`], `PartialEq::eq` on `MerkleRoot` from [`protocol_products::merkle_commitment`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: None`, and `DiscoveryRefusalDetail::QueryObjectRootMismatch { expected_root, actual_root }`.
//! - `BRANCH-EXISTING-SET-FORM-SOURCE-OR-BOUND-REFUSAL`: Condition: `payload.query` validates, `payload.existing_peer_set` is `Some(existing_set)`, and either `existing_set.output_form() != stage_output_form` (where `stage_output_form = params.stage_plan.compute_stage_output_form(payload.query.query_form())`), any `&source` in `existing_set.contributing_sources()` (iterated in ascending `BTreeSet` order) satisfies `!params.stage_plan.includes_source(source)`, or `existing_set.candidates().len() > params.stage_plan.max_aggregated_candidates()`.
//!   Decision: checks `existing_set.output_form()`, `existing_set.contributing_sources()`, and `existing_set.candidates().len()` in that order ahead of existing-candidate decoding, emitting a structured `tracing` event naming `"max_aggregated_candidates"` when the ceiling check fails.
//!   Dependency: `DiscoveryStagePlanParams::compute_stage_output_form`, `DiscoveryStagePlanParams::includes_source`, `DiscoveryStagePlanParams::max_aggregated_candidates`, `DiscoveryCandidatePeerSet::output_form`, `DiscoveryCandidatePeerSet::contributing_sources`, `DiscoveryCandidatePeerSet::candidates` from [`crate::declaration`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, carrying `(member: None, DiscoveryRefusalDetail::ReceiptFormRefusal { mismatch: DiscoveryReceiptSlotFormMismatch::StageCandidatePeerSet { slot: DiscoveryOutputSlot::CandidatePeerSet, expected_form: stage_output_form, received_form: existing_set.output_form() } })`, `(member: Some(source), DiscoveryRefusalDetail::UnselectedIdentifier { identifier: source })`, or `(member: None, DiscoveryRefusalDetail::Declaration(DiscoveryDeclarationError::AggregatedCandidateCountExceedsMaximum { actual_count: existing_set.candidates().len(), max_count: params.stage_plan.max_aggregated_candidates() }))`.
//! - `BRANCH-EXISTING-SET-CANDIDATE-REFUSAL`: Condition: `existing_set` passes form, contributing-source, and count checks, and an `existing_candidate` in `existing_set.candidates()` fails `existing_candidate.decode_receipt(DecodeCandidatePeerParams { accepted_form: stage_output_form.candidate_peer_form() })`, decodes to `existing_source = DiscoveryIdentifier::from_source_id(view.source_id)` with `!params.stage_plan.includes_source(existing_source)`, or decodes to `view.object_root != expected_root`.
//!   Decision: receipt-decodes every prior candidate in `existing_set.candidates()` to verify its canonical encoding, configured source membership, and `expected_root` binding while seeding `BTreeSet<CandidatePeerDeduplicationKey>` in first-arrival order (retaining only the first instance if `existing_set` held a repeated deduplication key).
//!   Dependency: `DiscoveryCandidatePeerSetForm::candidate_peer_form`, `DiscoveryIdentifier::from_source_id`, `DiscoveryStagePlanParams::includes_source` from [`crate::declaration`], `CandidatePeerProduct::decode_receipt` from [`protocol_products::swarm_locators`], `PartialEq::eq` on `MerkleRoot` from [`protocol_products::merkle_commitment`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, carrying `(member: None, DiscoveryRefusalDetail::SwarmLocators(error))` on receipt-decode failure, `(member: Some(existing_source), DiscoveryRefusalDetail::UnselectedIdentifier { identifier: existing_source })` on unselected source attribution, or `(member: Some(existing_source), DiscoveryRefusalDetail::CandidateObjectRootMismatch { source: existing_source, expected_root, actual_root: view.object_root })` on root mismatch.
//! - `BRANCH-BATCH-UNSELECTED-SOURCE-REFUSAL`: Condition: `payload.query` and `payload.existing_peer_set` validate, and a `batch` in `payload.batches` has `source = batch.source()` where `!params.stage_plan.includes_source(source)`.
//!   Decision: refuses candidate batches from any unconfigured `DiscoveryIdentifier` ahead of form or candidate byte decoding.
//!   Dependency: `DiscoveryMemberCandidateBatch::source`, `DiscoveryStagePlanParams::includes_source` from [`crate::declaration`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(source)`, and `DiscoveryRefusalDetail::UnselectedIdentifier { identifier: source }`.
//! - `BRANCH-BATCH-EXPECTED-FORM-MISMATCH-REFUSAL`: Condition: `params.stage_plan.includes_source(source)` holds, `params.expected_member_forms.get(&source)` returns `Some(&expected_form)`, and `batch.output_form() != expected_form`.
//!   Decision: enforces declared member output-form receipt acceptance before candidate decoding whenever `params.expected_member_forms` specifies an expected `DiscoveryMemberOutputForm` for `source`.
//!   Dependency: `BTreeMap::get`, `DiscoveryMemberCandidateBatch::output_form` from [`crate::declaration`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(source)`, and `DiscoveryRefusalDetail::ReceiptFormRefusal { mismatch: DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch { slot: DiscoveryOutputSlot::CandidatePeerSet, expected_form, received_form: batch.output_form() } }`.
//! - `BRANCH-BATCH-COMMITMENT-SCHEME-MISMATCH-REFUSAL`: Condition: `source` is configured, any mapped `expected_member_forms` entry matches, and `batch.output_form().scheme_id() != expected_scheme_id` (where `expected_scheme_id = payload.query.query_form().scheme_id()`).
//!   Decision: refuses cross-scheme candidate batches whose `CommitmentSchemeId` disagrees with `DiscoveryInputSlot::LocatorQuery` before candidate decoding.
//!   Dependency: `DiscoveryMemberOutputForm::scheme_id`, `DiscoveryLocatorQueryForm::scheme_id` from [`crate::declaration`], `PartialEq::eq` on `CommitmentSchemeId` from [`protocol_products::merkle_commitment`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(source)`, and `DiscoveryRefusalDetail::CandidateCommitmentSchemeMismatch { source, expected_scheme_id, actual_scheme_id: batch.output_form().scheme_id() }`.
//! - `BRANCH-BATCH-SOURCE-CANDIDATE-LIMIT-EXCEEDED`: Condition: `source`, optional `expected_member_forms`, and `scheme_id` validate on `batch`, and `batch.candidates().len() > params.stage_plan.max_candidates_per_source()`.
//!   Decision: refuses oversized per-source outside-intake batches before candidate byte decoding and emits a structured `tracing` event naming `"max_candidates_per_source"` and `source.name()`.
//!   Dependency: `DiscoveryMemberCandidateBatch::candidates`, `DiscoveryStagePlanParams::max_candidates_per_source`, `DiscoveryIdentifier::name` from [`crate::declaration`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(source)`, and `DiscoveryRefusalDetail::Declaration(DiscoveryDeclarationError::MemberBatchExceedsSourceLimit { actual_count: batch.candidates().len(), max_count: params.stage_plan.max_candidates_per_source() })`.
//! - `BRANCH-CANDIDATE-RECEIPT-DECODE-REFUSAL`: Condition: `batch` passes batch-level source, form, scheme, and count checks, and a `candidate` in `batch.candidates()` fails `candidate.decode_receipt(DecodeCandidatePeerParams { accepted_form: batch.output_form().candidate_peer_form() })` (including empty canonical bytes, unsupported encoding version, wire-frame corruption, form mismatch, non-canonical re-encoding, non-zero `OverlayRelay` port sentinel, invalid endpoint byte width, or policy failure inside a falsely tagged `Admitted`-form wrapper).
//!   Decision: decodes and validates each candidate's canonical product encoding through [`protocol_products::swarm_locators`] before reading any view field.
//!   Dependency: `DiscoveryMemberOutputForm::candidate_peer_form` from [`crate::declaration`], `CandidatePeerProduct::decode_receipt` from [`protocol_products::swarm_locators`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(source)`, and `DiscoveryRefusalDetail::SwarmLocators(error)` carrying the `SwarmLocatorsError` unchanged.
//! - `BRANCH-CANDIDATE-SOURCE-ATTRIBUTION-MISMATCH`: Condition: `candidate.decode_receipt` succeeds yielding `view: CandidatePeerView`, and `view.source_id != source.source_id()`.
//!   Decision: refuses spoofed or misattributed candidate views whose encoded `DiscoverySourceId` disagrees with the emitting batch's `DiscoveryIdentifier`.
//!   Dependency: `DiscoveryIdentifier::source_id` from [`crate::declaration`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(source)`, and `DiscoveryRefusalDetail::CandidateSourceAttributionMismatch { expected_source: source, actual_source_id: view.source_id }`.
//! - `BRANCH-CANDIDATE-OBJECT-ROOT-MISMATCH`: Condition: `candidate.decode_receipt` succeeds with `view.source_id == source.source_id()`, and `view.object_root != expected_root`.
//!   Decision: refuses cross-swarm poisoning candidates announcing peers for any `64`-byte `MerkleRoot` other than the query's authenticated `expected_root`.
//!   Dependency: `PartialEq::eq` on `MerkleRoot` from [`protocol_products::merkle_commitment`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(source)`, and `DiscoveryRefusalDetail::CandidateObjectRootMismatch { source, expected_root, actual_root: view.object_root }`.
//! - `BRANCH-CANDIDATE-BOGON-OR-DISALLOWED-REACHABILITY-REFUSAL`: Condition: `candidate` decodes with matching `source_id` and `expected_root`, and `view.endpoint.satisfies_policy(required_policy)` (where `required_policy = params.stage_plan.admitted_peer_policy().to_candidate_peer_policy()`) returns `Err(SwarmLocatorsError::DisallowedPeerIpReachability { actual_reachability, .. })` (an IANA `Bogon` IPv4/IPv6 socket under `LocalNetworkAdmitted` or `GlobalUnicastAdmitted`, or a `Loopback` or `PrivateOrLan` IPv4/IPv6 socket under `GlobalUnicastAdmitted`), or returns `Err(SwarmLocatorsError::InvalidOverlayRelayUri { .. })` on `CandidatePeerEndpoint::OverlayRelay` when `required_policy == CandidatePeerPolicy::GlobalUnicastAdmitted` and `view.endpoint.satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted).is_ok()` (a syntactically valid non-bogon local/LAN overlay relay authority disallowed solely by `GlobalUnicastAdmitted`).
//!   Decision: rejects IANA bogon IPv4/IPv6 sockets (`0.0.0.0/8`, `100.64.0.0/10`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255`, `::`, IPv4-mapped `::ffff:0:0/96`, `2001:db8::/32`, `ff00::/8`, and unallocated special-purpose blocks) and stage-disallowed `Loopback` / `PrivateOrLan` socket and `OverlayRelay` endpoints fail-closed via exhaustive `SwarmLocatorsError` matching with zero wildcard arm.
//!   Dependency: `DiscoveryAdmittedPeerPolicy::to_candidate_peer_policy` from [`crate::declaration`], `CandidatePeerEndpoint::kind`, `CandidatePeerEndpoint::satisfies_policy` from [`protocol_products::swarm_locators`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(source)`, and `DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint { source, required_policy, endpoint_kind: view.endpoint.kind(), ip_reachability }` (`Some(actual_reachability)` for `Ipv4`/`Ipv6`, `None` for `OverlayRelay`).
//! - `BRANCH-CANDIDATE-MALFORMED-ENDPOINT-REFUSAL`: Condition: `candidate` decodes under `batch.output_form().candidate_peer_form()` (such as `CandidatePeerForm::ObservedUnfiltered`) with matching `source_id` and `expected_root`, and `view.endpoint.satisfies_policy(required_policy)` returns `Err(SwarmLocatorsError::ZeroPeerPort)`, `Err(SwarmLocatorsError::AllZeroOverlayEndpointId)`, `Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length })` where `view.endpoint.satisfies_policy(CandidatePeerPolicy::LocalNetworkAdmitted)` also fails (malformed scheme/host/port or bogon IP literal inside `relay_uri`), or any remaining explicitly named `SwarmLocatorsError` variant.
//!   Decision: surfaces malformed socket-port-`0`, all-zero `64`-byte `BS16` `OverlayRelay` `endpoint_id`, and syntactically malformed or bogon-host `OverlayRelay` URI errors intact without rewriting them into reachability-policy mismatches, matching every `SwarmLocatorsError` variant explicitly with zero wildcard arm.
//!   Dependency: `CandidatePeerEndpoint::satisfies_policy` from [`protocol_products::swarm_locators`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(source)`, and `DiscoveryRefusalDetail::SwarmLocators(error)` carrying the exact `SwarmLocatorsError` unchanged.
//! - `BRANCH-FIRST-ARRIVAL-DUPLICATE-SUPPRESSED`: Condition: every locator, optional `existing_peer_set`, and candidate in `payload.batches` validates without refusal, and one or more validated candidates carry a `CandidatePeerDeduplicationKey` (`view.deduplication_key()`, pairing `(object_root, endpoint)` independent of `source_id`) already present in `seen_keys` from `payload.existing_peer_set`, an earlier batch in `payload.batches`, or an earlier observation in the same batch.
//!   Decision: `BTreeSet::insert` on `seen_keys` detects the repeated `CandidatePeerDeduplicationKey`, increments `duplicate_count` via `usize::saturating_add(1)`, preserves the first-arriving `CandidatePeerProduct` (retaining its original arrival index and `DiscoverySourceId` tag), and inserts `source` into `contributing_sources` whenever `!batch.candidates().is_empty()`.
//!   Dependency: `CandidatePeerView::deduplication_key` from [`protocol_products::swarm_locators`], `BTreeSet::insert`, `DiscoveryCandidatePeerSet::try_new` from [`crate::declaration`].
//!   Outcome: returns `Ok(AdmitPeersSuccessReturn)` whose `candidate_peer_set` contains each distinct `(object_root, endpoint)` at most once in first-arrival order with `duplicate_count >= 1`.
//! - `BRANCH-AGGREGATED-CAPACITY-BOUNDED-RETENTION`: Condition: every locator, optional `existing_peer_set`, and candidate in `payload.batches` validates without refusal, and a validated non-duplicate candidate arrives when `admitted_candidates.len() == params.stage_plan.max_aggregated_candidates()`.
//!   Decision: inserts the new `CandidatePeerDeduplicationKey` into `seen_keys` (so subsequent sightings of that overflowed endpoint count in `duplicate_count` rather than double-counting in `capacity_dropped_count`), omits appending past `params.stage_plan.max_aggregated_candidates()`, increments `capacity_dropped_count` via `usize::saturating_add(1)`, continues validating all remaining candidates in `payload.batches` so trailing malformed or bogon entries still fail closed, records `source` in `contributing_sources`, and emits a structured `tracing` event naming `"max_aggregated_candidates"`.
//!   Rationale: non-authoritative concurrent discovery adapters observe popular swarms independently without cross-source coordination, so the union of valid in-bounds per-source batches can legitimately exceed `max_aggregated_candidates`; bounding retained unique candidates in first-arrival order while validating trailing entries avoids failing honest sources while preventing a malicious source from hiding bogon or malformed trailing candidates behind a valid prefix.
//!   Dependency: `CandidatePeerView::deduplication_key` from [`protocol_products::swarm_locators`], `DiscoveryStagePlanParams::max_aggregated_candidates`, `DiscoveryCandidatePeerSet::try_new` from [`crate::declaration`].
//!   Outcome: returns `Ok(AdmitPeersSuccessReturn)` with `candidate_peer_set.candidates().len() == params.stage_plan.max_aggregated_candidates()` and `capacity_dropped_count >= 1`.
//! - `BRANCH-ADMIT-PEERS-UNIQUE-SUCCESS`: Condition: `payload.query` and optional `payload.existing_peer_set` validate, and every batch in `payload.batches` (spanning empty batches as well as multi-source batches of unique `Ipv4`, `Ipv6`, and `64`-byte `BS16` `OverlayRelay` endpoints) satisfies source, form, scheme, count, attribution, `expected_root`, and stage reachability-policy checks within `params.stage_plan.max_aggregated_candidates()`.
//!   Decision: encodes each newly admitted unique `CandidatePeerView` under `stage_output_form.candidate_peer_form()` via `CandidatePeerProduct::try_new` (propagating `DiscoveryRefusalDetail::SwarmLocators(error)` if encoding refused), increments `newly_admitted_count` via `usize::saturating_add(1)`, unions every non-empty validated batch's `DiscoveryIdentifier` into `contributing_sources`, and constructs `DiscoveryCandidatePeerSet::try_new` (propagating `DiscoveryRefusalDetail::Declaration(error)` if construction refused).
//!   Dependency: `DiscoveryStagePlanParams::compute_stage_output_form`, `DiscoveryCandidatePeerSetForm::candidate_peer_form`, `DiscoveryCandidatePeerSet::try_new` from [`crate::declaration`], `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Ok(AdmitPeersSuccessReturn { candidate_peer_set, expected_object_root: expected_root, newly_admitted_count, duplicate_count: 0, capacity_dropped_count: 0 })`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_batch_headers;
#[cfg(test)]
mod test_candidate_refusals;
#[cfg(test)]
mod test_dedup_and_admission;
#[cfg(test)]
mod test_unique_admission;
mod validation;

use protocol_products::swarm_locators::{
    CandidatePeerProduct, CandidatePeerProductConstructorParams,
};

use crate::declaration::{DiscoveryCandidatePeerSet, DiscoveryCandidatePeerSetConstructorParams};
use crate::error::DiscoveryRefusalDetail;

use self::interface::ValidatedExistingPeerSeed;
pub use self::interface::{
    AdmitPeersDeps, AdmitPeersFn, AdmitPeersParams, AdmitPeersPayload, AdmitPeersReturn,
    AdmitPeersSuccessReturn, ExpectedDiscoveryMemberOutputFormMap,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitPeersDepsOverrides, AdmitPeersParamsOverrides, AdmitPeersPayloadOverrides,
    AdmitPeersSuccessReturnOverrides, build_admit_peers_deps, build_admit_peers_params,
    build_admit_peers_payload, build_admit_peers_success_return, mock_admit_peers,
};
use self::validation::{
    decode_and_validate_batch_candidate, validate_batch_header, validate_existing_peer_set,
    validate_query_locators, value_refusal_error,
};

/// Validates multi-homed query locators, optional prior stage candidates, and arrival-ordered per-source candidate batches while deduplicating distinct `(object_root, endpoint)` pairs in first-arrival order (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02, BRANCH-CANDIDATE-BOGON-OR-DISALLOWED-REACHABILITY-REFUSAL, BRANCH-ADMIT-PEERS-UNIQUE-SUCCESS
/// // Contract: admit_peers admits valid BS16 OverlayRelay candidates transcoded to the stage output form while refusing IANA bogon IPv4 observations under GlobalUnicast.
/// // Arrange: GlobalUnicast + EvmAbi stage plan for SeederMap and Dht, MerkleStreamRootOnly Blake3Bao1k query, one valid 64-byte BS16 SeederMap OverlayRelay batch, and one ObservedUnfiltered Dht batch carrying bogon 0.0.0.0:6881.
/// // Act: invoke admit_peers on the valid SeederMap batch and then on the bogon Dht batch.
/// // Assert: the valid SeederMap batch returns newly_admitted_count == 1 and 1 admitted candidate with output_form GlobalUnicast + EvmAbi, while the bogon Dht batch fails closed with ValueRefusal and DisallowedCandidatePeerEndpoint (ip_reachability: Some(Bogon)).
/// use std::collections::{BTreeMap, BTreeSet};
/// use discovery_port::admit_peers::{
///     AdmitPeersDeps, AdmitPeersParams, AdmitPeersPayload, admit_peers,
/// };
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryIdentifier,
///     DiscoveryLocatorQuery, DiscoveryMemberCandidateBatch, DiscoveryStagePlanParams,
///     DiscoveryStagePlanParamsConstructorParams, SingleDiscoveryLocatorQueryParams,
///     SingleDiscoveryMemberCandidateBatchParams,
/// };
/// use discovery_port::error::{
///     DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail,
///     DiscoveryRefusalDetailErrorParams,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerForm, CandidatePeerPolicy,
///     CandidatePeerProduct, CandidatePeerProductConstructorParams, CandidatePeerView,
///     DiscoverySourceId, Ipv4PeerEndpoint, MerkleStreamLocatorView, OVERLAY_ENDPOINT_ID_BYTES,
///     OverlayRelayPeerEndpoint, PeerIpReachability, SwarmCodecKind, SwarmLocatorForm,
///     SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorProductConstructorParams,
///     SwarmLocatorTargetView, SwarmLocatorView,
/// };
///
/// // Arrange
/// let mut bao_root_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
/// bao_root_bytes[..32].copy_from_slice(&[0x4D_u8; 32]);
/// let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     bytes: bao_root_bytes,
/// })?;
/// let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
///     form: SwarmLocatorForm::MerkleStreamRootOnly {
///         scheme_id: CommitmentSchemeId::Blake3Bao1k,
///         codec_kind: SwarmCodecKind::FieldFrame,
///     },
///     view: SwarmLocatorView {
///         target: SwarmLocatorTargetView::RootOnly { object_root },
///         addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
///             relay_hint_uri: Some(String::from("iroh://relay.chaintorrent.example:4433")),
///         }),
///     },
/// })?;
/// let query = DiscoveryLocatorQuery::from_single_locator(SingleDiscoveryLocatorQueryParams {
///     locator,
/// });
/// let stage_plan = DiscoveryStagePlanParams::try_new(
///     DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([
///             DiscoveryIdentifier::Dht,
///             DiscoveryIdentifier::SeederMap,
///         ]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
///         output_codec_kind: SwarmCodecKind::EvmAbi,
///         max_candidates_per_source: 16,
///         max_aggregated_candidates: 32,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
///     },
/// )?;
/// let raw_form = CandidatePeerForm::ObservedUnfiltered {
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     codec_kind: SwarmCodecKind::FieldFrame,
/// };
/// let seeder_candidate = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
///     form: raw_form,
///     view: CandidatePeerView {
///         source_id: DiscoverySourceId::SeederMap,
///         object_root,
///         endpoint: CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
///             endpoint_id: [0x6E_u8; OVERLAY_ENDPOINT_ID_BYTES],
///             relay_uri: String::from("iroh://seeder.chaintorrent.example:4433"),
///         }),
///     },
/// })?;
/// let bogon_candidate = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
///     form: raw_form,
///     view: CandidatePeerView {
///         source_id: DiscoverySourceId::Dht,
///         object_root,
///         endpoint: CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
///             octets: [0, 0, 0, 0],
///             port: 6_881,
///         }),
///     },
/// })?;
///
/// // Act
/// let admitted = admit_peers(
///     &AdmitPeersDeps,
///     AdmitPeersParams {
///         stage_plan: stage_plan.clone(),
///         expected_member_forms: BTreeMap::new(),
///     },
///     AdmitPeersPayload {
///         query: query.clone(),
///         existing_peer_set: None,
///         batches: vec![DiscoveryMemberCandidateBatch::from_single_candidate(
///             SingleDiscoveryMemberCandidateBatchParams {
///                 source: DiscoveryIdentifier::SeederMap,
///                 candidate: seeder_candidate,
///             },
///         )],
///     },
/// )?;
/// let bogon_refusal = admit_peers(
///     &AdmitPeersDeps,
///     AdmitPeersParams {
///         stage_plan,
///         expected_member_forms: BTreeMap::new(),
///     },
///     AdmitPeersPayload {
///         query,
///         existing_peer_set: None,
///         batches: vec![DiscoveryMemberCandidateBatch::from_single_candidate(
///             SingleDiscoveryMemberCandidateBatchParams {
///                 source: DiscoveryIdentifier::Dht,
///                 candidate: bogon_candidate,
///             },
///         )],
///     },
/// );
///
/// // Assert
/// assert_eq!(admitted.newly_admitted_count, 1);
/// assert_eq!(admitted.candidate_peer_set.candidates().len(), 1);
/// assert_eq!(
///     admitted.candidate_peer_set.output_form(),
///     DiscoveryCandidatePeerSetForm::GlobalUnicast {
///         scheme_id: CommitmentSchemeId::Blake3Bao1k,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     }
/// );
/// assert_eq!(
///     bogon_refusal,
///     Err(DiscoveryError::from_refusal_detail(
///         DiscoveryRefusalDetailErrorParams {
///             disposition: DiscoveryDisposition::ValueRefusal,
///             member: Some(DiscoveryIdentifier::Dht),
///             detail: DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
///                 source: DiscoveryIdentifier::Dht,
///                 required_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
///                 endpoint_kind: CandidatePeerEndpointKind::Ipv4,
///                 ip_reachability: Some(PeerIpReachability::Bogon),
///             },
///         }
///     ))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_peers(
    deps: &AdmitPeersDeps,
    params: AdmitPeersParams,
    payload: AdmitPeersPayload,
) -> AdmitPeersReturn {
    let _ = deps;
    let expected_root = validate_query_locators(&payload.query)?;

    let query_form = payload.query.query_form();
    let expected_scheme_id = query_form.scheme_id();
    let stage_output_form = params.stage_plan.compute_stage_output_form(query_form);
    let stage_candidate_form = stage_output_form.candidate_peer_form();
    let required_policy = params
        .stage_plan
        .admitted_peer_policy()
        .to_candidate_peer_policy();
    let max_aggregated = params.stage_plan.max_aggregated_candidates();

    let ValidatedExistingPeerSeed {
        mut seen_keys,
        mut contributing_sources,
        mut admitted_candidates,
    } = validate_existing_peer_set(
        &params.stage_plan,
        stage_output_form,
        expected_root,
        payload.existing_peer_set,
    )?;

    let mut newly_admitted_count = 0_usize;
    let mut duplicate_count = 0_usize;
    let mut capacity_dropped_count = 0_usize;

    for batch in &payload.batches {
        validate_batch_header(&params, expected_scheme_id, batch)?;
        let source = batch.source();
        let batch_candidate_form = batch.output_form().candidate_peer_form();

        for candidate in batch.candidates() {
            let view = decode_and_validate_batch_candidate(
                source,
                batch_candidate_form,
                expected_root,
                required_policy,
                candidate,
            )?;

            let dedup_key = view.deduplication_key();
            if !seen_keys.insert(dedup_key) {
                duplicate_count = duplicate_count.saturating_add(1);
                continue;
            }

            if admitted_candidates.len() >= max_aggregated {
                capacity_dropped_count = capacity_dropped_count.saturating_add(1);
                tracing::warn!(
                    setting = "max_aggregated_candidates",
                    source = source.name(),
                    admitted_count = admitted_candidates.len(),
                    max_count = max_aggregated,
                    capacity_dropped_count,
                    admitted_peer_policy = params.stage_plan.admitted_peer_policy().name(),
                    scheme_id = expected_scheme_id.name(),
                    output_codec_kind = stage_output_form.codec_kind().name(),
                    "admitted candidate peer set reached max_aggregated_candidates; omitting unique candidate"
                );
                continue;
            }

            let stage_encoded_candidate =
                CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                    form: stage_candidate_form,
                    view,
                })
                .map_err(|error| {
                    value_refusal_error(Some(source), DiscoveryRefusalDetail::SwarmLocators(error))
                })?;
            admitted_candidates.push(stage_encoded_candidate);
            newly_admitted_count = newly_admitted_count.saturating_add(1);
        }

        if !batch.candidates().is_empty() {
            contributing_sources.insert(source);
        }
    }

    let candidate_peer_set =
        DiscoveryCandidatePeerSet::try_new(DiscoveryCandidatePeerSetConstructorParams {
            output_form: stage_output_form,
            contributing_sources,
            candidates: admitted_candidates,
        })
        .map_err(|error| value_refusal_error(None, DiscoveryRefusalDetail::Declaration(error)))?;

    Ok(AdmitPeersSuccessReturn {
        candidate_peer_set,
        expected_object_root: expected_root,
        newly_admitted_count,
        duplicate_count,
        capacity_dropped_count,
    })
}
