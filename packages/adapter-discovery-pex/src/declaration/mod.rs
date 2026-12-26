//! Static `DiscoveryDeclaration` (`DiscoveryIdentifier::Pex`, `ReadOnlyNonIrreversible`, `DiscoveryInnerServiceExpectation::None`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], and [`discovery_port::declaration`].
//!
//! Exposes the static peer-exchange (PEX) discovery member declaration for pre-fold declaration-graph collection and runtime receipt acceptance without holding transport-engine handles or sibling adapter dependencies.
//!
//! Requirements:
//! - `SW-02@v2`
//!
//! Architectural surface:
//! - Static `DiscoveryDeclaration` producer for `DiscoveryIdentifier::Pex` declaring `DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `DiscoveryCrashRepetition::SafeIdempotentRetry`, `DiscoveryInnerServiceExpectation::None`, and `can_raise_post_admission_failure == true` over [`discovery_port::declaration`].
//! - Accepted `DiscoveryLocatorQueryForm` set, `CandidatePeerPolicy::ObservedUnfiltered` emission policy, supported `SwarmCodecKind` output codecs over [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`], and `DiscoveryPerSourceCandidateLimit` derived from admitted [`crate::settings`] with `StageIdempotencyKey` compatibility over [`boundary_wrappers::idempotency_primitives`].
//! - `#[cfg(any(test, feature = "test-support"))]` builders for declaration parameters and constructed `DiscoveryDeclaration` instances.
