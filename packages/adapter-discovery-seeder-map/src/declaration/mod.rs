//! Static `DiscoveryDeclaration` (`DiscoveryIdentifier::SeederMap`, `ReadOnlyNonIrreversible`, `DiscoveryInnerServiceExpectation::SeederMapChainLocators`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`chain_port::ledger_views`], [`chain_port::declaration`], and [`discovery_port::declaration`].
//!
//! Exposes the static Layer-2 `seeder_map` discovery member declaration (`BS16@v2`) for pre-fold declaration-graph collection and runtime receipt acceptance, declaring read-only inner `chain-port` magnet-sufficient `Deployment.locators` lookup (`BS20@v2`) and `OverlayRelay` `EndpointId` commitments with zero Layer-1 raw `ip:port` literals or static seeder snapshots (`BX09`, `BX12`) and zero transport-engine handles or sibling adapter dependencies.
//!
//! Requirements:
//! - `SW-02@v2`
//! - `BS16@v2`
//! - `BS20@v2`
//! - `BX09`
//! - `BX12`
//!
//! Architectural surface:
//! - Static `DiscoveryDeclaration` producer for `DiscoveryIdentifier::SeederMap` declaring `DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `DiscoveryCrashRepetition::SafeIdempotentRetry`, `DiscoveryInnerServiceExpectation::SeederMapChainLocators`, and `can_raise_post_admission_failure == true` over [`discovery_port::declaration`].
//! - Deployment-scoped `DiscoveryLocatorQueryForm` set, `SeederMapInnerChainReadExpectation` enforcing deployment-scoped `Deployment.locators` (`BS20@v2`) and `CandidatePeerEndpointKind::OverlayRelay` `EndpointId` commitments (`BS16@v2`) paired with the admitted minimum settlement-tier floor from [`crate::settings`], supported `SwarmCodecKind` output codecs over [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`], and `StageIdempotencyKey` compatibility over [`boundary_wrappers::idempotency_primitives`] aligned with [`chain_port::ledger_views`] and [`chain_port::declaration`].
//! - `#[cfg(any(test, feature = "test-support"))]` builders for declaration parameters and constructed `DiscoveryDeclaration` instances.
