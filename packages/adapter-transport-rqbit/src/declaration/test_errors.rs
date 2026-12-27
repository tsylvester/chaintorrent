//! Unit tests for `RqbitTransportDeclarationError` `Display`, `Error::source`, and
//! `Send + Sync + 'static` conformance in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use hashing_port::declaration::HashingIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleCodecKind, MerkleObjectRole,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmLocatorKind};
use transport_port::declaration::{
    TransportCapabilityField, TransportObjectKind, TransportOperationKind,
};

use super::{
    RqbitDeclarationBoundField, RqbitTransportDeclarationDomain, RqbitTransportDeclarationError,
    RqbitTransportDeclarationScopeKind,
};

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-DECL-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECL-ERROR-SOURCE-NONE
/// Contract: every RqbitTransportDeclarationError variant formats a non-empty secret-free Display diagnostic, returns None from Error::source, and satisfies Send + Sync + 'static.
/// Arrange: all 15 RqbitTransportDeclarationError variants (including PlanScopeRefused with Some and None peer_dial_policy).
/// Act: format each variant via Display and query Error::source.
/// Assert: every formatted message is non-empty, contains its canonical identifier/bound context, and Error::source returns None for every variant.
#[test]
fn declaration_error_display_and_source_none_across_all_variants() {
    // Arrange
    fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}
    assert_send_sync_static::<RqbitTransportDeclarationError>();

    let variants = [
        (
            RqbitTransportDeclarationError::UnknownIdentifierName {
                domain: RqbitTransportDeclarationDomain::ScopeKind,
                unrecognized_name: String::from("bad_scope"),
            },
            "scope_kind",
        ),
        (
            RqbitTransportDeclarationError::UnknownWireCode {
                domain: RqbitTransportDeclarationDomain::BoundField,
                wire_code: 99_u8,
            },
            "bound_field",
        ),
        (
            RqbitTransportDeclarationError::UnsupportedLocatorKind {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
            },
            SwarmLocatorKind::MerkleStreamNative.name(),
        ),
        (
            RqbitTransportDeclarationError::IncompleteCapabilitySet {
                capability_field: TransportCapabilityField::AcceptedGeometryForms,
            },
            TransportCapabilityField::AcceptedGeometryForms.name(),
        ),
        (
            RqbitTransportDeclarationError::ScopeSettingsMismatch {
                scope_kind: RqbitTransportDeclarationScopeKind::StaticFullCapability,
            },
            RqbitTransportDeclarationScopeKind::StaticFullCapability.name(),
        ),
        (
            RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::CallDeadline,
                actual: 500,
                limit: 1_000,
            },
            RqbitDeclarationBoundField::CallDeadline.name(),
        ),
        (
            RqbitTransportDeclarationError::HolderScopeWidening,
            "holder_scope",
        ),
        (
            RqbitTransportDeclarationError::OperationalLimitWidening {
                field: RqbitDeclarationBoundField::TotalPeerLimit,
                parent_limit: 128,
                requested_limit: 256,
            },
            RqbitDeclarationBoundField::TotalPeerLimit.name(),
        ),
        (
            RqbitTransportDeclarationError::ExecutionScopeDisallowed {
                execution_scope: IdempotencyScopeKind::SagaRun,
            },
            IdempotencyScopeKind::SagaRun.name(),
        ),
        (
            RqbitTransportDeclarationError::PlanLocatorUnsupported {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
            },
            SwarmLocatorKind::MerkleStreamNative.name(),
        ),
        (
            RqbitTransportDeclarationError::PlanScopeRefused {
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
                object_kind: TransportObjectKind::HeaderSidecar,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                peer_dial_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
            },
            CandidatePeerPolicy::GlobalUnicastAdmitted.name(),
        ),
        (
            RqbitTransportDeclarationError::PlanScopeRefused {
                operation_kind: TransportOperationKind::TranslateRootToLocator,
                object_kind: TransportObjectKind::DeploymentCiphertext,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                peer_dial_policy: None,
            },
            TransportOperationKind::TranslateRootToLocator.name(),
        ),
        (
            RqbitTransportDeclarationError::HashingSchemeMismatch {
                identifier: HashingIdentifier::CtMerkle,
                commitment_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            CommitmentSchemeId::Blake3Bao1k.name(),
        ),
        (
            RqbitTransportDeclarationError::HashingRoleMissing {
                missing_role: MerkleObjectRole::Sidecar,
            },
            MerkleObjectRole::Sidecar.name(),
        ),
        (
            RqbitTransportDeclarationError::HashingCodecMissing {
                missing_codec: MerkleCodecKind::EvmAbi,
            },
            MerkleCodecKind::EvmAbi.name(),
        ),
        (
            RqbitTransportDeclarationError::HashingSliceCeilingTooSmall {
                required_min_bytes: MAX_VERIFIED_SLICE_BYTES,
                actual_max_bytes: 4_096,
            },
            "4096",
        ),
    ];

    // Act
    let rendered: Vec<(String, bool, &str)> = variants
        .iter()
        .map(|(err, expected_substr)| (err.to_string(), err.source().is_none(), *expected_substr))
        .collect();

    // Assert
    for (msg, source_is_none, expected_substr) in rendered {
        assert!(!msg.is_empty());
        assert!(
            msg.contains(expected_substr),
            "expected '{expected_substr}' in '{msg}'"
        );
        assert!(source_is_none);
    }
}
