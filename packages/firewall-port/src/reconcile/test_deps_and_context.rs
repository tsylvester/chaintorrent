//! Unit tests covering [`super::FirewallReconcileMember`], [`super::ReconcileFirewallDeps`], [`super::FirewallReconcileFingerprintContext`], [`super::ReconcileFirewallPayload`] formatting, [`super::FirewallReconciliationResolution`] projections, and `test-support` builders/mocks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor,
    SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationConstructorParamsOverrides, IdempotencyStoreIdentifier,
    build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::build_idempotency_store_port_substitute;

use crate::declaration::{
    FirewallDeclarationError, FirewallIdentifier,
    FirewallMemberDeclarationConstructorParamsOverrides,
    FirewallRuleSpecConstructorParamsOverrides, build_firewall_member_declaration,
    build_firewall_rule_spec,
};
use crate::port::{FirewallOutputConstructorParamsOverrides, build_firewall_output};

use super::super::{
    FirewallReconcileConstructionError, FirewallReconcileFingerprintContext,
    FirewallReconcileFingerprintContextConstructorParamsOverrides, FirewallReconcileMember,
    FirewallReconcileMemberParamsOverrides, FirewallReconciliationResolution,
    FirewallReconciliationResolutionKind, ReconcileFirewallDeps,
    ReconcileFirewallDepsConstructorParamsOverrides, ReconcileFirewallFn,
    ReconcileFirewallParamsOverrides, ReconcileFirewallPayloadOverrides,
    build_firewall_reconcile_fingerprint_context,
    build_firewall_reconcile_fingerprint_context_constructor_params,
    build_firewall_reconcile_member, build_firewall_reconcile_member_params,
    build_reconcile_firewall_deps, build_reconcile_firewall_deps_constructor_params,
    build_reconcile_firewall_params, build_reconcile_firewall_payload, mock_reconcile_firewall,
};
use super::test_harness::{
    LocalReconcileFirewallPort, QueryBehavior, ReexecBehavior, block_on_ready,
};

/// Covers: XA-03@v2, SI-19@v2, BRANCH-RECONCILE-MEMBER-NEW-AND-INSPECT, BRANCH-RECONCILE-DEPS-EMPTY-FIREWALL-REFUSED, BRANCH-RECONCILE-DEPS-FIREWALL-KEY-MISMATCH-REFUSED, BRANCH-RECONCILE-DEPS-EMPTY-STORE-REFUSED, BRANCH-RECONCILE-DEPS-TRY-NEW-VALID-AND-LOOKUP
/// Contract: FirewallReconcileMember seals declaration and port with secret-free Debug, and ReconcileFirewallDeps::try_new refuses empty firewall maps, refuses multi-entry miskeyed firewall maps at the earliest ascending key, refuses empty store maps, and exposes deterministic lookups on valid registries.
/// Arrange: valid Linux FirewallReconcileMember, empty firewall map, two-entry miskeyed firewall map (Windows -> Linux, Macos -> Linux), empty store map, and valid combined collaborator maps.
/// Act: inspect FirewallReconcileMember getters and Debug, invoke ReconcileFirewallDeps::try_new on each invalid and valid map, and query lookup methods.
/// Assert: invalid maps return EmptyFirewallMembers, FirewallMemberKeyMismatch at earliest key Windows, and EmptyIdempotencyStoreMembers; valid deps resolve members and ordered identifiers cleanly with secret-free Debug.
#[test]
fn reconcile_member_and_deps_enforce_non_empty_key_parity_and_secret_free_debug() {
    // Arrange
    let port = LocalReconcileFirewallPort::new(
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default()),
        QueryBehavior::Status(crate::declaration::FirewallRuleAppliedStatus::Absent),
        ReexecBehavior::SucceedMatchingSpec,
    );
    let cloned_port = Arc::clone(&port);
    let port_handle: super::super::FirewallReconcilePortHandle = cloned_port;
    let member_params = build_firewall_reconcile_member_params(
        port_handle,
        FirewallReconcileMemberParamsOverrides::default(),
    );
    let store_decl = build_idempotency_store_declaration(
        IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
    );
    let store_sub = build_idempotency_store_port_substitute(Default::default());
    let store_member = build_idempotency_store_registered_member(
        Arc::new(store_sub),
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(store_decl),
        },
    );
    let valid_store = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            store_member,
        )])),
    });
    let empty_store =
        build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides::default());

    // Act
    let member = FirewallReconcileMember::new(member_params);
    let member_dbg = format!("{member:?}");
    let empty_fw_res =
        ReconcileFirewallDeps::try_new(build_reconcile_firewall_deps_constructor_params(
            valid_store.clone(),
            BTreeMap::new(),
            ReconcileFirewallDepsConstructorParamsOverrides,
        ));
    let miskeyed_fw_res =
        ReconcileFirewallDeps::try_new(build_reconcile_firewall_deps_constructor_params(
            valid_store.clone(),
            BTreeMap::from([
                (FirewallIdentifier::Windows, member.clone()),
                (FirewallIdentifier::Macos, member.clone()),
            ]),
            ReconcileFirewallDepsConstructorParamsOverrides,
        ));
    let empty_store_res =
        ReconcileFirewallDeps::try_new(build_reconcile_firewall_deps_constructor_params(
            empty_store,
            BTreeMap::from([(FirewallIdentifier::Linux, member.clone())]),
            ReconcileFirewallDepsConstructorParamsOverrides,
        ));
    let deps = ReconcileFirewallDeps::try_new(build_reconcile_firewall_deps_constructor_params(
        valid_store,
        BTreeMap::from([(FirewallIdentifier::Linux, member)]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    ))
    .expect("valid deps build");
    let deps_dbg = format!("{deps:?}");

    // Assert
    assert!(member_dbg.contains("linux"));
    assert_eq!(
        empty_fw_res.err(),
        Some(FirewallReconcileConstructionError::EmptyFirewallMembers)
    );
    assert_eq!(
        miskeyed_fw_res.err(),
        Some(
            FirewallReconcileConstructionError::FirewallMemberKeyMismatch {
                map_key: FirewallIdentifier::Windows,
                declared_identifier: FirewallIdentifier::Linux,
            }
        )
    );
    assert_eq!(
        empty_store_res.err(),
        Some(FirewallReconcileConstructionError::EmptyIdempotencyStoreMembers)
    );
    assert_eq!(deps.firewall_member_count(), 1);
    assert!(deps.contains_firewall_identifier(FirewallIdentifier::Linux));
    assert!(!deps.contains_firewall_identifier(FirewallIdentifier::Macos));
    assert_eq!(
        deps.firewall_member(FirewallIdentifier::Linux)
            .map(FirewallReconcileMember::identifier),
        Some(FirewallIdentifier::Linux)
    );
    assert!(deps.firewall_member(FirewallIdentifier::Windows).is_none());
    assert_eq!(
        deps.registered_firewall_identifiers(),
        BTreeSet::from([FirewallIdentifier::Linux])
    );
    assert_eq!(deps.firewall_members().len(), 1);
    assert_eq!(deps.idempotency_store().members.len(), 1);
    assert!(deps_dbg.contains("ReconcileFirewallDeps"));
    assert!(deps_dbg.contains("linux"));

    let expected_decl = build_firewall_member_declaration(
        FirewallMemberDeclarationConstructorParamsOverrides::default(),
    );
    let built_port_handle: super::super::FirewallReconcilePortHandle = port;
    let built_member = build_firewall_reconcile_member(
        Arc::clone(&built_port_handle),
        FirewallReconcileMemberParamsOverrides::default(),
    );
    assert_eq!(built_member.identifier(), FirewallIdentifier::Linux);
    assert_eq!(built_member.declaration(), &expected_decl);
    assert!(Arc::ptr_eq(built_member.port(), &built_port_handle));
    assert!(std::ptr::eq(
        built_member.port_ref(),
        built_port_handle.as_ref()
    ));
} // reconcile_member_and_deps_enforce_non_empty_key_parity_and_secret_free_debug

/// Covers: XA-03@v2, BRANCH-FINGERPRINT-CONTEXT-KEY-BOUNDS-REFUSED, BRANCH-FINGERPRINT-CONTEXT-CUSTOMIZATION-BOUNDS-REFUSED, BRANCH-FINGERPRINT-CONTEXT-VALID-AND-DESCRIPTOR-FORMAT
/// Contract: FirewallReconcileFingerprintContext::try_new refuses empty or oversized digest_key and customization via FirewallDeclarationError::SecretWrapper, renders descriptor-only Debug omitting raw secret and key bytes, and compares deterministically under test configuration.
/// Arrange: SecretWrapper carrying ASCII marker bytes, empty/oversized digest_key and customization vectors, and two valid fingerprint contexts differing in digest_key embedded in ReconcileFirewallPayload.
/// Act: call FirewallReconcileFingerprintContext::try_new on boundary violations and valid inputs, compare contexts for equality/inequality, and format both context and payload via Debug.
/// Assert: out-of-bounds keys/customizations return exact SecretWrapperError variants, valid context preserves getters and constant-time equality/inequality, and Debug output contains zero raw secret or key marker text.
#[test]
fn fingerprint_context_and_payload_enforce_key_customization_bounds_and_descriptor_only_debug() {
    // Arrange
    let secret_marker = b"TOP_SECRET_MARKER_9911".to_vec();
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: secret_marker.len(),
        },
        secret_bytes: secret_marker,
    })
    .expect("secret builds");

    // Act
    let empty_key_res = FirewallReconcileFingerprintContext::try_new(
        build_firewall_reconcile_fingerprint_context_constructor_params(
            FirewallReconcileFingerprintContextConstructorParamsOverrides {
                secret: Some(secret.clone()),
                digest_key: Some(Vec::new()),
                customization: Some(b"valid".to_vec()),
            },
        ),
    );
    let oversized_key_res = FirewallReconcileFingerprintContext::try_new(
        build_firewall_reconcile_fingerprint_context_constructor_params(
            FirewallReconcileFingerprintContextConstructorParamsOverrides {
                secret: Some(secret.clone()),
                digest_key: Some(vec![0x11_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1]),
                customization: Some(b"valid".to_vec()),
            },
        ),
    );
    let empty_custom_res = FirewallReconcileFingerprintContext::try_new(
        build_firewall_reconcile_fingerprint_context_constructor_params(
            FirewallReconcileFingerprintContextConstructorParamsOverrides {
                secret: Some(secret.clone()),
                digest_key: Some(b"KEY_MARKER_7744".to_vec()),
                customization: Some(Vec::new()),
            },
        ),
    );
    let oversized_custom_res = FirewallReconcileFingerprintContext::try_new(
        build_firewall_reconcile_fingerprint_context_constructor_params(
            FirewallReconcileFingerprintContextConstructorParamsOverrides {
                secret: Some(secret.clone()),
                digest_key: Some(b"KEY_MARKER_7744".to_vec()),
                customization: Some(vec![0x22_u8; MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH + 1]),
            },
        ),
    );
    let ctx = build_firewall_reconcile_fingerprint_context(
        FirewallReconcileFingerprintContextConstructorParamsOverrides {
            secret: Some(secret.clone()),
            digest_key: Some(b"KEY_MARKER_7744".to_vec()),
            customization: Some(b"CUSTOM_LABEL_V1".to_vec()),
        },
    );
    let distinct_ctx = build_firewall_reconcile_fingerprint_context(
        FirewallReconcileFingerprintContextConstructorParamsOverrides {
            secret: Some(secret),
            digest_key: Some(b"DIFFERENT_KEY_00".to_vec()),
            customization: Some(b"CUSTOM_LABEL_V1".to_vec()),
        },
    );
    let ctx_dbg = format!("{ctx:?}");
    let payload = build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
        fingerprint_context: Some(Some(ctx.clone())),
        ..Default::default()
    });
    let payload_dbg = format!("{payload:?}");

    // Assert
    assert_eq!(
        empty_key_res.err(),
        Some(FirewallDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        oversized_key_res.err(),
        Some(FirewallDeclarationError::SecretWrapper(
            SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            }
        ))
    );
    assert_eq!(
        empty_custom_res.err(),
        Some(FirewallDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestCustomization
        ))
    );
    assert_eq!(
        oversized_custom_res.err(),
        Some(FirewallDeclarationError::SecretWrapper(
            SecretWrapperError::DigestCustomizationExceedsMaximum {
                actual_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
            }
        ))
    );
    assert_eq!(ctx.digest_key(), b"KEY_MARKER_7744");
    assert_eq!(ctx.customization(), b"CUSTOM_LABEL_V1");
    assert_eq!(ctx.clone(), ctx);
    assert_ne!(ctx, distinct_ctx);
    assert!(ctx_dbg.contains("WrappingKey"));
    assert!(ctx_dbg.contains("digest_key_len"));
    assert!(!ctx_dbg.contains("TOP_SECRET_MARKER_9911"));
    assert!(!ctx_dbg.contains("KEY_MARKER_7744"));
    assert!(payload_dbg.contains("ReconcileFirewallPayload"));
    assert!(!payload_dbg.contains("TOP_SECRET_MARKER_9911"));
    assert!(!payload_dbg.contains("KEY_MARKER_7744"));
} // fingerprint_context_and_payload_enforce_key_customization_bounds_and_descriptor_only_debug

/// Covers: XA-03@v2, BRANCH-RESOLUTION-PROJECTIONS-AND-EXTRACT
/// Contract: all three FirewallReconciliationResolution arms project kind, output, authoritative_fencing_token, retention_expires_at_unix_millis, and into_output accurately, and mock_reconcile_firewall conforms to ReconcileFirewallFn and propagates params.firewall_identifier.
/// Arrange: SettledReplay, ObservedOnHost, and ReexecutedUnderLease resolution instances plus deps, Macos params, and payload for mock_reconcile_firewall.
/// Act: call every projection method on each arm and execute mock_reconcile_firewall through a ReconcileFirewallFn pointer.
/// Assert: each arm yields its exact kind, output, fencing token, and retention deadline, and mock_reconcile_firewall returns Ok with Macos identifier.
#[test]
fn resolution_projections_and_mock_reconcile_firewall_satisfy_contract() {
    // Arrange
    let output = build_firewall_output(FirewallOutputConstructorParamsOverrides::default());
    let t1 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let t2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(4) });
    let t3 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(5) });

    let cases = [
        (
            FirewallReconciliationResolution::SettledReplay {
                output: Box::new(output.clone()),
                settled_fencing_token: t1,
                retention_expires_at_unix_millis: 100_000,
            },
            FirewallReconciliationResolutionKind::SettledReplay,
            t1,
            100_000_u64,
        ),
        (
            FirewallReconciliationResolution::ObservedOnHost {
                output: Box::new(output.clone()),
                reclaimed_fencing_token: t2,
                settled_at_unix_millis: 50_000,
                retention_expires_at_unix_millis: 200_000,
            },
            FirewallReconciliationResolutionKind::ObservedOnHost,
            t2,
            200_000_u64,
        ),
        (
            FirewallReconciliationResolution::ReexecutedUnderLease {
                output: Box::new(output.clone()),
                reclaimed_fencing_token: t3,
                settled_at_unix_millis: 60_000,
                retention_expires_at_unix_millis: 300_000,
            },
            FirewallReconciliationResolutionKind::ReexecutedUnderLease,
            t3,
            300_000_u64,
        ),
    ];

    let port = LocalReconcileFirewallPort::new(
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default()),
        QueryBehavior::Status(crate::declaration::FirewallRuleAppliedStatus::Absent),
        ReexecBehavior::SucceedMatchingSpec,
    );
    let member =
        build_firewall_reconcile_member(port, FirewallReconcileMemberParamsOverrides::default());
    let store_decl = build_idempotency_store_declaration(
        IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
    );
    let store_sub = build_idempotency_store_port_substitute(Default::default());
    let store_member = build_idempotency_store_registered_member(
        Arc::new(store_sub),
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(store_decl),
        },
    );
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            store_member,
        )])),
    });
    let deps = build_reconcile_firewall_deps(
        store_deps,
        BTreeMap::from([(FirewallIdentifier::Linux, member)]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );
    let fn_ptr: ReconcileFirewallFn = mock_reconcile_firewall;
    let params = build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
        firewall_identifier: Some(FirewallIdentifier::Macos),
        ..Default::default()
    });
    let payload = build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides::default());

    // Act
    let mock_res =
        block_on_ready(fn_ptr(&deps, params, payload)).expect("mock_reconcile_firewall succeeds");

    // Assert
    for (res, expected_kind, expected_token, expected_retention) in cases {
        assert_eq!(res.kind(), expected_kind);
        assert_eq!(res.output(), &output);
        assert_eq!(res.authoritative_fencing_token(), expected_token);
        assert_eq!(res.retention_expires_at_unix_millis(), expected_retention);
        assert_eq!(res.into_output(), output);
    }
    assert_eq!(mock_res.identifier, FirewallIdentifier::Macos);
} // resolution_projections_and_mock_reconcile_firewall_satisfy_contract
