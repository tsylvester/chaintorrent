//! Unit tests verifying `dyn IPublisherProofPort` trait bounds, `test-support` builders, and secret-free `Debug` formatting on [`super::PublisherProofPortPayload`].

use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    MaintainerOauthEvidenceViewOverrides, PackageProvenanceAvailability,
    PublisherProofEvidenceConstructorParamsOverrides, PublisherProofEvidenceFormDescriptor,
    PublisherProofEvidenceView, PublisherProofIdentifier,
    PublisherProofPlanParamsConstructorParamsOverrides, PublisherProofPurpose,
    SigstoreProvenanceEvidenceViewOverrides, build_maintainer_oauth_evidence_view,
    build_publisher_proof_evidence_product, build_publisher_proof_plan_params,
    build_sigstore_provenance_evidence_view,
};
use crate::error::{
    PublisherProofDisposition, PublisherProofError, PublisherProofRefusalDetail,
    PublisherProofRefusalErrorParams,
};

use super::{
    IPublisherProofPort, PublisherProofPortFuture, PublisherProofPortParams,
    PublisherProofPortParamsOverrides, PublisherProofPortPayload,
    PublisherProofPortPayloadOverrides, build_publisher_proof_port_params,
    build_publisher_proof_port_payload,
};

fn assert_send<T: Send + ?Sized>() {}
fn assert_sync<T: Sync + ?Sized>() {}
fn assert_static<T: 'static>() {}

struct BoundsCheckPort;

impl IPublisherProofPort for BoundsCheckPort {
    fn verify_proof<'a>(
        &'a self,
        _params: PublisherProofPortParams,
        _payload: PublisherProofPortPayload,
    ) -> PublisherProofPortFuture<'a> {
        Box::pin(async move {
            Err(PublisherProofError::from_refusal_detail(
                PublisherProofRefusalErrorParams {
                    disposition: PublisherProofDisposition::ValueRefusal,
                    member_identifier: Some(PublisherProofIdentifier::Provenance),
                    detail: PublisherProofRefusalDetail::UnselectedIdentifier {
                        identifier: PublisherProofIdentifier::Provenance,
                    },
                },
            ))
        })
    }
}

/// Covers: PC-01, PC-02, PC-03
/// Contract: IPublisherProofPort is dyn-compatible and Send + Sync, its future alias is Send, and its params and payload types satisfy Send + Sync + 'static.
/// Arrange: compile-time trait-bound assertions over dyn IPublisherProofPort, Box<dyn>, Arc<dyn>, PublisherProofPortParams, PublisherProofPortPayload, and PublisherProofPortFuture.
/// Act: invoke the bound-checking helpers and coerce BoundsCheckPort into &dyn, Box<dyn>, and Arc<dyn> trait objects.
/// Assert: every Send/Sync/'static bound holds, all three trait-object representations coerce uniformly to &dyn IPublisherProofPort, and &dyn/Box<dyn>/Arc<dyn> share identical fat-pointer size.
#[test]
fn port_trait_and_boundary_types_satisfy_dyn_send_sync_and_static_bounds() {
    // Arrange
    let concrete = BoundsCheckPort;

    // Act
    assert_send::<dyn IPublisherProofPort>();
    assert_sync::<dyn IPublisherProofPort>();
    assert_send::<Box<dyn IPublisherProofPort>>();
    assert_sync::<Box<dyn IPublisherProofPort>>();
    assert_send::<Arc<dyn IPublisherProofPort>>();
    assert_sync::<Arc<dyn IPublisherProofPort>>();
    assert_send::<PublisherProofPortParams>();
    assert_sync::<PublisherProofPortParams>();
    assert_static::<PublisherProofPortParams>();
    assert_send::<PublisherProofPortPayload>();
    assert_sync::<PublisherProofPortPayload>();
    assert_static::<PublisherProofPortPayload>();
    assert_send::<PublisherProofPortFuture<'static>>();
    let ref_port: &dyn IPublisherProofPort = &concrete;
    let box_port: Box<dyn IPublisherProofPort> = Box::new(BoundsCheckPort);
    let arc_port: Arc<dyn IPublisherProofPort> = Arc::new(BoundsCheckPort);
    let coerced: [&dyn IPublisherProofPort; 3] = [ref_port, box_port.as_ref(), arc_port.as_ref()];

    // Assert
    assert_eq!(coerced.len(), 3);
    assert_eq!(
        std::mem::size_of::<&dyn IPublisherProofPort>(),
        std::mem::size_of::<Box<dyn IPublisherProofPort>>()
    );
    assert_eq!(
        std::mem::size_of::<Box<dyn IPublisherProofPort>>(),
        std::mem::size_of::<Arc<dyn IPublisherProofPort>>()
    );
} // port_trait_and_boundary_types_satisfy_dyn_send_sync_and_static_bounds

/// Covers: PC-01, PC-02, PC-03
/// Contract: build_publisher_proof_port_params and build_publisher_proof_port_payload match their underlying defaults and faithfully apply field overrides while preserving Copy/Ord/Hash on params and Clone/Eq on payload.
/// Arrange: default and overridden PublisherProofPlanParams, ExecutionStageIdempotencyKey, and PublisherProofEvidenceProduct values.
/// Act: construct default and overridden params and payloads via the test-support builders, insert params into a BTreeSet, hash them, and clone the payload.
/// Assert: default builders match direct underlying builders, overrides replace exact fields, params ordering and hashing are deterministic, and cloned payload equals original.
#[test]
fn test_support_builders_match_defaults_and_apply_overrides() {
    // Arrange
    let expected_default_plan = build_publisher_proof_plan_params(
        PublisherProofPlanParamsConstructorParamsOverrides::default(),
    );
    let expected_default_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let expected_default_evidence = build_publisher_proof_evidence_product(
        PublisherProofEvidenceConstructorParamsOverrides::default(),
    );
    let custom_plan =
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            proof_purpose: Some(PublisherProofPurpose::EscrowClaim),
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            provenance_availability: Some(PackageProvenanceAvailability::Absent),
            minimum_proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
            max_proof_validity_window_seconds: Some(900),
        });
    let custom_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            issued_at_unix_millis: Some(1_700_000_999_000),
            ..Default::default()
        },
    );
    let custom_evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            }),
            view: None,
        });

    // Act
    let default_params =
        build_publisher_proof_port_params(PublisherProofPortParamsOverrides::default());
    let copied_params = default_params;
    let custom_params = build_publisher_proof_port_params(PublisherProofPortParamsOverrides {
        plan_params: Some(custom_plan),
    });
    let ordered: Vec<PublisherProofPortParams> = BTreeSet::from([custom_params, default_params])
        .into_iter()
        .collect();
    let mut hasher_a = std::collections::hash_map::DefaultHasher::new();
    let mut hasher_b = std::collections::hash_map::DefaultHasher::new();
    default_params.hash(&mut hasher_a);
    copied_params.hash(&mut hasher_b);
    let default_payload =
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides::default());
    let custom_payload = build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
        idempotency_key: Some(custom_key),
        evidence: Some(custom_evidence.clone()),
    });
    let cloned_payload = custom_payload.clone();

    // Assert
    assert_eq!(default_params.plan_params, expected_default_plan);
    assert_eq!(copied_params, default_params);
    assert_eq!(custom_params.plan_params, custom_plan);
    assert_eq!(ordered, vec![default_params, custom_params]);
    assert_eq!(hasher_a.finish(), hasher_b.finish());
    assert_eq!(default_payload.idempotency_key, expected_default_key);
    assert_eq!(default_payload.evidence, expected_default_evidence);
    assert_eq!(custom_payload.idempotency_key, custom_key);
    assert_eq!(custom_payload.evidence, custom_evidence);
    assert_eq!(cloned_payload, custom_payload);
} // test_support_builders_match_defaults_and_apply_overrides

/// Covers: PC-01, PC-02, PC-03
/// Contract: PublisherProofPortPayload Debug renders only non-secret execution-key metadata and evidence form descriptor with zero raw OAuth token bytes for both SigstoreProvenance and NpmMaintainerOauth evidence.
/// Arrange: provenance and maintainer-OAuth payloads holding distinct ASCII sentinel OAuth tokens inside MemoryOnly SecretWrapper custody.
/// Act: format both payloads via std::fmt::Debug.
/// Assert: both Debug strings include PublisherProofPortPayload, idempotency_key, and the evidence variant name, and neither contains its raw OAuth token sentinel.
#[test]
fn port_payload_debug_omits_raw_oauth_tokens_for_both_evidence_forms() {
    // Arrange
    let gh_sentinel = "GH_OAUTH_RAW_TOKEN_SENTINEL_77";
    let npm_sentinel = "NPM_OAUTH_RAW_TOKEN_SENTINEL_88";
    let provenance_view =
        build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
            github_oauth_token: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: gh_sentinel.len(),
                    }),
                    secret_bytes: Some(gh_sentinel.as_bytes().to_vec()),
                },
            )),
            ..Default::default()
        });
    let oauth_view = build_maintainer_oauth_evidence_view(MaintainerOauthEvidenceViewOverrides {
        maintainer_oauth_token: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: npm_sentinel.len(),
                }),
                secret_bytes: Some(npm_sentinel.as_bytes().to_vec()),
            },
        )),
        ..Default::default()
    });
    let provenance_payload =
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            idempotency_key: None,
            evidence: Some(build_publisher_proof_evidence_product(
                PublisherProofEvidenceConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(PublisherProofEvidenceView::SigstoreProvenance(
                        provenance_view,
                    )),
                },
            )),
        });
    let oauth_payload = build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
        idempotency_key: None,
        evidence: Some(build_publisher_proof_evidence_product(
            PublisherProofEvidenceConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(PublisherProofEvidenceView::MaintainerOauth(oauth_view)),
            },
        )),
    });

    // Act
    let provenance_debug = format!("{provenance_payload:?}");
    let oauth_debug = format!("{oauth_payload:?}");

    // Assert
    assert!(provenance_debug.contains("PublisherProofPortPayload"));
    assert!(provenance_debug.contains("idempotency_key"));
    assert!(provenance_debug.contains("SigstoreProvenance"));
    assert!(!provenance_debug.contains(gh_sentinel));
    assert!(oauth_debug.contains("PublisherProofPortPayload"));
    assert!(oauth_debug.contains("idempotency_key"));
    assert!(oauth_debug.contains("NpmMaintainerOauth"));
    assert!(!oauth_debug.contains(npm_sentinel));
} // port_payload_debug_omits_raw_oauth_tokens_for_both_evidence_forms
