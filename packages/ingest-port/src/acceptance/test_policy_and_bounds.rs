//! Unit tests for least-authority custody/secret refusal, execution-key narrowing, attestation policy/scheme enforcement, tarball/deadline/retry bounds, and TLS/Option C1 checks in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    IngestAttestationSchemePolicy, IngestCallBudgetConstructorParamsOverrides, IngestInputSlot,
    IngestMemberDeclarationConstructorParamsOverrides, IngestStagePlanParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_call_budget,
    build_ingest_member_declaration, build_ingest_stage_plan_params,
    build_upstream_tarball_size_ceiling,
};

use super::{
    IngestAcceptanceDepsOverrides, IngestAcceptanceParamsOverrides,
    IngestAcceptancePayloadOverrides, IngestCompositionRefusal, admit_ingest_composition,
    build_ingest_acceptance_deps, build_ingest_acceptance_params, build_ingest_acceptance_payload,
};

/// Covers: IC-05, FF-01, PC-02, BRANCH-LEAST-AUTHORITY-CUSTODY-OR-SECRET-REFUSAL
/// Contract: presenting any Some(SingleUseFormDescriptor) or Some(SecretFormDescriptor) on any ingest input slot fails closed with SingleUseCustodyForbidden or SecretMaterialForbidden carrying custody_class.
/// Arrange: default deps and params paired with payloads presenting secret-backed single-use custody, public single-use custody, CustodyProtected secret material, and MemoryOnly secret material.
/// Act: invoke admit_ingest_composition on each payload.
/// Assert: single-use presentations return exact SingleUseCustodyForbidden and secret presentations return exact SecretMaterialForbidden with matching SecretCustodyClass.
#[test]
fn least_authority_refuses_single_use_custody_and_secret_material_on_any_slot() {
    // Arrange
    let deps = build_ingest_acceptance_deps(IngestAcceptanceDepsOverrides::default());
    let params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides::default());
    let asset_single_use = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    };
    let public_single_use = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: 64,
    };
    let custody_secret = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let memory_secret = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };

    // Act
    let res_asset_su = admit_ingest_composition(
        &deps,
        params.clone(),
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            presented_single_use_slots: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                Some(asset_single_use),
            )])),
            ..Default::default()
        }),
    );
    let res_public_su = admit_ingest_composition(
        &deps,
        params.clone(),
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            presented_single_use_slots: Some(BTreeMap::from([(
                IngestInputSlot::EscrowProvenanceBindingInput,
                Some(public_single_use),
            )])),
            ..Default::default()
        }),
    );
    let res_custody_secret = admit_ingest_composition(
        &deps,
        params.clone(),
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            presented_secret_slots: Some(BTreeMap::from([(
                IngestInputSlot::AttestationVerificationQuery,
                Some(custody_secret),
            )])),
            ..Default::default()
        }),
    );
    let res_memory_secret = admit_ingest_composition(
        &deps,
        params,
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            presented_secret_slots: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                Some(memory_secret),
            )])),
            ..Default::default()
        }),
    );

    // Assert
    assert_eq!(
        res_asset_su,
        Err(IngestCompositionRefusal::SingleUseCustodyForbidden {
            slot: IngestInputSlot::TarballFetchRequest,
            forbidden_form: asset_single_use,
        })
    );
    assert_eq!(
        res_public_su,
        Err(IngestCompositionRefusal::SingleUseCustodyForbidden {
            slot: IngestInputSlot::EscrowProvenanceBindingInput,
            forbidden_form: public_single_use,
        })
    );
    assert_eq!(
        res_custody_secret,
        Err(IngestCompositionRefusal::SecretMaterialForbidden {
            slot: IngestInputSlot::AttestationVerificationQuery,
            secret_form: custody_secret,
            custody_class: SecretCustodyClass::CustodyProtected,
        })
    );
    assert_eq!(
        res_memory_secret,
        Err(IngestCompositionRefusal::SecretMaterialForbidden {
            slot: IngestInputSlot::TarballFetchRequest,
            secret_form: memory_secret,
            custody_class: SecretCustodyClass::MemoryOnly,
        })
    );
} // least_authority_refuses_single_use_custody_and_secret_material_on_any_slot

/// Covers: IC-05, BRANCH-DISALLOWED-EXECUTION-IDEMPOTENCY-SCOPE
/// Contract: SagaRun, SagaCompensation, and SagaFinalizer StageIdempotencyKey scopes are refused on a ReadOnlyNonIrreversible ingest port ahead of decoding.
/// Arrange: default deps and params paired with StageIdempotencyKey instances for SagaRun, SagaCompensation, and SagaFinalizer.
/// Act: invoke admit_ingest_composition for each disallowed scope.
/// Assert: each invocation returns Err(IngestCompositionRefusal::DisallowedIdempotencyScope { scope_kind }) matching the presented scope.
#[test]
fn disallowed_execution_idempotency_scopes_are_refused() {
    // Arrange
    let deps = build_ingest_acceptance_deps(IngestAcceptanceDepsOverrides::default());
    let params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides::default());
    let disallowed_scopes = [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];

    for scope_kind in disallowed_scopes {
        let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(scope_kind),
            ..Default::default()
        });
        let payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            execution_key: Some(Some(key)),
            ..Default::default()
        });

        // Act
        let result = admit_ingest_composition(&deps, params.clone(), payload);

        // Assert
        assert_eq!(
            result,
            Err(IngestCompositionRefusal::DisallowedIdempotencyScope { scope_kind })
        );
    }
} // disallowed_execution_idempotency_scopes_are_refused

/// Covers: IC-05, FF-01, PC-02, LC08, S30, BRANCH-UNSUPPORTED-ATTESTATION-POLICY-OR-SIGNATURE-SCHEME
/// Contract: unconfigured IngestAttestationSchemePolicy selections return UnsupportedAttestationSchemePolicy, and disallowed SignatureSchemeId expectations (including EcdsaP384 under EcdsaP256Only and all protocol-owned handshake/anchor schemes under both policies) return DisallowedAttestationSignatureScheme.
/// Arrange: a declaration admitting solely EcdsaP256Only paired with plan requesting EcdsaP256OrP384, plus both policies tested against EcdsaP384 and all six protocol-owned SignatureSchemeId variants.
/// Act: invoke admit_ingest_composition for the unsupported policy and for each disallowed signature scheme.
/// Assert: each invocation returns the exact UnsupportedAttestationSchemePolicy or DisallowedAttestationSignatureScheme refusal.
#[test]
fn unsupported_attestation_policy_and_disallowed_signature_schemes_are_refused() {
    // Arrange
    let deps = build_ingest_acceptance_deps(IngestAcceptanceDepsOverrides::default());
    let p256_only_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            admitted_scheme_policies: Some(BTreeSet::from([
                IngestAttestationSchemePolicy::EcdsaP256Only,
            ])),
            ..Default::default()
        });
    let unsupported_policy_params =
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(p256_only_decl),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
                    ..Default::default()
                },
            )),
        });
    let default_payload =
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides::default());

    // Act
    let policy_refusal =
        admit_ingest_composition(&deps, unsupported_policy_params, default_payload);

    // Assert
    assert_eq!(
        policy_refusal,
        Err(
            IngestCompositionRefusal::UnsupportedAttestationSchemePolicy {
                requested_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
            }
        )
    );

    // Arrange (scheme checks under EcdsaP256Only)
    let base_params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides::default());
    let disallowed_under_base = [
        SignatureSchemeId::EcdsaP384,
        SignatureSchemeId::MlDsa87,
        SignatureSchemeId::MlDsa65,
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
        SignatureSchemeId::Ed25519,
        SignatureSchemeId::Secp256k1,
    ];

    for disallowed_scheme in disallowed_under_base {
        let payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            required_attestation_schemes: Some(BTreeSet::from([
                SignatureSchemeId::EcdsaP256,
                disallowed_scheme,
            ])),
            ..Default::default()
        });

        // Act
        let result = admit_ingest_composition(&deps, base_params.clone(), payload);

        // Assert
        assert_eq!(
            result,
            Err(
                IngestCompositionRefusal::DisallowedAttestationSignatureScheme {
                    scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                    disallowed_scheme,
                }
            )
        );
    }

    // Arrange (protocol-owned schemes under EcdsaP256OrP384)
    let pq_chain_params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let disallowed_under_pq_chain = [
        SignatureSchemeId::MlDsa87,
        SignatureSchemeId::MlDsa65,
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
        SignatureSchemeId::Ed25519,
        SignatureSchemeId::Secp256k1,
    ];

    for disallowed_scheme in disallowed_under_pq_chain {
        let payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            required_attestation_schemes: Some(BTreeSet::from([
                SignatureSchemeId::EcdsaP256,
                SignatureSchemeId::EcdsaP384,
                disallowed_scheme,
            ])),
            ..Default::default()
        });

        // Act
        let result = admit_ingest_composition(&deps, pq_chain_params.clone(), payload);

        // Assert
        assert_eq!(
            result,
            Err(
                IngestCompositionRefusal::DisallowedAttestationSignatureScheme {
                    scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
                    disallowed_scheme,
                }
            )
        );
    }
} // unsupported_attestation_policy_and_disallowed_signature_schemes_are_refused

/// Covers: IC-05, FF-01, BRANCH-TARBALL-CEILING-OR-DEADLINE-BUDGET-OUTSIDE-DECLARATION
/// Contract: tarball ceilings outside [min_tarball_ceiling, max_tarball_ceiling], deadlines outside [min_deadline_millis, max_deadline_millis], and retry attempts exceeding declaration.max_retry_attempts are refused.
/// Arrange: narrowed member declarations for ceiling [4096..=16384], deadline [1000..=10000], and max_retry_attempts == 1 paired with out-of-range plan_params.
/// Act: invoke admit_ingest_composition for below-min ceiling, above-max ceiling, below-min deadline, above-max deadline, and over-max attempts.
/// Assert: each invocation returns the exact TarballCeilingOutsideDeclaration, DeadlineOutsideDeclaration, or RetryBudgetOutsideDeclaration error.
#[test]
fn tarball_ceiling_deadline_and_retry_budget_outside_declaration_are_refused() {
    // Arrange
    let deps = build_ingest_acceptance_deps(IngestAcceptanceDepsOverrides::default());
    let payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides::default());

    let min_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(4_096),
        });
    let max_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(16_384),
        });
    let narrow_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            min_tarball_ceiling: Some(min_ceiling),
            max_tarball_ceiling: Some(max_ceiling),
            min_deadline_millis: Some(1_000),
            max_deadline_millis: Some(10_000),
            max_retry_attempts: Some(1),
            transient_retry_failures: Some(BTreeSet::new()),
            ..Default::default()
        });

    let below_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(2_048),
        });
    let above_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(32_768),
        });
    let in_range_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(8_192),
        });

    let below_deadline_budget =
        build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
            deadline_millis: Some(500),
            max_attempts: Some(1),
            base_backoff_millis: Some(100),
        });
    let above_deadline_budget =
        build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
            deadline_millis: Some(20_000),
            max_attempts: Some(1),
            base_backoff_millis: Some(100),
        });
    let excess_retry_budget =
        build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
            deadline_millis: Some(5_000),
            max_attempts: Some(3),
            base_backoff_millis: Some(200),
        });

    // Act
    let res_below_ceiling = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(narrow_decl.clone()),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    tarball_ceiling: Some(below_ceiling),
                    ..Default::default()
                },
            )),
        }),
        payload.clone(),
    );
    let res_above_ceiling = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(narrow_decl.clone()),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    tarball_ceiling: Some(above_ceiling),
                    ..Default::default()
                },
            )),
        }),
        payload.clone(),
    );
    let res_below_deadline = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(narrow_decl.clone()),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    tarball_ceiling: Some(in_range_ceiling),
                    call_budget: Some(below_deadline_budget),
                    ..Default::default()
                },
            )),
        }),
        payload.clone(),
    );
    let res_above_deadline = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(narrow_decl.clone()),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    tarball_ceiling: Some(in_range_ceiling),
                    call_budget: Some(above_deadline_budget),
                    ..Default::default()
                },
            )),
        }),
        payload.clone(),
    );
    let res_excess_retries = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(narrow_decl),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    tarball_ceiling: Some(in_range_ceiling),
                    call_budget: Some(excess_retry_budget),
                    ..Default::default()
                },
            )),
        }),
        payload,
    );

    // Assert
    assert_eq!(
        res_below_ceiling,
        Err(IngestCompositionRefusal::TarballCeilingOutsideDeclaration {
            requested_ceiling: below_ceiling,
            min_declared: min_ceiling,
            max_declared: max_ceiling,
        })
    );
    assert_eq!(
        res_above_ceiling,
        Err(IngestCompositionRefusal::TarballCeilingOutsideDeclaration {
            requested_ceiling: above_ceiling,
            min_declared: min_ceiling,
            max_declared: max_ceiling,
        })
    );
    assert_eq!(
        res_below_deadline,
        Err(IngestCompositionRefusal::DeadlineOutsideDeclaration {
            requested_deadline_millis: 500,
            min_declared_millis: 1_000,
            max_declared_millis: 10_000,
        })
    );
    assert_eq!(
        res_above_deadline,
        Err(IngestCompositionRefusal::DeadlineOutsideDeclaration {
            requested_deadline_millis: 20_000,
            min_declared_millis: 1_000,
            max_declared_millis: 10_000,
        })
    );
    assert_eq!(
        res_excess_retries,
        Err(IngestCompositionRefusal::RetryBudgetOutsideDeclaration {
            requested_attempts: 3,
            max_declared_attempts: 1,
            base_backoff_millis: 200,
            deadline_millis: 5_000,
        })
    );
} // tarball_ceiling_deadline_and_retry_budget_outside_declaration_are_refused

/// Covers: IC-05, FF-01, PC-02, BRANCH-TLS-PROFILE-OR-OPTION-C1-COMMITMENT-REFUSAL
/// Contract: non-WebPKI TLS profile forms, non-Public plaintext disclosure modes, and non-CtMerkle512_4kV1 plan commitment schemes are refused ahead of slot checks.
/// Arrange: plan/payload variations carrying PinnedMlDsa87Channel, PlaintextRootDisclosureMode::Keyed, PlaintextRootDisclosureMode::Absent, and CommitmentSchemeId::Blake3Bao1k.
/// Act: invoke admit_ingest_composition on each variation.
/// Assert: each invocation returns the exact InvalidUpstreamTlsProfileForm, NonPublicPlaintextDisclosureMode, or NonCtMerkle512PlaintextScheme { slot: None, .. } refusal.
#[test]
fn non_webpki_tls_non_public_disclosure_and_non_ct_merkle_512_plan_are_refused() {
    // Arrange
    let deps = build_ingest_acceptance_deps(IngestAcceptanceDepsOverrides::default());
    let default_params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides::default());
    let default_payload =
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides::default());

    // Act
    let res_tls = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    tls_profile_form: Some(
                        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                    ),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        default_payload.clone(),
    );
    let res_keyed = admit_ingest_composition(
        &deps,
        default_params.clone(),
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
            ..Default::default()
        }),
    );
    let res_absent = admit_ingest_composition(
        &deps,
        default_params,
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
            ..Default::default()
        }),
    );
    let res_blake3 = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        default_payload,
    );

    // Assert
    assert_eq!(
        res_tls,
        Err(IngestCompositionRefusal::InvalidUpstreamTlsProfileForm {
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
    );
    assert_eq!(
        res_keyed,
        Err(IngestCompositionRefusal::NonPublicPlaintextDisclosureMode {
            actual_mode: PlaintextRootDisclosureMode::Keyed,
        })
    );
    assert_eq!(
        res_absent,
        Err(IngestCompositionRefusal::NonPublicPlaintextDisclosureMode {
            actual_mode: PlaintextRootDisclosureMode::Absent,
        })
    );
    assert_eq!(
        res_blake3,
        Err(IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
            slot: None,
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        })
    );
} // non_webpki_tls_non_public_disclosure_and_non_ct_merkle_512_plan_are_refused
