//! Unit tests for `IPackageHostPort::invoke` alias resolution/merging/competing-roots and portable packument synthesis/refusal on `InMemoryPackageHostPortSubstitute`.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdView,
    build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::declaration::{
    AliasEvidenceKind, AliasEvidencePolicy, AliasLookupQueryView, AliasLookupQueryViewOverrides,
    AliasResolutionRecordView, AliasStatementRecord, ClientEvidenceAliasProduct,
    ClientEvidenceAliasProductConstructorParams, ClientEvidenceAliasView, ClientHeldAliasEvidence,
    CompetingAssetRoots, CompetingAssetRootsConstructorParams,
    DistTagNameConstructorParamsOverrides, LedgerAliasCandidateOverrides, PackageHostOperationKind,
    PackageHostStagePlanParamsOverrides, PackageIntegrityDigestConstructorParamsOverrides,
    PackageVersionConstructorParamsOverrides, PackumentSynthesisInputView,
    PackumentSynthesisInputViewOverrides, PortablePackumentProduct,
    PortablePackumentProductConstructorParams, PortablePackumentView,
    SignedAliasStatementConstructorParamsOverrides, UpstreamRegistryAvailability,
    ValidatedPackageAliasKeyParamsOverrides, arb_malformed_client_evidence_alias_product,
    arb_malformed_portable_packument_product, build_alias_lookup_query_view, build_dist_tag_name,
    build_ledger_alias_candidate, build_package_alias_key, build_package_host_stage_plan_params,
    build_package_integrity_digest, build_package_version, build_packument_synthesis_input_view,
    build_signed_alias_statement,
};
use crate::error::{
    PackageHostDisposition, PackageHostError, PackageHostRefusalDetail,
    PackumentSynthesisFailureReason, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams,
};
use crate::port::{
    IPackageHostPort, PackageHostInput, PackageHostPortParams, PackageHostPortPayload,
    VerifiedPackageHostOutputView,
};

use super::test_harness::{poll_ready, sample_one};
use super::{
    InMemoryPackageHostPortSubstituteOverrides, UpsertSeededAliasCandidatesParamsOverrides,
    build_in_memory_package_host_port_substitute, build_upsert_seeded_alias_candidates_params,
};

/// Covers: XA-01@v3, PR-02@v3, BRANCH-SUBSTITUTE-INVOKE-ALIAS-RESOLVED-OR-ABSENT@v3, BRANCH-SUBSTITUTE-INVOKE-ALIAS-COMPETING-OR-DECODE-REFUSAL@v3
/// Contract: ResolveClientEvidenceAlias merges seeded and query candidates without order bias, returns AbsentFromLedger or SelectedByClientEvidence, and fails closed with CompetingAliasRoots or Declaration on competing roots or corrupt frames.
/// Arrange: InMemoryPackageHostPortSubstitute with absent query, seeded+query merged query, competing seeded candidate injection, and corrupt alias product.
/// Act: invoke ResolveClientEvidenceAlias across each scenario.
/// Assert: absent returns AbsentFromLedger, merged returns SelectedByClientEvidence, competing refusal equals the whole expected PackageHostError with canonical competing_roots(), corrupt alias refusal has ValueRefusal disposition, zero unconsumed single-use inputs, and Declaration detail, and counters record 2 resolved and 2 refused calls.
#[test]
fn invoke_resolves_merges_and_refuses_client_evidence_aliases() {
    // Arrange
    let substitute = build_in_memory_package_host_port_substitute(
        InMemoryPackageHostPortSubstituteOverrides::default(),
    );
    let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let primary_root =
        build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let secondary_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x44_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let secondary_dep = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(DeploymentIdView {
            bytes: [0x66_u8; BYTES64_IDENTIFIER_BYTES],
        }),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    let integrity =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default());
    let params = PackageHostPortParams {
        plan_params: build_package_host_stage_plan_params(PackageHostStagePlanParamsOverrides {
            operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
            evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
            ..PackageHostStagePlanParamsOverrides::default()
        }),
    };
    let make_alias_payload = |query: AliasLookupQueryView| {
        let product =
            ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
                form_descriptor: params.expected_input_forms().alias_lookup,
                view: ClientEvidenceAliasView::LookupQuery(query),
            })
            .expect("alias query encodes");
        PackageHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            input: PackageHostInput::ResolveClientEvidenceAlias {
                alias_lookup: product,
            },
            single_use_inputs: BTreeMap::new(),
        }
    };

    // Act 1 — AbsentFromLedger
    let absent_query = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        alias_key: Some(alias_key.clone()),
        ledger_candidates: Some(Vec::new()),
        ..AliasLookupQueryViewOverrides::default()
    });
    let absent_out = poll_ready(substitute.invoke(params, make_alias_payload(absent_query)))
        .expect("ready")
        .expect("absent query resolves");

    // Act 2 — Seeded candidate merged with duplicate query candidate -> SelectedByClientEvidence
    let signed_stmt =
        build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
            covered_alias: Some(alias_key.clone()),
            covered_integrity: Some(integrity),
            ..SignedAliasStatementConstructorParamsOverrides::default()
        });
    let primary_cand = build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
        asset_root: Some(primary_root),
        statement: Some(AliasStatementRecord::SignedStatement(signed_stmt.clone())),
        ..LedgerAliasCandidateOverrides::default()
    });
    substitute
        .upsert_seeded_alias_candidates(build_upsert_seeded_alias_candidates_params(
            UpsertSeededAliasCandidatesParamsOverrides {
                alias_key: Some(alias_key.clone()),
                candidates: Some(vec![primary_cand.clone()]),
            },
        ))
        .expect("seeded candidate upserted");
    let merged_query = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        alias_key: Some(alias_key.clone()),
        ledger_candidates: Some(vec![primary_cand.clone()]),
        ..AliasLookupQueryViewOverrides::default()
    });
    let resolved_out = poll_ready(substitute.invoke(params, make_alias_payload(merged_query)))
        .expect("ready")
        .expect("merged query resolves");

    // Act 3 — Inject competing signed candidate on secondary_root -> CompetingAliasRoots
    let competing_cand = build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
        asset_root: Some(secondary_root),
        deployment_id: Some(secondary_dep),
        statement: Some(AliasStatementRecord::SignedStatement(signed_stmt)),
    });
    substitute
        .upsert_seeded_alias_candidates(build_upsert_seeded_alias_candidates_params(
            UpsertSeededAliasCandidatesParamsOverrides {
                alias_key: Some(alias_key.clone()),
                candidates: Some(vec![competing_cand]),
            },
        ))
        .expect("competing seeded candidate upserted");
    let competing_query = AliasLookupQueryView {
        alias_key: alias_key.clone(),
        ledger_candidates: vec![primary_cand],
        client_evidence: ClientHeldAliasEvidence {
            lockfile_integrity: Some(integrity),
            verified_source_key_ids: BTreeSet::from([[0x3C_u8; BYTES64_IDENTIFIER_BYTES]]),
            decrypted_root_integrities: BTreeMap::new(),
        },
    };
    let competing_err = poll_ready(substitute.invoke(params, make_alias_payload(competing_query)))
        .expect("ready")
        .expect_err("competing roots must fail closed");

    // Act 4 — Corrupt alias product
    let corrupt_alias = sample_one(
        arb_malformed_client_evidence_alias_product(params.expected_input_forms().alias_lookup),
        0x22,
    );
    let corrupt_err = poll_ready(substitute.invoke(
        params,
        PackageHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            input: PackageHostInput::ResolveClientEvidenceAlias {
                alias_lookup: corrupt_alias,
            },
            single_use_inputs: BTreeMap::new(),
        },
    ))
    .expect("ready")
    .expect_err("corrupt alias must fail");

    // Assert
    assert_eq!(
        absent_out
            .decode_verified_output(params)
            .expect("absent decodes"),
        VerifiedPackageHostOutputView::AliasResolution(
            AliasResolutionRecordView::AbsentFromLedger {
                alias_key: alias_key.clone(),
            }
        )
    );
    assert!(matches!(
        resolved_out
            .decode_verified_output(params)
            .expect("resolved decodes"),
        VerifiedPackageHostOutputView::AliasResolution(
            AliasResolutionRecordView::SelectedByClientEvidence {
                asset_root,
                evidence_kind: AliasEvidenceKind::VerifiedSignedStatement,
                ..
            }
        ) if asset_root == primary_root
    ));
    let expected_competing_roots =
        CompetingAssetRoots::try_new(CompetingAssetRootsConstructorParams {
            roots: BTreeSet::from([primary_root, secondary_root]),
        })
        .expect("competing roots valid");
    assert_eq!(
        competing_err,
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
                alias_key,
                evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
                competing_roots: expected_competing_roots.clone(),
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    );
    assert_eq!(
        competing_err.competing_roots(),
        Some(&expected_competing_roots)
    );
    assert_eq!(
        corrupt_err.disposition(),
        PackageHostDisposition::ValueRefusal
    );
    assert!(!corrupt_err.has_unconsumed_single_use_inputs());
    assert!(matches!(
        corrupt_err.refusal_detail(),
        Some(PackageHostRefusalDetail::Declaration(_))
    ));
    let snap = substitute.snapshot();
    assert_eq!(snap.resolved_alias_count, 2);
    assert_eq!(snap.refused_count, 2);
} // invoke_resolves_merges_and_refuses_client_evidence_aliases

/// Covers: XA-01@v3, PR-09@v3, BRANCH-SUBSTITUTE-INVOKE-PACKUMENT-SYNTHESIZED@v3, BRANCH-SUBSTITUTE-INVOKE-PACKUMENT-REFUSAL@v3
/// Contract: SynthesizePortablePackument synthesizes online and outage packuments, maps pre-decode errors to Declaration, and maps post-decode online dangling dist-tag errors to PackumentSynthesis.
/// Arrange: InMemoryPackageHostPortSubstitute with clean online input, dangling-tag input under Available vs Outage, and corrupt packument product.
/// Act: invoke SynthesizePortablePackument across each scenario.
/// Assert: clean online and Outage dangling-tag succeed with synthesized_packument_count == 2; Available dangling-tag refusal equals the whole expected PackageHostError carrying PackumentSynthesis::DanglingDistTag; corrupt packument refusal has ValueRefusal disposition, zero unconsumed single-use inputs, and Declaration detail; refused_count == 2.
#[test]
fn invoke_synthesizes_and_refuses_portable_packuments() {
    // Arrange
    let substitute = build_in_memory_package_host_port_substitute(
        InMemoryPackageHostPortSubstituteOverrides::default(),
    );
    let online_params = PackageHostPortParams {
        plan_params: build_package_host_stage_plan_params(PackageHostStagePlanParamsOverrides {
            operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
            upstream_availability: Some(UpstreamRegistryAvailability::Available),
            ..PackageHostStagePlanParamsOverrides::default()
        }),
    };
    let outage_params = PackageHostPortParams {
        plan_params: build_package_host_stage_plan_params(PackageHostStagePlanParamsOverrides {
            operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
            upstream_availability: Some(UpstreamRegistryAvailability::Outage),
            ..PackageHostStagePlanParamsOverrides::default()
        }),
    };
    let clean_input =
        build_packument_synthesis_input_view(PackumentSynthesisInputViewOverrides::default());
    let next_tag = build_dist_tag_name(DistTagNameConstructorParamsOverrides {
        tag: Some("next".to_owned()),
    });
    let missing_ver = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("2.0.0".to_owned()),
    });
    let mut dangling_tags = clean_input.source_dist_tags.clone();
    dangling_tags.insert(next_tag.clone(), missing_ver.clone());
    let dangling_input = PackumentSynthesisInputView {
        source_dist_tags: dangling_tags,
        ..clean_input.clone()
    };
    let make_pack_payload = |params: PackageHostPortParams, view: PackumentSynthesisInputView| {
        let product =
            PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
                form_descriptor: params.expected_input_forms().packument_input,
                view: PortablePackumentView::SynthesisInput(view),
            })
            .expect("packument input encodes");
        PackageHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            input: PackageHostInput::SynthesizePortablePackument {
                packument_input: product,
            },
            single_use_inputs: BTreeMap::new(),
        }
    };

    // Act
    let online_out = poll_ready(substitute.invoke(
        online_params,
        make_pack_payload(online_params, clean_input.clone()),
    ))
    .expect("ready")
    .expect("clean online packument succeeds");
    let outage_out = poll_ready(substitute.invoke(
        outage_params,
        make_pack_payload(outage_params, dangling_input.clone()),
    ))
    .expect("ready")
    .expect("outage dangling packument succeeds");
    let online_dangling_err = poll_ready(substitute.invoke(
        online_params,
        make_pack_payload(online_params, dangling_input),
    ))
    .expect("ready")
    .expect_err("online dangling packument must refuse");
    let corrupt_pack = sample_one(
        arb_malformed_portable_packument_product(
            online_params.expected_input_forms().packument_input,
        ),
        0x33,
    );
    let corrupt_err = poll_ready(substitute.invoke(
        online_params,
        PackageHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            input: PackageHostInput::SynthesizePortablePackument {
                packument_input: corrupt_pack,
            },
            single_use_inputs: BTreeMap::new(),
        },
    ))
    .expect("ready")
    .expect_err("corrupt packument must refuse");

    // Assert
    assert!(matches!(
        online_out
            .decode_verified_output(online_params)
            .expect("online decodes"),
        VerifiedPackageHostOutputView::AssembledPackument(_)
    ));
    if let VerifiedPackageHostOutputView::AssembledPackument(assembled) = outage_out
        .decode_verified_output(outage_params)
        .expect("outage decodes")
    {
        assert_eq!(assembled.dist_tags.len(), 1);
    } else {
        panic!("expected AssembledPackument");
    }
    assert_eq!(
        online_dangling_err,
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::PackumentSynthesis {
                package_name: clean_input.package_name,
                upstream_availability: UpstreamRegistryAvailability::Available,
                reason: PackumentSynthesisFailureReason::DanglingDistTag {
                    dist_tag: next_tag,
                    referenced_version: missing_ver,
                },
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    );
    assert_eq!(
        corrupt_err.disposition(),
        PackageHostDisposition::ValueRefusal
    );
    assert!(!corrupt_err.has_unconsumed_single_use_inputs());
    assert!(matches!(
        corrupt_err.refusal_detail(),
        Some(PackageHostRefusalDetail::Declaration(_))
    ));
    let snap = substitute.snapshot();
    assert_eq!(snap.synthesized_packument_count, 2);
    assert_eq!(snap.refused_count, 2);
} // invoke_synthesizes_and_refuses_portable_packuments
