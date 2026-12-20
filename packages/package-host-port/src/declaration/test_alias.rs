//! Unit tests covering [`ClientEvidenceAliasProduct`] and [`AliasLookupQueryView::evaluate_candidates`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdViewOverrides,
    DeploymentIdentityError, arb_malformed_deployment_id, build_deployment_id,
    build_deployment_id_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use super::interface::{
    AliasEvidenceKind, AliasEvidencePolicy, AliasResolutionRecordView, AliasStatementRecord,
    ClientEvidenceAliasFormDescriptor, ClientEvidenceAliasProduct, ClientEvidenceAliasView,
    MAX_ALIAS_CANDIDATE_ENTRIES, MAX_TRUSTED_SOURCE_KEYS, PackageHostDeclarationError,
    PackageHostEncodingVersion, PackageNamespaceIdentifier,
};
use super::mock::{
    AliasLookupQueryViewOverrides, ClientEvidenceAliasProductConstructorParamsOverrides,
    ClientHeldAliasEvidenceOverrides, CompetingAssetRootsConstructorParamsOverrides,
    DecodeClientEvidenceAliasParamsOverrides, EvaluateAliasCandidatesParamsOverrides,
    LedgerAliasCandidateOverrides, PackageIntegrityDigestConstructorParamsOverrides,
    PackageVersionConstructorParamsOverrides, SignedAliasStatementConstructorParamsOverrides,
    ValidatedPackageAliasKeyParamsOverrides, build_alias_lookup_query_view,
    build_client_evidence_alias_product, build_client_evidence_alias_product_constructor_params,
    build_client_held_alias_evidence, build_competing_asset_roots,
    build_decode_client_evidence_alias_params, build_evaluate_alias_candidates_params,
    build_ledger_alias_candidate, build_package_alias_key, build_package_integrity_digest,
    build_package_version, build_signed_alias_statement,
};

fn sample_zero_deployment_id() -> DeploymentId {
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x19_u8; 32]),
    );
    let strategy = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64);
    (0..32)
        .map(|_| {
            strategy
                .new_tree(&mut runner)
                .expect("malformed DeploymentId strategy yields sample")
                .current()
        })
        .find(|candidate| {
            candidate.decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            }) == Err(DeploymentIdentityError::ZeroDeploymentId)
        })
        .expect("seeded arb_malformed_deployment_id yields ZeroDeploymentId within 32 draws")
}

/// Covers: PR-02, XA-01, BRANCH-ALIAS-PRODUCT-ENCODE-VALIDATION-REFUSAL, BRANCH-ALIAS-PRODUCT-ENCODE-VALID, BRANCH-ALIAS-PRODUCT-DECODE-REFUSAL, BRANCH-ALIAS-PRODUCT-DECODE-VALID
/// Contract: ClientEvidenceAliasProduct enforces Option C1 CtMerkle512_4kV1, policy satisfaction, collection bounds, and canonical V1 decode/re-encode equality.
/// Arrange: invalid commitment scheme, strict policy violation, zero source key, valid LookupQuery & ResolutionRecord, and mismatched descriptor decode.
/// Act: call ClientEvidenceAliasProduct::try_new, form_descriptor, and decode_receipt.
/// Assert: exact error variants on every refusal and exact round-trip equality on valid products.
#[test]
fn client_evidence_alias_product_enforces_option_c1_policy_and_canonical_frames() {
    // Arrange
    let bad_scheme_form = ClientEvidenceAliasFormDescriptor::LookupQuery {
        namespace: PackageNamespaceIdentifier::Npm,
        evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let strict_res_form = ClientEvidenceAliasFormDescriptor::ResolutionRecord {
        namespace: PackageNamespaceIdentifier::Npm,
        evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let query_form = ClientEvidenceAliasFormDescriptor::LookupQuery {
        namespace: PackageNamespaceIdentifier::Npm,
        evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let mut zero_keys = BTreeSet::new();
    zero_keys.insert([0_u8; BYTES64_IDENTIFIER_BYTES]);
    let corrupt_alias_product = ClientEvidenceAliasProduct {
        form_descriptor: query_form,
        canonical_bytes: vec![PackageHostEncodingVersion::V1.wire_code(), 0xFF_u8],
    };

    // Act
    let product = build_client_evidence_alias_product(
        ClientEvidenceAliasProductConstructorParamsOverrides::default(),
    );
    let decoded = product
        .decode_receipt(build_decode_client_evidence_alias_params(
            DecodeClientEvidenceAliasParamsOverrides {
                accepted_form: Some(query_form),
            },
        ))
        .expect("valid alias product decodes");

    // Assert
    assert_eq!(
        ClientEvidenceAliasProduct::try_new(
            build_client_evidence_alias_product_constructor_params(
                ClientEvidenceAliasProductConstructorParamsOverrides {
                    form_descriptor: Some(bad_scheme_form),
                    view: None,
                },
            ),
        ),
        Err(
            PackageHostDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        ClientEvidenceAliasProduct::try_new(
            build_client_evidence_alias_product_constructor_params(
                ClientEvidenceAliasProductConstructorParamsOverrides {
                    form_descriptor: Some(strict_res_form),
                    view: Some(ClientEvidenceAliasView::ResolutionRecord(
                        AliasResolutionRecordView::SelectedByClientEvidence {
                            alias_key: build_package_alias_key(
                                ValidatedPackageAliasKeyParamsOverrides::default(),
                            ),
                            asset_root: build_ct_merkle_512_root(
                                CtMerkle512RootConstructorParamsOverrides::default(),
                            ),
                            deployment_id: build_deployment_id(
                                DeploymentIdConstructorParamsOverrides::default(),
                            ),
                            evidence_kind: AliasEvidenceKind::VerifiedDecryptedIntegrity,
                        },
                    )),
                },
            ),
        ),
        Err(PackageHostDeclarationError::AliasEvidenceViolatesPolicy {
            policy: AliasEvidencePolicy::SignedStatementOnly,
            evidence_kind: AliasEvidenceKind::VerifiedDecryptedIntegrity,
        })
    );
    assert_eq!(
        ClientEvidenceAliasProduct::try_new(
            build_client_evidence_alias_product_constructor_params(
                ClientEvidenceAliasProductConstructorParamsOverrides {
                    form_descriptor: Some(query_form),
                    view: Some(ClientEvidenceAliasView::LookupQuery(
                        build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
                            client_evidence: Some(build_client_held_alias_evidence(
                                ClientHeldAliasEvidenceOverrides {
                                    verified_source_key_ids: Some(zero_keys),
                                    ..ClientHeldAliasEvidenceOverrides::default()
                                },
                            )),
                            ..AliasLookupQueryViewOverrides::default()
                        }),
                    )),
                },
            ),
        ),
        Err(PackageHostDeclarationError::AllZeroSourceKeyId)
    );
    assert_eq!(product.form_descriptor(), query_form);
    assert_eq!(
        decoded,
        ClientEvidenceAliasView::LookupQuery(build_alias_lookup_query_view(
            AliasLookupQueryViewOverrides::default(),
        ))
    );
    assert_eq!(
        product.decode_receipt(build_decode_client_evidence_alias_params(
            DecodeClientEvidenceAliasParamsOverrides {
                accepted_form: Some(strict_res_form),
            },
        )),
        Err(PackageHostDeclarationError::FormDescriptorMismatch)
    );
    assert_eq!(
        corrupt_alias_product.decode_receipt(build_decode_client_evidence_alias_params(
            DecodeClientEvidenceAliasParamsOverrides {
                accepted_form: Some(query_form),
            },
        )),
        Err(PackageHostDeclarationError::MalformedCanonicalFrame)
    );
} // client_evidence_alias_product_enforces_option_c1_policy_and_canonical_frames

/// Covers: PR-02, XA-01, BRANCH-EVALUATE-ALIAS-EMPTY-LEDGER-ABSENT, BRANCH-EVALUATE-ALIAS-CANDIDATE-INVARIANT-REFUSAL, BRANCH-EVALUATE-ALIAS-COMPETING-OR-UNVERIFIED-REFUSAL, BRANCH-EVALUATE-ALIAS-UNIQUELY-EVIDENCED-ROOT
/// Contract: evaluate_candidates classifies empty ledger as AbsentFromLedger, refuses invalid candidates, fails closed on unverified or competing roots, and picks the unique evidenced root deterministically regardless of candidate order.
/// Arrange: empty ledger, invalid candidate cases, unverified/competing multi-root sets, and reversed-order candidates sharing one evidenced root with two DeploymentIds and mixed evidence kinds.
/// Act: invoke AliasLookupQueryView::evaluate_candidates across each scenario.
/// Assert: exact AbsentFromLedger, exact error variants, and identical SelectedByClientEvidence regardless of ledger registration order.
#[test]
fn alias_candidate_evaluation_is_fail_closed_and_order_independent() {
    // Arrange
    let params =
        build_evaluate_alias_candidates_params(EvaluateAliasCandidatesParamsOverrides::default());
    let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());

    let empty_query = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        ledger_candidates: Some(Vec::new()),
        ..AliasLookupQueryViewOverrides::default()
    });
    let bad_dep_query = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        ledger_candidates: Some(vec![build_ledger_alias_candidate(
            LedgerAliasCandidateOverrides {
                deployment_id: Some(sample_zero_deployment_id()),
                ..LedgerAliasCandidateOverrides::default()
            },
        )]),
        ..AliasLookupQueryViewOverrides::default()
    });
    let other_alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides {
        version: Some(build_package_version(
            PackageVersionConstructorParamsOverrides {
                version: Some("9.9.9".to_owned()),
            },
        )),
        ..ValidatedPackageAliasKeyParamsOverrides::default()
    });
    let key_mismatch_query = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        ledger_candidates: Some(vec![build_ledger_alias_candidate(
            LedgerAliasCandidateOverrides {
                statement: Some(AliasStatementRecord::SignedStatement(
                    build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
                        covered_alias: Some(other_alias.clone()),
                        ..SignedAliasStatementConstructorParamsOverrides::default()
                    }),
                )),
                ..LedgerAliasCandidateOverrides::default()
            },
        )]),
        ..AliasLookupQueryViewOverrides::default()
    });
    let too_many_keys: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]> = (1_u8..=33_u8)
        .map(|b| [b; BYTES64_IDENTIFIER_BYTES])
        .collect();
    let too_many_keys_query = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        client_evidence: Some(build_client_held_alias_evidence(
            ClientHeldAliasEvidenceOverrides {
                verified_source_key_ids: Some(too_many_keys),
                ..ClientHeldAliasEvidenceOverrides::default()
            },
        )),
        ..AliasLookupQueryViewOverrides::default()
    });
    let too_many_cands: Vec<_> = (0..=MAX_ALIAS_CANDIDATE_ENTRIES)
        .map(|_| build_ledger_alias_candidate(LedgerAliasCandidateOverrides::default()))
        .collect();
    let root_a = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x11_u8; 64]),
    });
    let root_b = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x22_u8; 64]),
    });
    let unverified_query = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        ledger_candidates: Some(vec![build_ledger_alias_candidate(
            LedgerAliasCandidateOverrides {
                asset_root: Some(root_a),
                statement: Some(AliasStatementRecord::RecordedAbsence),
                ..LedgerAliasCandidateOverrides::default()
            },
        )]),
        client_evidence: Some(build_client_held_alias_evidence(
            ClientHeldAliasEvidenceOverrides {
                lockfile_integrity: Some(None),
                verified_source_key_ids: Some(BTreeSet::new()),
                decrypted_root_integrities: Some(BTreeMap::new()),
            },
        )),
        ..AliasLookupQueryViewOverrides::default()
    });
    let competing_query = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        ledger_candidates: Some(vec![
            build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
                asset_root: Some(root_b),
                ..LedgerAliasCandidateOverrides::default()
            }),
            build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
                asset_root: Some(root_a),
                ..LedgerAliasCandidateOverrides::default()
            }),
        ]),
        ..AliasLookupQueryViewOverrides::default()
    });
    let dep_lo = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x10_u8; 64]),
        })),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    let dep_hi = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x90_u8; 64]),
        })),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    let integrity =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default());
    let mut decrypted = BTreeMap::new();
    decrypted.insert(root_a, integrity);
    let evidence = build_client_held_alias_evidence(ClientHeldAliasEvidenceOverrides {
        decrypted_root_integrities: Some(decrypted),
        ..ClientHeldAliasEvidenceOverrides::default()
    });
    let cand_decrypted_lo = build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
        asset_root: Some(root_a),
        deployment_id: Some(dep_lo.clone()),
        statement: Some(AliasStatementRecord::RecordedAbsence),
    });
    let cand_signed_hi = build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
        asset_root: Some(root_a),
        deployment_id: Some(dep_hi),
        ..LedgerAliasCandidateOverrides::default()
    });

    // Act
    let empty_res = empty_query.evaluate_candidates(params);
    let bad_dep_res = bad_dep_query.evaluate_candidates(params);
    let key_mismatch_res = key_mismatch_query.evaluate_candidates(params);
    let too_many_keys_res = too_many_keys_query.evaluate_candidates(params);
    let too_many_cands_res = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        ledger_candidates: Some(too_many_cands),
        ..AliasLookupQueryViewOverrides::default()
    })
    .evaluate_candidates(params);
    let unverified_res = unverified_query.evaluate_candidates(params);
    let competing_res = competing_query.evaluate_candidates(params);
    let order_ab = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        ledger_candidates: Some(vec![cand_decrypted_lo.clone(), cand_signed_hi.clone()]),
        client_evidence: Some(evidence.clone()),
        ..AliasLookupQueryViewOverrides::default()
    })
    .evaluate_candidates(params);
    let order_ba = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        ledger_candidates: Some(vec![cand_signed_hi, cand_decrypted_lo]),
        client_evidence: Some(evidence),
        ..AliasLookupQueryViewOverrides::default()
    })
    .evaluate_candidates(params);

    // Assert
    assert_eq!(
        empty_res,
        Ok(AliasResolutionRecordView::AbsentFromLedger {
            alias_key: alias_key.clone(),
        })
    );
    assert_eq!(
        bad_dep_res,
        Err(PackageHostDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::ZeroDeploymentId
        ))
    );
    assert_eq!(
        key_mismatch_res,
        Err(PackageHostDeclarationError::AliasStatementKeyMismatch {
            expected_alias: alias_key.clone(),
            covered_alias: other_alias,
        })
    );
    assert_eq!(
        too_many_keys_res,
        Err(PackageHostDeclarationError::TooManyTrustedSourceKeys {
            actual_count: 33,
            max_count: MAX_TRUSTED_SOURCE_KEYS,
        })
    );
    assert_eq!(
        too_many_cands_res,
        Err(PackageHostDeclarationError::TooManyAliasCandidates {
            actual_count: MAX_ALIAS_CANDIDATE_ENTRIES + 1,
            max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
        })
    );
    let expected_unverified =
        build_competing_asset_roots(CompetingAssetRootsConstructorParamsOverrides {
            roots: Some([root_a].into_iter().collect()),
        });
    assert_eq!(
        unverified_res,
        Err(
            PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots {
                alias_key: alias_key.clone(),
                competing_roots: expected_unverified,
            }
        )
    );
    let expected_competing =
        build_competing_asset_roots(CompetingAssetRootsConstructorParamsOverrides {
            roots: Some([root_a, root_b].into_iter().collect()),
        });
    assert_eq!(
        competing_res,
        Err(
            PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots {
                alias_key: alias_key.clone(),
                competing_roots: expected_competing,
            }
        )
    );
    let expected_selected = Ok(AliasResolutionRecordView::SelectedByClientEvidence {
        alias_key,
        asset_root: root_a,
        deployment_id: dep_lo,
        evidence_kind: AliasEvidenceKind::VerifiedSignedStatement,
    });
    assert_eq!(order_ab, expected_selected);
    assert_eq!(order_ba, expected_selected);
} // alias_candidate_evaluation_is_fail_closed_and_order_independent
