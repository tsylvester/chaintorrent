//! Unit tests for closed-set ordering, identifier admission, and outcome-record envelope refusal on [`super::RedirectSettledOutput`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind, OutputSlotCustodyMode,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeKind,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordConstructorParams, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};

use crate::declaration::{
    RedirectPassthroughCount, RedirectPassthroughCountConstructorParams, RedirectScope,
    RedirectStagePlanParamsOverrides, build_redirect_stage_plan_params,
};

use super::interface::{
    RedirectOutcomeSlotVersion, RedirectReconcileAdmissionError, RedirectReconcileDomain,
    RedirectReconcileErrorKind, RedirectReconcileOutcomeKind, RedirectReconcileParams,
    RedirectSettledOutput, RedirectSettledOutputCandidate, RedirectSettledOutputConstructorParams,
    RedirectSettledSlotDecodeError, ValidatedRedirectBaselineParts, ValidatedRedirectBindingParts,
};
use super::mock::{
    RedirectReconcileParamsOverrides, RedirectSettledOutputConstructorParamsOverrides,
    build_redirect_reconcile_params, build_redirect_settled_output_constructor_params,
};

fn assemble_outcome_record(
    namespace: IdempotencyNamespace,
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    payload: SettlementOutcomePayload,
    output_slot_declarations: Vec<OutcomeOutputSlotDeclaration>,
) -> Result<IdempotencyOutcomeRecord, String> {
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: FencingToken::initial(),
        settled_at_unix_millis: 1_700_000_005_000,
        payload,
    })
    .map_err(|err| format!("{err}"))?;
    IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
        namespace,
        stage_key,
        input_fingerprint,
        deduplication_identity: None,
        envelope,
        output_slot_declarations,
    })
    .map_err(|err| format!("{err}"))
}

/// Covers: XA-03@v3, SI-07@v3, IC-06@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL arrays on RedirectReconcileDomain, RedirectOutcomeSlotVersion, RedirectReconcileOutcomeKind, and RedirectReconcileErrorKind match derived Ord and BTreeSet iteration in strictly ascending nonzero tag order, ValidatedRedirectBindingParts orders all 7 declared variants in declared order and orders same-variant values by directory_root, ValidatedRedirectBaselineParts orders PriorAbsent before PriorPresent and orders PriorPresent values by prior_root then preserved_passthrough_count, and RedirectReconcileParams orders lexicographically.
/// Arrange: reversed unit identifier arrays, all 7 ValidatedRedirectBindingParts variants plus two Project values differing solely in directory_root, ValidatedRedirectBaselineParts values covering declared order plus PriorPresent pairs differing solely in prior_root and solely in preserved_passthrough_count, and two RedirectReconcileParams differing in RedirectScope.
/// Act: collect into BTreeSet instances and evaluate strict adjacent ordering across variants and single-field pairs.
/// Assert: BTreeSet iteration matches ALL with strictly ascending nonzero tags 1..=N, all 7 ValidatedRedirectBindingParts variants and single-field Project pair order strictly ascending, ValidatedRedirectBaselineParts declared and single-field pairs order strictly ascending, and RedirectReconcileParams orders deterministically.
#[test]
fn closed_set_order_and_tags_are_strictly_ascending() -> Result<(), String> {
    // Arrange
    let root_low = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0x11_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .map_err(|err| format!("{err}"))?;
    let root_high = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0x22_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .map_err(|err| format!("{err}"))?;
    let count_low =
        RedirectPassthroughCount::try_new(RedirectPassthroughCountConstructorParams { count: 3 })
            .map_err(|err| format!("{err}"))?;
    let count_high =
        RedirectPassthroughCount::try_new(RedirectPassthroughCountConstructorParams { count: 7 })
            .map_err(|err| format!("{err}"))?;
    let expected_binding_variants = [
        ValidatedRedirectBindingParts::User,
        ValidatedRedirectBindingParts::Project {
            directory_root: root_low,
        },
        ValidatedRedirectBindingParts::Workspace {
            directory_root: root_low,
        },
        ValidatedRedirectBindingParts::ProxyUser,
        ValidatedRedirectBindingParts::ProxyDirectory {
            directory_root: root_low,
        },
        ValidatedRedirectBindingParts::CustomRegistryUser,
        ValidatedRedirectBindingParts::CustomRegistryDirectory {
            directory_root: root_low,
        },
    ];
    let project_low = ValidatedRedirectBindingParts::Project {
        directory_root: root_low,
    };
    let project_high = ValidatedRedirectBindingParts::Project {
        directory_root: root_high,
    };
    let baseline_absent = ValidatedRedirectBaselineParts::PriorAbsent;
    let baseline_root_low_count_low = ValidatedRedirectBaselineParts::PriorPresent {
        prior_root: root_low,
        preserved_passthrough_count: count_low,
    };
    let baseline_root_low_count_high = ValidatedRedirectBaselineParts::PriorPresent {
        prior_root: root_low,
        preserved_passthrough_count: count_high,
    };
    let baseline_root_high_count_low = ValidatedRedirectBaselineParts::PriorPresent {
        prior_root: root_high,
        preserved_passthrough_count: count_low,
    };
    let user_params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides {
        redirect_plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                scope: Some(RedirectScope::User),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let project_params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides {
        redirect_plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                scope: Some(RedirectScope::Project),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let domains: Vec<_> = RedirectReconcileDomain::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let versions: Vec<_> = RedirectOutcomeSlotVersion::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let outcome_kinds: Vec<_> = RedirectReconcileOutcomeKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let error_kinds: Vec<_> = RedirectReconcileErrorKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let binding_ordered: Vec<_> = expected_binding_variants
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let baseline_ordered: Vec<_> = BTreeSet::from([
        baseline_root_high_count_low,
        baseline_root_low_count_high,
        baseline_root_low_count_low,
        baseline_absent,
    ])
    .into_iter()
    .collect();
    let params_ordered: Vec<RedirectReconcileParams> =
        BTreeSet::from([project_params.clone(), user_params.clone()])
            .into_iter()
            .collect();

    // Assert
    assert_eq!(domains.as_slice(), RedirectReconcileDomain::ALL.as_slice());
    assert_eq!(
        versions.as_slice(),
        RedirectOutcomeSlotVersion::ALL.as_slice()
    );
    assert_eq!(
        outcome_kinds.as_slice(),
        RedirectReconcileOutcomeKind::ALL.as_slice()
    );
    assert_eq!(
        error_kinds.as_slice(),
        RedirectReconcileErrorKind::ALL.as_slice()
    );
    for (idx, item) in RedirectReconcileDomain::ALL.iter().enumerate() {
        assert_eq!(usize::from(item.tag()), idx.saturating_add(1));
    }
    for (idx, item) in RedirectOutcomeSlotVersion::ALL.iter().enumerate() {
        assert_eq!(usize::from(item.tag()), idx.saturating_add(1));
    }
    for (idx, item) in RedirectReconcileOutcomeKind::ALL.iter().enumerate() {
        assert_eq!(usize::from(item.tag()), idx.saturating_add(1));
    }
    for (idx, item) in RedirectReconcileErrorKind::ALL.iter().enumerate() {
        assert_eq!(usize::from(item.tag()), idx.saturating_add(1));
    }
    assert_eq!(
        binding_ordered.as_slice(),
        expected_binding_variants.as_slice()
    );
    for pair in expected_binding_variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(project_low < project_high);
    assert_eq!(
        baseline_ordered,
        vec![
            baseline_absent,
            baseline_root_low_count_low,
            baseline_root_low_count_high,
            baseline_root_high_count_low,
        ]
    );
    assert!(baseline_absent < baseline_root_low_count_low);
    assert!(baseline_root_low_count_low < baseline_root_low_count_high);
    assert!(baseline_root_low_count_low < baseline_root_high_count_low);
    assert_eq!(params_ordered, vec![user_params, project_params]);
    Ok(())
} // closed_set_order_and_tags_are_strictly_ascending

/// Covers: XA-03@v3, SI-07@v3, IC-06@v3, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG
/// Contract: every closed identifier maps each variant to distinct canonical spellings and nonzero tags, round-trips via from_name/TryFrom<&str> and from_tag/TryFrom<u8>, and refuses unknown spellings, tag 0, and out-of-range tags with typed RedirectReconcileAdmissionError.
/// Arrange: ALL arrays across RedirectReconcileDomain, RedirectOutcomeSlotVersion, RedirectReconcileOutcomeKind, and RedirectReconcileErrorKind plus unknown names and tags 0_u8 and 99_u8.
/// Act: invoke name(), tag(), from_name(), TryFrom<&str>, from_tag(), and TryFrom<u8> across valid and invalid inputs.
/// Assert: every valid spelling and tag round-trips with unique values and every invalid input returns the exact domain-tagged RedirectReconcileAdmissionError with Error::source == None.
#[test]
fn identifiers_round_trip_and_refuse_invalid_names_and_tags() -> Result<(), String> {
    // Arrange
    let mut domain_names = BTreeSet::new();
    let mut outcome_names = BTreeSet::new();
    let mut error_names = BTreeSet::new();

    // Act
    let domain_checks: Vec<_> = RedirectReconcileDomain::ALL
        .into_iter()
        .map(|variant| {
            (
                variant,
                domain_names.insert(variant.name()),
                RedirectReconcileDomain::from_name(variant.name()),
                RedirectReconcileDomain::try_from(variant.name()),
                RedirectReconcileDomain::from_tag(variant.tag()),
                RedirectReconcileDomain::try_from(variant.tag()),
            )
        })
        .collect();
    let version_checks: Vec<_> = RedirectOutcomeSlotVersion::ALL
        .into_iter()
        .map(|variant| {
            (
                variant,
                RedirectOutcomeSlotVersion::from_name(variant.name()),
                RedirectOutcomeSlotVersion::try_from(variant.name()),
                RedirectOutcomeSlotVersion::from_tag(variant.tag()),
                RedirectOutcomeSlotVersion::try_from(variant.tag()),
            )
        })
        .collect();
    let outcome_checks: Vec<_> = RedirectReconcileOutcomeKind::ALL
        .into_iter()
        .map(|variant| {
            (
                variant,
                outcome_names.insert(variant.name()),
                RedirectReconcileOutcomeKind::from_name(variant.name()),
                RedirectReconcileOutcomeKind::try_from(variant.name()),
                RedirectReconcileOutcomeKind::from_tag(variant.tag()),
                RedirectReconcileOutcomeKind::try_from(variant.tag()),
            )
        })
        .collect();
    let error_checks: Vec<_> = RedirectReconcileErrorKind::ALL
        .into_iter()
        .map(|variant| {
            (
                variant,
                error_names.insert(variant.name()),
                RedirectReconcileErrorKind::from_name(variant.name()),
                RedirectReconcileErrorKind::try_from(variant.name()),
                RedirectReconcileErrorKind::from_tag(variant.tag()),
                RedirectReconcileErrorKind::try_from(variant.tag()),
            )
        })
        .collect();
    let bad_domain_name = RedirectReconcileDomain::from_name("unknown_domain");
    let bad_domain_tag = RedirectReconcileDomain::from_tag(0_u8);
    let bad_version_name = RedirectOutcomeSlotVersion::from_name("v2");
    let bad_version_tag = RedirectOutcomeSlotVersion::from_tag(2_u8);
    let bad_outcome_name = RedirectReconcileOutcomeKind::from_name("invalid_outcome");
    let bad_outcome_tag = RedirectReconcileOutcomeKind::from_tag(99_u8);
    let bad_error_name = RedirectReconcileErrorKind::from_name("invalid_error");
    let bad_error_tag = RedirectReconcileErrorKind::from_tag(0_u8);

    // Assert
    for (variant, unique, by_name, try_name, by_tag, try_tag) in domain_checks {
        assert!(unique);
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_tag, Ok(variant));
        assert_eq!(try_tag, Ok(variant));
    }
    for (variant, by_name, try_name, by_tag, try_tag) in version_checks {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_tag, Ok(variant));
        assert_eq!(try_tag, Ok(variant));
    }
    for (variant, unique, by_name, try_name, by_tag, try_tag) in outcome_checks {
        assert!(unique);
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_tag, Ok(variant));
        assert_eq!(try_tag, Ok(variant));
    }
    for (variant, unique, by_name, try_name, by_tag, try_tag) in error_checks {
        assert!(unique);
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_tag, Ok(variant));
        assert_eq!(try_tag, Ok(variant));
    }
    assert_eq!(
        bad_domain_name,
        Err(
            RedirectReconcileAdmissionError::UnrecognizedIdentifierName {
                domain: RedirectReconcileDomain::Domain,
                unrecognized_name: "unknown_domain".to_owned(),
            }
        )
    );
    assert_eq!(
        bad_domain_tag,
        Err(RedirectReconcileAdmissionError::OutOfRangeIdentifierTag {
            domain: RedirectReconcileDomain::Domain,
            tag: 0_u8,
        })
    );
    assert_eq!(
        bad_version_name,
        Err(
            RedirectReconcileAdmissionError::UnrecognizedIdentifierName {
                domain: RedirectReconcileDomain::OutcomeSlotVersion,
                unrecognized_name: "v2".to_owned(),
            }
        )
    );
    assert_eq!(
        bad_version_tag,
        Err(RedirectReconcileAdmissionError::OutOfRangeIdentifierTag {
            domain: RedirectReconcileDomain::OutcomeSlotVersion,
            tag: 2_u8,
        })
    );
    assert_eq!(
        bad_outcome_name,
        Err(
            RedirectReconcileAdmissionError::UnrecognizedIdentifierName {
                domain: RedirectReconcileDomain::OutcomeKind,
                unrecognized_name: "invalid_outcome".to_owned(),
            }
        )
    );
    assert_eq!(
        bad_outcome_tag,
        Err(RedirectReconcileAdmissionError::OutOfRangeIdentifierTag {
            domain: RedirectReconcileDomain::OutcomeKind,
            tag: 99_u8,
        })
    );
    assert_eq!(
        bad_error_name,
        Err(
            RedirectReconcileAdmissionError::UnrecognizedIdentifierName {
                domain: RedirectReconcileDomain::ErrorKind,
                unrecognized_name: "invalid_error".to_owned(),
            }
        )
    );
    assert_eq!(
        bad_error_tag,
        Err(RedirectReconcileAdmissionError::OutOfRangeIdentifierTag {
            domain: RedirectReconcileDomain::ErrorKind,
            tag: 0_u8,
        })
    );
    if let Err(err) = bad_domain_name {
        assert!(err.source().is_none());
        assert!(err.to_string().contains("unknown_domain"));
    }
    Ok(())
} // identifiers_round_trip_and_refuse_invalid_names_and_tags

/// Covers: XA-03@v3, SI-07@v3, IC-06@v3, BRANCH-SETTLED-OUTPUT-TRY-NEW-OUTCOME-ENVELOPE-REFUSED
/// Contract: RedirectSettledOutput::try_new rejects OutcomeRecord candidates with ObservedSettlement, slot count != 1, slot_index != 0, or custody_mode != PublicMultiUse ahead of byte parsing.
/// Arrange: four malformed IdempotencyOutcomeRecord values covering ObservedSettlement, 2 output slots, slot_index 1, and EncryptedMultiUse custody mode.
/// Act: invoke RedirectSettledOutput::try_new on each OutcomeRecord candidate.
/// Assert: each returns the exact RedirectSettledSlotDecodeError variant (UnexpectedOutcomeKind, UnexpectedSlotCount, UnexpectedSlotIndex, UnexpectedCustodyMode).
#[test]
fn settled_output_try_new_refuses_bad_outcome_record_envelopes() -> Result<(), String> {
    // Arrange
    let base_params = build_redirect_settled_output_constructor_params(
        RedirectSettledOutputConstructorParamsOverrides::default(),
    );
    let expected_forms = base_params.expected_forms;
    let ns = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: "stage.redirect.npm".to_owned(),
    })
    .map_err(|err| format!("{err}"))?;
    let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .map_err(|err| format!("{err}"))?;
    let fp = InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: KeyedDigest {
            bytes: [0x44_u8; KEYED_DIGEST_BYTE_LENGTH],
        },
    })
    .map_err(|err| format!("{err}"))?;
    let slot0_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let slot1_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 1,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let enc_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::EncryptedAtRest),
    });

    let observed_record = assemble_outcome_record(
        ns.clone(),
        stage_key,
        fp,
        SettlementOutcomePayload::ObservedSettlement(
            ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                observed_at_unix_millis: 1_700_000_002_000,
                observed_fact_bytes: Vec::new(),
            })
            .map_err(|err| format!("{err}"))?,
        ),
        Vec::new(),
    )?;
    let two_slot_record = assemble_outcome_record(
        ns.clone(),
        stage_key,
        fp,
        SettlementOutcomePayload::OutputProducts {
            slots: vec![
                SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                    slot_index: 0,
                    custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                    encoded_bytes: vec![0x01],
                })
                .map_err(|err| format!("{err}"))?,
                SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                    slot_index: 1,
                    custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                    encoded_bytes: vec![0x02],
                })
                .map_err(|err| format!("{err}"))?,
            ],
        },
        vec![slot0_decl, slot1_decl],
    )?;
    let wrong_index_record = assemble_outcome_record(
        ns.clone(),
        stage_key,
        fp,
        SettlementOutcomePayload::OutputProducts {
            slots: vec![
                SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                    slot_index: 1,
                    custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                    encoded_bytes: vec![0x01],
                })
                .map_err(|err| format!("{err}"))?,
            ],
        },
        vec![slot1_decl],
    )?;
    let wrong_custody_record = assemble_outcome_record(
        ns,
        stage_key,
        fp,
        SettlementOutcomePayload::OutputProducts {
            slots: vec![
                SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                    slot_index: 0,
                    custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
                    encoded_bytes: vec![0x01_u8; 32],
                })
                .map_err(|err| format!("{err}"))?,
            ],
        },
        vec![enc_decl],
    )?;

    // Act
    let err_kind = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::OutcomeRecord(Box::new(observed_record)),
    });
    let err_count = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::OutcomeRecord(Box::new(two_slot_record)),
    });
    let err_index = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::OutcomeRecord(Box::new(wrong_index_record)),
    });
    let err_custody = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms,
        candidate: RedirectSettledOutputCandidate::OutcomeRecord(Box::new(wrong_custody_record)),
    });

    // Assert
    assert_eq!(
        err_kind,
        Err(RedirectSettledSlotDecodeError::UnexpectedOutcomeKind {
            actual_kind: SettlementOutcomeKind::ObservedServiceSettlement,
        })
    );
    assert_eq!(
        err_count,
        Err(RedirectSettledSlotDecodeError::UnexpectedSlotCount { actual_count: 2 })
    );
    assert_eq!(
        err_index,
        Err(RedirectSettledSlotDecodeError::UnexpectedSlotIndex {
            actual_slot_index: 1,
        })
    );
    assert_eq!(
        err_custody,
        Err(RedirectSettledSlotDecodeError::UnexpectedCustodyMode {
            actual_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        })
    );
    Ok(())
} // settled_output_try_new_refuses_bad_outcome_record_envelopes
