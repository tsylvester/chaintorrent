//! Unit tests proving inner `at-rest-cipher-port` selection confinement and aggregate [`RedbInnerFamilySelections`] verification for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationConstructorParamsOverrides, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestCipherSuiteIdentifier, AtRestContextFormDescriptor,
    AtRestCustodyPurpose, AtRestPlaintextTargetKind, MAX_AT_REST_PLAINTEXT_BYTES,
    build_at_rest_cipher_declaration,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockRequestForm, build_clock_declaration,
};
use filesystem_port::declaration::{
    FilesystemDeclarationOverrides, FilesystemHolderScope, build_filesystem_declaration,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, RedbIdempotencyStoreSettingsOverrides,
    build_redb_idempotency_store_settings,
};

use super::interface::{
    REDB_INNER_AT_REST_CONTEXT_FORMS_COUNT, REDB_INNER_AT_REST_PURPOSES_COUNT,
    REDB_INNER_AT_REST_TARGET_KINDS_COUNT, RedbDeclarationError, RedbInnerAtRestCipherSelection,
    RedbInnerFamilyKind, RedbInnerFamilySelections,
};
use super::mock::{
    RedbInnerAtRestCipherSelectionConstructorParamsOverrides,
    build_redb_canonical_inner_at_rest_cipher_params, build_redb_inner_at_rest_cipher_selection,
    build_redb_inner_at_rest_cipher_selection_constructor_params, build_redb_inner_clock_selection,
    build_redb_inner_family_selections_params, build_redb_scoped_inner_selections_params,
    build_redb_static_inner_selections_params, build_verify_redb_inner_declarations_params,
};

/// Covers: XA-03@v2, CR-07@v3, BRANCH-INNER-AT-REST-CANONICAL-AND-VALID, BRANCH-INNER-AT-REST-TRY-NEW-MEMORY-ONLY-REFUSED, BRANCH-INNER-AT-REST-TRY-NEW-INVALID, BRANCH-INNER-AT-REST-VERIFY-VALID, BRANCH-INNER-AT-REST-VERIFY-REFUSED@v2
/// Contract: RedbInnerAtRestCipherSelection enforces exact Aes256Gcm lease/outcome confinement, unconditionally refuses all five memory-only plaintext targets, refuses missing/disallowed operations, purposes, contexts, targets, and wrong byte ceilings, verifies candidate AtRestCipherDeclarations, and emits secret-free warn events naming RedbInnerFamilyKind::AtRestCipher.name() with zero duration fields on verify refusals.
/// Arrange: canonical selection, all five memory-only target kinds, invalid try_new cases, canonical AtRestCipherDeclaration, deficient candidate declarations omitting a context, omitting a target, or capping plaintext below MAX_AT_REST_PLAINTEXT_BYTES, and an armed telemetry_capture::capture guard targeting "adapter_idempotency_store_redb::declaration".
/// Act: construct via from_canonical and try_new, inspect all accessors, and call verify_at_rest_cipher_declaration across valid and deficient candidates under capture.
/// Assert: canonical selection matches specification, every memory-only target returns MemoryOnlyAtRestTargetForbidden, every invalid try_new and verify case returns its exact expected error, canonical AtRestCipherDeclaration verifies cleanly, and each verify refusal emits a WARN event naming member_id="redb" and inner_family="at_rest_cipher_port" without duration_millis.
#[test]
fn inner_at_rest_cipher_selection_enforces_custody_confinement_and_verifies_declarations() {
    // Arrange
    let canonical = RedbInnerAtRestCipherSelection::from_canonical(
        build_redb_canonical_inner_at_rest_cipher_params(Default::default()),
    );
    let canonical_decl = build_at_rest_cipher_declaration(Default::default());

    let memory_only_targets = [
        AtRestPlaintextTargetKind::DecryptedCredential,
        AtRestPlaintextTargetKind::ReissueWitness,
        AtRestPlaintextTargetKind::EncapsulatedKey,
        AtRestPlaintextTargetKind::PieceGroupKey,
        AtRestPlaintextTargetKind::WrapCoins,
    ];

    let mut missing_op = canonical.required_operations().clone();
    missing_op.remove(&AtRestCipherOperation::Erase);
    let mut disallowed_purpose = canonical.required_purposes().clone();
    disallowed_purpose.insert(AtRestCustodyPurpose::HolderKeyring);
    let mut missing_purpose = canonical.required_purposes().clone();
    missing_purpose.remove(&AtRestCustodyPurpose::SettledOutcomeSlot);
    let mut disallowed_ctx = canonical.required_context_forms().clone();
    disallowed_ctx.insert(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm);
    let mut missing_ctx = canonical.required_context_forms().clone();
    missing_ctx.remove(&AtRestContextFormDescriptor::SettledOutcomeSingleUsePq);
    let mut disallowed_target = canonical.required_plaintext_target_kinds().clone();
    disallowed_target.insert(AtRestPlaintextTargetKind::SignedIntent);
    let mut missing_target = canonical.required_plaintext_target_kinds().clone();
    missing_target.remove(&AtRestPlaintextTargetKind::IssuanceSecret);

    let try_new_cases = vec![
        (
            "BRANCH-INNER-AT-REST-TRY-NEW-INVALID:missing_operation",
            build_redb_inner_at_rest_cipher_selection_constructor_params(
                RedbInnerAtRestCipherSelectionConstructorParamsOverrides {
                    required_operations: Some(missing_op),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::MissingInnerAtRestOperation {
                missing_operation: AtRestCipherOperation::Erase,
            },
        ),
        (
            "BRANCH-INNER-AT-REST-TRY-NEW-INVALID:disallowed_purpose",
            build_redb_inner_at_rest_cipher_selection_constructor_params(
                RedbInnerAtRestCipherSelectionConstructorParamsOverrides {
                    required_purposes: Some(disallowed_purpose),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::DisallowedInnerAtRestPurpose {
                disallowed_purpose: AtRestCustodyPurpose::HolderKeyring,
            },
        ),
        (
            "BRANCH-INNER-AT-REST-TRY-NEW-INVALID:missing_purpose",
            build_redb_inner_at_rest_cipher_selection_constructor_params(
                RedbInnerAtRestCipherSelectionConstructorParamsOverrides {
                    required_purposes: Some(missing_purpose),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::MissingInnerAtRestPurpose {
                missing_purpose: AtRestCustodyPurpose::SettledOutcomeSlot,
            },
        ),
        (
            "BRANCH-INNER-AT-REST-TRY-NEW-INVALID:disallowed_context_form",
            build_redb_inner_at_rest_cipher_selection_constructor_params(
                RedbInnerAtRestCipherSelectionConstructorParamsOverrides {
                    required_context_forms: Some(disallowed_ctx),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::DisallowedInnerAtRestContextForm {
                disallowed_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            },
        ),
        (
            "BRANCH-INNER-AT-REST-TRY-NEW-INVALID:missing_context_form",
            build_redb_inner_at_rest_cipher_selection_constructor_params(
                RedbInnerAtRestCipherSelectionConstructorParamsOverrides {
                    required_context_forms: Some(missing_ctx.clone()),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::MissingInnerAtRestContextForm {
                missing_form: AtRestContextFormDescriptor::SettledOutcomeSingleUsePq,
            },
        ),
        (
            "BRANCH-INNER-AT-REST-TRY-NEW-INVALID:disallowed_plaintext_target",
            build_redb_inner_at_rest_cipher_selection_constructor_params(
                RedbInnerAtRestCipherSelectionConstructorParamsOverrides {
                    required_plaintext_target_kinds: Some(disallowed_target),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::DisallowedInnerAtRestTargetKind {
                disallowed_target: AtRestPlaintextTargetKind::SignedIntent,
            },
        ),
        (
            "BRANCH-INNER-AT-REST-TRY-NEW-INVALID:missing_plaintext_target",
            build_redb_inner_at_rest_cipher_selection_constructor_params(
                RedbInnerAtRestCipherSelectionConstructorParamsOverrides {
                    required_plaintext_target_kinds: Some(missing_target.clone()),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::MissingInnerAtRestTargetKind {
                missing_target: AtRestPlaintextTargetKind::IssuanceSecret,
            },
        ),
        (
            "BRANCH-INNER-AT-REST-TRY-NEW-INVALID:plaintext_ceiling_insufficient",
            build_redb_inner_at_rest_cipher_selection_constructor_params(
                RedbInnerAtRestCipherSelectionConstructorParamsOverrides {
                    max_required_plaintext_bytes: Some(1_024),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::InnerAtRestPlaintextCeilingInsufficient {
                required_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
                supported_bytes: 1_024,
            },
        ),
    ];

    let decl_missing_ctx =
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_context_forms: Some(missing_ctx),
            ..Default::default()
        });
    let decl_missing_target =
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_plaintext_target_kinds: Some(missing_target),
            ..Default::default()
        });
    let decl_low_ceiling =
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            max_plaintext_bytes: Some(MAX_AT_REST_PLAINTEXT_BYTES.saturating_sub(1)),
            ..Default::default()
        });

    // Act
    let admitted = RedbInnerAtRestCipherSelection::try_new(
        build_redb_inner_at_rest_cipher_selection_constructor_params(Default::default()),
    );
    let verified_canonical = canonical.verify_at_rest_cipher_declaration(&canonical_decl);
    let guard = arm(ArmCaptureParams {
        targets: vec!["adapter_idempotency_store_redb::declaration".to_owned()],
        max_records: 8,
    });
    let verify_missing_ctx = canonical.verify_at_rest_cipher_declaration(&decl_missing_ctx);
    let verify_missing_target = canonical.verify_at_rest_cipher_declaration(&decl_missing_target);
    let verify_low_ceiling = canonical.verify_at_rest_cipher_declaration(&decl_low_ceiling);
    let captured = guard.finish();

    // Assert
    assert_eq!(admitted, Ok(canonical.clone()));
    assert_eq!(canonical.identifier(), AtRestCipherIdentifier::Aes256Gcm);
    assert_eq!(
        canonical.required_suite(),
        AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag
    );
    assert_eq!(
        canonical.required_operations(),
        &BTreeSet::from(AtRestCipherOperation::ALL)
    );
    assert_eq!(
        canonical.required_purposes().len(),
        REDB_INNER_AT_REST_PURPOSES_COUNT
    );
    assert_eq!(
        canonical.required_context_forms().len(),
        REDB_INNER_AT_REST_CONTEXT_FORMS_COUNT
    );
    assert_eq!(
        canonical.required_plaintext_target_kinds().len(),
        REDB_INNER_AT_REST_TARGET_KINDS_COUNT
    );
    assert_eq!(
        canonical.max_required_plaintext_bytes(),
        MAX_AT_REST_PLAINTEXT_BYTES
    );
    assert_eq!(verified_canonical, Ok(()));
    assert_eq!(
        verify_missing_ctx,
        Err(RedbDeclarationError::MissingInnerAtRestContextForm {
            missing_form: AtRestContextFormDescriptor::SettledOutcomeSingleUsePq,
        })
    );
    assert_eq!(
        verify_missing_target,
        Err(RedbDeclarationError::MissingInnerAtRestTargetKind {
            missing_target: AtRestPlaintextTargetKind::IssuanceSecret,
        })
    );
    assert_eq!(
        verify_low_ceiling,
        Err(
            RedbDeclarationError::InnerAtRestPlaintextCeilingInsufficient {
                required_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
                supported_bytes: MAX_AT_REST_PLAINTEXT_BYTES.saturating_sub(1),
            }
        )
    );
    assert_eq!(captured.events.len(), 3);
    for event in &captured.events {
        assert_eq!(event.level, tracing::Level::WARN);
        assert_eq!(
            event.field("member_id"),
            Some(IdempotencyStoreIdentifier::Redb.name())
        );
        assert_eq!(
            event.field("inner_family"),
            Some(RedbInnerFamilyKind::AtRestCipher.name())
        );
        assert!(event.field("duration_millis").is_none());
    }

    for mem_only in memory_only_targets {
        // Arrange
        let mut with_mem_only = canonical.required_plaintext_target_kinds().clone();
        with_mem_only.insert(mem_only);
        let params = build_redb_inner_at_rest_cipher_selection_constructor_params(
            RedbInnerAtRestCipherSelectionConstructorParamsOverrides {
                required_plaintext_target_kinds: Some(with_mem_only),
                ..Default::default()
            },
        );

        // Act
        let res = RedbInnerAtRestCipherSelection::try_new(params);

        // Assert
        assert_eq!(
            res,
            Err(RedbDeclarationError::MemoryOnlyAtRestTargetForbidden {
                target_kind: mem_only,
            }),
            "BRANCH-INNER-AT-REST-TRY-NEW-MEMORY-ONLY-REFUSED:{mem_only:?}"
        );
    }

    for (case_name, params, expected_error) in try_new_cases {
        // Act
        let res = RedbInnerAtRestCipherSelection::try_new(params);

        // Assert
        assert_eq!(res, Err(expected_error), "{case_name}");
    }
} // inner_at_rest_cipher_selection_enforces_custody_confinement_and_verifies_declarations

/// Covers: XA-03@v2, CR-07@v3, BRANCH-INNER-SELECTIONS-CONSTRUCT-AND-ACCESS, BRANCH-INNER-SELECTIONS-VERIFY-ALL-VALID, BRANCH-INNER-SELECTIONS-VERIFY-REFUSED
/// Contract: RedbInnerFamilySelections constructs from static ceiling, from settings, or from selections, declares all three RedbInnerFamilyKind variants, verifies compatible inner declarations, and fails closed at the earliest failing family in RedbInnerFamilyKind::ALL order.
/// Arrange: static and holder-scoped selections, compatible upstream declarations, and deficient clock, filesystem, and at-rest-cipher candidate declarations.
/// Act: call from_static_ceiling, from_settings, from_selections, declared_inner_families, and verify_inner_declarations across all-valid and single-failing/multi-failing combinations.
/// Assert: accessors and declared_inner_families match, all-valid verification returns Ok(()), and failures short-circuit in Clock -> Filesystem -> AtRestCipher order.
#[test]
fn aggregate_inner_family_selections_construct_and_verify_in_canonical_order() {
    // Arrange
    let settings = build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
        call_deadline_millis: Some(9_000),
        ..Default::default()
    });
    let static_sel = RedbInnerFamilySelections::from_static_ceiling(
        build_redb_static_inner_selections_params(Default::default()),
    );
    let scoped_sel = RedbInnerFamilySelections::from_settings(
        build_redb_scoped_inner_selections_params(&settings, Default::default()),
    );
    let assembled = RedbInnerFamilySelections::from_selections(
        build_redb_inner_family_selections_params(Default::default()),
    );

    let good_clock = static_sel
        .clock()
        .expected_clock_declaration()
        .expect("expected clock declaration is valid");
    let bad_clock = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
        ..Default::default()
    });

    let good_fs = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
        admitted_path_forms: Some(static_sel.filesystem().required_path_forms().clone()),
        ..Default::default()
    });
    let bad_fs = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
        admitted_path_forms: Some(static_sel.filesystem().required_path_forms().clone()),
        max_supported_deadline_millis: Some(1_000),
        ..Default::default()
    });

    let good_cipher = build_at_rest_cipher_declaration(Default::default());
    let bad_cipher =
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_context_forms: Some(
                static_sel.at_rest_cipher().required_context_forms().clone(),
            ),
            max_plaintext_bytes: Some(1_024),
            ..Default::default()
        });

    // Act
    let families = static_sel.declared_inner_families();
    let all_valid =
        static_sel.verify_inner_declarations(build_verify_redb_inner_declarations_params(
            &good_clock,
            &good_fs,
            &good_cipher,
            Default::default(),
        ));
    let clock_first_failure =
        static_sel.verify_inner_declarations(build_verify_redb_inner_declarations_params(
            &bad_clock,
            &bad_fs,
            &bad_cipher,
            Default::default(),
        ));
    let fs_second_failure =
        static_sel.verify_inner_declarations(build_verify_redb_inner_declarations_params(
            &good_clock,
            &bad_fs,
            &bad_cipher,
            Default::default(),
        ));
    let cipher_third_failure =
        static_sel.verify_inner_declarations(build_verify_redb_inner_declarations_params(
            &good_clock,
            &good_fs,
            &bad_cipher,
            Default::default(),
        ));

    // Assert
    assert_eq!(static_sel, assembled);
    assert_eq!(
        scoped_sel.filesystem().call_deadline_ceiling_millis(),
        9_000
    );
    assert_eq!(
        scoped_sel.clock(),
        &build_redb_inner_clock_selection(Default::default())
    );
    assert_eq!(
        scoped_sel.at_rest_cipher(),
        &build_redb_inner_at_rest_cipher_selection(Default::default())
    );
    assert_eq!(families, BTreeSet::from(RedbInnerFamilyKind::ALL));
    assert_eq!(all_valid, Ok(()));
    assert_eq!(
        clock_first_failure,
        Err(RedbDeclarationError::InvalidInnerClockAuthorityScope {
            expected_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
            actual_scope: ClockAuthorityScope::WallClockReadOnly,
        })
    );
    assert_eq!(
        fs_second_failure,
        Err(RedbDeclarationError::InnerFilesystemDeadlineInsufficient {
            required_millis: MAX_CALL_DEADLINE_MILLIS,
            supported_millis: 1_000,
        })
    );
    assert_eq!(
        cipher_third_failure,
        Err(
            RedbDeclarationError::InnerAtRestPlaintextCeilingInsufficient {
                required_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
                supported_bytes: 1_024,
            }
        )
    );
} // aggregate_inner_family_selections_construct_and_verify_in_canonical_order
