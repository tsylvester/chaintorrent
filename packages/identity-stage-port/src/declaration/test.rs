//! Unit tests for closed-set canonical ordering, canonical spellings, boundary text admission, operation/role/signing/recovery policy projections, and static finality/side-effect declarations in [`super`].

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentFormDescriptor};

use super::interface::{
    CompensableRefusalProfile, IdentityCustodyCapability, IdentityDevicePermission,
    IdentityDeviceRole, IdentityLocalPurgeTarget, IdentityRecoveryMode, IdentitySigningOrigin,
    IdentityStageCrashRepetitionBehavior, IdentityStageCrossSlotRelation,
    IdentityStageDeclarationDomain, IdentityStageDeclarationError, IdentityStageDeclarationSetKind,
    IdentityStageFinalityDeclaration, IdentityStageFinalityMode, IdentityStageIdentifier,
    IdentityStageInnerFamilySelection, IdentityStageInputSlot, IdentityStageOperationKind,
    IdentityStageOutputField, IdentityStageOutputFormDescriptor,
    IdentityStageSideEffectDeclaration, IdentitySubmissionMode, Q17gPairingChannelMode,
};
use super::mock::{
    IdentityStageIrreversibleEffectDeclarationOverrides,
    build_identity_stage_irreversible_effect_declaration,
};

struct ClosedSetAudit {
    domain: IdentityStageDeclarationDomain,
    all_len: usize,
    adjacent_ascending: bool,
    btreeset_matches_all: bool,
    all_names_valid_snake_case: bool,
    distinct_name_count: usize,
    all_try_from_name_round_trip: bool,
    all_try_from_trait_round_trip: bool,
    unknown_name_err: Option<IdentityStageDeclarationError>,
    unknown_trait_err: Option<IdentityStageDeclarationError>,
}

fn evaluate_closed_set_contract<T>(
    all: &[T],
    domain: IdentityStageDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> Result<T, IdentityStageDeclarationError>,
    unknown: &'static str,
) -> ClosedSetAudit
where
    T: Copy + Ord + TryFrom<&'static str, Error = IdentityStageDeclarationError>,
{
    let adjacent_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    let collected: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    let btreeset_matches_all = collected.as_slice() == all;
    let mut distinct_names = BTreeSet::new();
    let mut all_names_valid_snake_case = true;
    let mut all_try_from_name_round_trip = true;
    let mut all_try_from_trait_round_trip = true;
    for &variant in all {
        let spelling = name_fn(variant);
        if spelling.is_empty()
            || !spelling
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            all_names_valid_snake_case = false;
        }
        distinct_names.insert(spelling);
        if try_from_name_fn(spelling) != Ok(variant) {
            all_try_from_name_round_trip = false;
        }
        if T::try_from(spelling) != Ok(variant) {
            all_try_from_trait_round_trip = false;
        }
    }
    ClosedSetAudit {
        domain,
        all_len: all.len(),
        adjacent_ascending,
        btreeset_matches_all,
        all_names_valid_snake_case,
        distinct_name_count: distinct_names.len(),
        all_try_from_name_round_trip,
        all_try_from_trait_round_trip,
        unknown_name_err: try_from_name_fn(unknown).err(),
        unknown_trait_err: T::try_from(unknown).err(),
    }
}

macro_rules! audit_closed_set {
    ($ty:ty, $domain:ident, $unknown:expr) => {
        evaluate_closed_set_contract(
            &<$ty>::ALL,
            IdentityStageDeclarationDomain::$domain,
            <$ty>::name,
            <$ty>::try_from_name,
            $unknown,
        )
    };
}

/// Covers: IW-01, IW-02, IW-03, IW-05, IW-07, EC-04, LC-13, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: every parameterless closed identifier and policy enum exposes ALL in strictly ascending Ord order matching BTreeSet iteration, total lowercase snake-case spellings, round-tripping try_from_name/TryFrom<&str>, and typed UnknownIdentifierName refusal on unrecognized spellings; parameterized finality and side-effect enums order across every declared variant and single differing field.
/// Arrange: all 20 closed identifier and policy enums, unknown boundary spelling, and complete variant plus single-field pairs for IdentityStageFinalityDeclaration and IdentityStageSideEffectDeclaration.
/// Act: evaluate ALL ordering, spellings, known admission, and unknown refusal across all 20 closed sets, and compare finality and side-effect variant and single-field pairs.
/// Assert: every closed set passes strictly ascending Ord, canonical snake-case spelling ("account_lifecycle" on AccountLifecycle), exact admission/refusal, and exact variant and single-field Ord ordering.
#[test]
fn closed_identifier_and_policy_sets_enforce_canonical_order_spellings_and_admission() {
    // Arrange
    let unknown = "not_a_valid_identity_stage_spelling";
    let finality_variants = [
        IdentityStageFinalityDeclaration::Compensable(
            CompensableRefusalProfile::NoPostAdmissionRefusal,
        ),
        IdentityStageFinalityDeclaration::Terminal {
            can_refuse_after_admission: false,
        },
        IdentityStageFinalityDeclaration::Resumable {
            can_refuse_after_admission: false,
        },
    ];
    let finality_field_pair = (
        IdentityStageFinalityDeclaration::Terminal {
            can_refuse_after_admission: false,
        },
        IdentityStageFinalityDeclaration::Terminal {
            can_refuse_after_admission: true,
        },
    );
    let side_effect_variants = [
        IdentityStageSideEffectDeclaration::NonIrreversible {
            can_refuse_after_admission: false,
        },
        IdentityStageSideEffectDeclaration::Irreversible(
            build_identity_stage_irreversible_effect_declaration(
                IdentityStageIrreversibleEffectDeclarationOverrides::default(),
            ),
        ),
    ];
    let side_effect_field_pair = (
        IdentityStageSideEffectDeclaration::NonIrreversible {
            can_refuse_after_admission: false,
        },
        IdentityStageSideEffectDeclaration::NonIrreversible {
            can_refuse_after_admission: true,
        },
    );

    // Act
    let audits = [
        audit_closed_set!(IdentityStageDeclarationDomain, Domain, unknown),
        audit_closed_set!(IdentityStageDeclarationSetKind, DeclarationSetKind, unknown),
        audit_closed_set!(IdentityStageIdentifier, MemberIdentifier, unknown),
        audit_closed_set!(IdentityStageOperationKind, OperationKind, unknown),
        audit_closed_set!(IdentityStageInputSlot, InputSlot, unknown),
        audit_closed_set!(IdentityStageOutputField, OutputField, unknown),
        audit_closed_set!(IdentityStageOutputFormDescriptor, OutputForm, unknown),
        audit_closed_set!(IdentityStageFinalityMode, FinalityMode, unknown),
        audit_closed_set!(
            CompensableRefusalProfile,
            CompensableRefusalProfile,
            unknown
        ),
        audit_closed_set!(
            IdentityStageCrashRepetitionBehavior,
            CrashRepetitionBehavior,
            unknown
        ),
        audit_closed_set!(
            IdentityStageInnerFamilySelection,
            InnerFamilySelection,
            unknown
        ),
        audit_closed_set!(IdentityStageCrossSlotRelation, CrossSlotRelation, unknown),
        audit_closed_set!(IdentityCustodyCapability, CustodyCapability, unknown),
        audit_closed_set!(IdentityDeviceRole, DeviceRole, unknown),
        audit_closed_set!(IdentityDevicePermission, DevicePermission, unknown),
        audit_closed_set!(IdentitySigningOrigin, SigningOrigin, unknown),
        audit_closed_set!(IdentitySubmissionMode, SubmissionMode, unknown),
        audit_closed_set!(Q17gPairingChannelMode, Q17gPairingChannelMode, unknown),
        audit_closed_set!(IdentityRecoveryMode, RecoveryMode, unknown),
        audit_closed_set!(IdentityLocalPurgeTarget, LocalPurgeTarget, unknown),
    ];
    let account_lifecycle_name = IdentityStageIdentifier::AccountLifecycle.name();
    let finality_ascending = finality_variants.windows(2).all(|pair| pair[0] < pair[1]);
    let finality_field_ordered = finality_field_pair.0 < finality_field_pair.1;
    let side_effect_ascending = side_effect_variants
        .windows(2)
        .all(|pair| pair[0] < pair[1]);
    let side_effect_field_ordered = side_effect_field_pair.0 < side_effect_field_pair.1;

    // Assert
    assert_eq!(audits.len(), IdentityStageDeclarationDomain::ALL.len());
    for audit in audits {
        let expected_err = Some(IdentityStageDeclarationError::UnknownIdentifierName {
            domain: audit.domain,
            unrecognized_name: unknown.to_owned(),
        });
        assert!(audit.all_len > 0);
        assert!(audit.adjacent_ascending);
        assert!(audit.btreeset_matches_all);
        assert!(audit.all_names_valid_snake_case);
        assert_eq!(audit.distinct_name_count, audit.all_len);
        assert!(audit.all_try_from_name_round_trip);
        assert!(audit.all_try_from_trait_round_trip);
        assert_eq!(audit.unknown_name_err, expected_err);
        assert_eq!(audit.unknown_trait_err, expected_err);
    }
    assert_eq!(account_lifecycle_name, "account_lifecycle");
    assert!(finality_ascending);
    assert!(finality_field_ordered);
    assert!(side_effect_ascending);
    assert!(side_effect_field_ordered);
} // closed_identifier_and_policy_sets_enforce_canonical_order_spellings_and_admission

/// Covers: IW-01, IW-03, IW-05, IW-06, EC-04, LC-13, X33, BRANCH-OPERATION-INTENT-ACTION-PRESENT, BRANCH-OPERATION-INTENT-ACTION-NONE, BRANCH-OPERATION-ROOT-AUTHORITY, BRANCH-OUTPUT-FORM-OPERATION-BIJECTION
/// Contract: IdentityStageOperationKind maps on-chain operations to unique IntentActionKind values and local/custody operations to None, projects root-authority requirements accurately, and bijects one-to-one with IdentityStageOutputFormDescriptor.
/// Arrange: all 11 closed IdentityStageOperationKind variants and all 11 closed IdentityStageOutputFormDescriptor variants.
/// Act: evaluate expected_intent_action, requires_root_authority, from_operation_kind, and operation_kind across all variants.
/// Assert: exact IntentActionKind mappings (7 Some, 4 None), exact root-authority flags (9 true, 2 false), and exact round-trip bijection across all 11 pairs.
#[test]
fn operation_kind_projections_and_output_form_bijection_match_contract() {
    // Arrange
    let expected = [
        (
            IdentityStageOperationKind::BindIdentity,
            Some(IntentActionKind::BindHandshakeKey),
            true,
            IdentityStageOutputFormDescriptor::BoundIdentity,
        ),
        (
            IdentityStageOperationKind::RegisterEnvelopeKeys,
            Some(IntentActionKind::RegisterEnvelopeKeys),
            true,
            IdentityStageOutputFormDescriptor::RegisteredEnvelopeKeys,
        ),
        (
            IdentityStageOperationKind::RotatePqKeyCommitment,
            Some(IntentActionKind::RotatePqKeyCommitment),
            true,
            IdentityStageOutputFormDescriptor::RotatedPqKeyCommitment,
        ),
        (
            IdentityStageOperationKind::CoordinateQ17gPairing,
            None,
            true,
            IdentityStageOutputFormDescriptor::PairedReaderEnvelopeSync,
        ),
        (
            IdentityStageOperationKind::AdmitDevice,
            Some(IntentActionKind::AdmitDevice),
            true,
            IdentityStageOutputFormDescriptor::AdmittedDevice,
        ),
        (
            IdentityStageOperationKind::RescopeDevice,
            Some(IntentActionKind::RescopeDevice),
            true,
            IdentityStageOutputFormDescriptor::RescopedDevice,
        ),
        (
            IdentityStageOperationKind::RevokeDevice,
            Some(IntentActionKind::RevokeDevice),
            true,
            IdentityStageOutputFormDescriptor::RevokedDevice,
        ),
        (
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
            None,
            false,
            IdentityStageOutputFormDescriptor::PurgedRevokedDevice,
        ),
        (
            IdentityStageOperationKind::UpgradeCustodyInPlace,
            None,
            true,
            IdentityStageOutputFormDescriptor::UpgradedCustody,
        ),
        (
            IdentityStageOperationKind::RecoverIdentity,
            None,
            false,
            IdentityStageOutputFormDescriptor::RecoveredIdentity,
        ),
        (
            IdentityStageOperationKind::RotateAuthority,
            Some(IntentActionKind::TransferAuthority),
            true,
            IdentityStageOutputFormDescriptor::RotatedAuthority,
        ),
    ];

    // Act
    let evaluated: Vec<_> = expected
        .into_iter()
        .map(|(op, action, requires_root, out_form)| {
            (
                op,
                action,
                requires_root,
                out_form,
                op.expected_intent_action(),
                op.requires_root_authority(),
                IdentityStageOutputFormDescriptor::from_operation_kind(op),
                out_form.operation_kind(),
            )
        })
        .collect();

    // Assert
    assert_eq!(evaluated.len(), IdentityStageOperationKind::ALL.len());
    for (op, action, requires_root, out_form, got_action, got_root, got_out, got_op) in evaluated {
        assert_eq!(got_action, action);
        assert_eq!(got_root, requires_root);
        assert_eq!(got_out, out_form);
        assert_eq!(got_op, op);
    }
} // operation_kind_projections_and_output_form_bijection_match_contract

/// Covers: IW-05, LC-13, BRANCH-DEVICE-ROLE-ROOT-PRIVILEGES, BRANCH-DEVICE-ROLE-READER-RESTRICTIONS, BRANCH-DEVICE-ROLE-READER-NON-CONTROL-PERMISSION
/// Contract: IdentityDeviceRole::Root permits holder_seed custody, control-branch mutations, and all permissions; IdentityDeviceRole::Reader forbids holder_seed custody, control-branch mutations, and ControlBranch permission while admitting all four non-control permissions.
/// Arrange: both IdentityDeviceRole variants and all 5 IdentityDevicePermission variants.
/// Act: evaluate permits_holder_seed_custody, permits_control_branch_mutation, and is_admitted_for_role across every pair.
/// Assert: Root returns true for every check; Reader returns false for holder_seed, control-branch mutation, and ControlBranch, and true for OperationalIntent, EnvelopeKeyRegistration, GrantAndDelivery, and ReadAuthorizationAssertion.
#[test]
fn device_role_and_permission_policies_confine_control_branch_and_seed_to_root() {
    // Arrange
    let root = IdentityDeviceRole::Root;
    let reader = IdentityDeviceRole::Reader;

    // Act
    let root_seed = root.permits_holder_seed_custody();
    let root_control = root.permits_control_branch_mutation();
    let reader_seed = reader.permits_holder_seed_custody();
    let reader_control = reader.permits_control_branch_mutation();
    let permission_results: Vec<_> = IdentityDevicePermission::ALL
        .into_iter()
        .map(|permission| {
            (
                permission,
                permission.is_admitted_for_role(root),
                permission.is_admitted_for_role(reader),
            )
        })
        .collect();

    // Assert
    assert!(root_seed);
    assert!(root_control);
    assert!(!reader_seed);
    assert!(!reader_control);
    for (permission, root_admitted, reader_admitted) in permission_results {
        assert!(root_admitted);
        let expected_reader = match permission {
            IdentityDevicePermission::ControlBranch => false,
            IdentityDevicePermission::OperationalIntent
            | IdentityDevicePermission::EnvelopeKeyRegistration
            | IdentityDevicePermission::GrantAndDelivery
            | IdentityDevicePermission::ReadAuthorizationAssertion => true,
        };
        assert_eq!(reader_admitted, expected_reader);
    }
} // device_role_and_permission_policies_confine_control_branch_and_seed_to_root

/// Covers: IW-01, IW-07, BRANCH-SIGNING-ORIGIN-LOCAL-CUSTODY, BRANCH-SIGNING-ORIGIN-EIP1193-WALLET, BRANCH-SIGNING-ORIGIN-WALLETCONNECT
/// Contract: LocalCustodyKey is non-external and admits both intent forms and envelope-key custody; ExternalWalletEip1193 is external, refuses envelope-key custody, admits EvmEip712, and refuses PqNativeMlDsa87; ExternalWalletWalletConnect is external, refuses envelope-key custody, and admits both intent forms.
/// Arrange: all 3 IdentitySigningOrigin variants and both SignedIntentFormDescriptor variants.
/// Act: evaluate is_external_wallet, admits_envelope_key_custody, and admits_signed_intent_form across all pairs.
/// Assert: exact truth table matching IW-01 and IW-07.
#[test]
fn signing_origin_policies_isolate_external_wallets_and_eip1193_from_pq_and_envelope_custody() {
    // Arrange
    let local = IdentitySigningOrigin::LocalCustodyKey;
    let eip1193 = IdentitySigningOrigin::ExternalWalletEip1193;
    let wallet_connect = IdentitySigningOrigin::ExternalWalletWalletConnect;

    // Act
    let local_tuple = (
        local.is_external_wallet(),
        local.admits_envelope_key_custody(),
        local.admits_signed_intent_form(SignedIntentFormDescriptor::EvmEip712),
        local.admits_signed_intent_form(SignedIntentFormDescriptor::PqNativeMlDsa87),
    );
    let eip1193_tuple = (
        eip1193.is_external_wallet(),
        eip1193.admits_envelope_key_custody(),
        eip1193.admits_signed_intent_form(SignedIntentFormDescriptor::EvmEip712),
        eip1193.admits_signed_intent_form(SignedIntentFormDescriptor::PqNativeMlDsa87),
    );
    let wc_tuple = (
        wallet_connect.is_external_wallet(),
        wallet_connect.admits_envelope_key_custody(),
        wallet_connect.admits_signed_intent_form(SignedIntentFormDescriptor::EvmEip712),
        wallet_connect.admits_signed_intent_form(SignedIntentFormDescriptor::PqNativeMlDsa87),
    );

    // Assert
    assert_eq!(local_tuple, (false, true, true, true));
    assert_eq!(eip1193_tuple, (true, false, true, false));
    assert_eq!(wc_tuple, (true, false, true, true));
} // signing_origin_policies_isolate_external_wallets_and_eip1193_from_pq_and_envelope_custody

/// Covers: IW-05, BRANCH-RECOVERY-MODE-ROOT-REQUIRED, BRANCH-RECOVERY-MODE-CHAIN-ENVELOPE-ANY-ROLE
/// Contract: PreservePrincipalFromRootSeed and ExplicitBindingRotation require a Root device; ChainHistoryEnvelopeRecovery allows any device role.
/// Arrange: all 3 IdentityRecoveryMode variants.
/// Act: evaluate requires_root_device_role on each variant.
/// Assert: true on PreservePrincipalFromRootSeed and ExplicitBindingRotation, false on ChainHistoryEnvelopeRecovery.
#[test]
fn recovery_mode_root_role_requirement_separates_root_seed_from_chain_history() {
    // Arrange
    let preserve = IdentityRecoveryMode::PreservePrincipalFromRootSeed;
    let rotate = IdentityRecoveryMode::ExplicitBindingRotation;
    let chain_history = IdentityRecoveryMode::ChainHistoryEnvelopeRecovery;

    // Act
    let preserve_root = preserve.requires_root_device_role();
    let rotate_root = rotate.requires_root_device_role();
    let chain_history_root = chain_history.requires_root_device_role();

    // Assert
    assert!(preserve_root);
    assert!(rotate_root);
    assert!(!chain_history_root);
} // recovery_mode_root_role_requirement_separates_root_seed_from_chain_history

/// Covers: IW-02, IW-06, LC-13, BRANCH-FINALITY-COMPENSABLE, BRANCH-FINALITY-TERMINAL-AND-RESUMABLE, BRANCH-SIDE-EFFECT-DECLARATION-PROJECTIONS
/// Contract: IdentityStageFinalityDeclaration and IdentityStageSideEffectDeclaration project finality mode, post-admission and post-own-effect refusal flags, finalizer/compensation requirement, and crash repetition accurately across every variant.
/// Arrange: all three Compensable profiles, both Terminal/Resumable flag settings, and NonIrreversible/Irreversible side-effect declarations.
/// Act: invoke finality_mode, can_refuse_after_admission, can_refuse_after_own_effect, requires_finalizer_and_compensation, performs_irreversible_effect, finality_declaration, and crash_repetition.
/// Assert: exact projections for every combination with post-own-effect refusal true solely on Compensable(RefusesAfterOwnEffect).
#[test]
fn finality_and_side_effect_declarations_project_exact_postures() {
    // Arrange
    let comp_none = IdentityStageFinalityDeclaration::Compensable(
        CompensableRefusalProfile::NoPostAdmissionRefusal,
    );
    let comp_before = IdentityStageFinalityDeclaration::Compensable(
        CompensableRefusalProfile::RefusesBeforeOwnEffectOnly,
    );
    let comp_after = IdentityStageFinalityDeclaration::Compensable(
        CompensableRefusalProfile::RefusesAfterOwnEffect,
    );
    let term_false = IdentityStageFinalityDeclaration::Terminal {
        can_refuse_after_admission: false,
    };
    let term_true = IdentityStageFinalityDeclaration::Terminal {
        can_refuse_after_admission: true,
    };
    let res_false = IdentityStageFinalityDeclaration::Resumable {
        can_refuse_after_admission: false,
    };
    let res_true = IdentityStageFinalityDeclaration::Resumable {
        can_refuse_after_admission: true,
    };
    let non_irr_true = IdentityStageSideEffectDeclaration::NonIrreversible {
        can_refuse_after_admission: true,
    };
    let non_irr_false = IdentityStageSideEffectDeclaration::NonIrreversible {
        can_refuse_after_admission: false,
    };
    let irr_decl = build_identity_stage_irreversible_effect_declaration(
        IdentityStageIrreversibleEffectDeclarationOverrides {
            finality: Some(comp_after),
            crash_repetition: Some(IdentityStageCrashRepetitionBehavior::MayRepeatAfterCrash),
        },
    );
    let irr = IdentityStageSideEffectDeclaration::Irreversible(irr_decl);
    let finality_cases = [
        (
            comp_none,
            IdentityStageFinalityMode::Compensable,
            false,
            false,
            true,
        ),
        (
            comp_before,
            IdentityStageFinalityMode::Compensable,
            true,
            false,
            true,
        ),
        (
            comp_after,
            IdentityStageFinalityMode::Compensable,
            true,
            true,
            true,
        ),
        (
            term_false,
            IdentityStageFinalityMode::Terminal,
            false,
            false,
            false,
        ),
        (
            term_true,
            IdentityStageFinalityMode::Terminal,
            true,
            false,
            false,
        ),
        (
            res_false,
            IdentityStageFinalityMode::Resumable,
            false,
            false,
            false,
        ),
        (
            res_true,
            IdentityStageFinalityMode::Resumable,
            true,
            false,
            false,
        ),
    ];

    // Act
    let finality_results: Vec<_> = finality_cases
        .into_iter()
        .map(|(decl, mode, adm, own, comp)| {
            (
                (
                    decl.finality_mode(),
                    decl.can_refuse_after_admission(),
                    decl.can_refuse_after_own_effect(),
                    decl.requires_finalizer_and_compensation(),
                ),
                (mode, adm, own, comp),
            )
        })
        .collect();
    let non_irr_true_proj = (
        non_irr_true.performs_irreversible_effect(),
        non_irr_true.finality_declaration(),
        non_irr_true.crash_repetition(),
        non_irr_true.can_refuse_after_admission(),
        non_irr_true.can_refuse_after_own_effect(),
    );
    let non_irr_false_proj = (
        non_irr_false.performs_irreversible_effect(),
        non_irr_false.finality_declaration(),
        non_irr_false.crash_repetition(),
        non_irr_false.can_refuse_after_admission(),
        non_irr_false.can_refuse_after_own_effect(),
    );
    let irr_proj = (
        irr.performs_irreversible_effect(),
        irr.finality_declaration(),
        irr.crash_repetition(),
        irr.can_refuse_after_admission(),
        irr.can_refuse_after_own_effect(),
    );

    // Assert
    for (actual, expected) in finality_results {
        assert_eq!(actual, expected);
    }
    assert_eq!(non_irr_true_proj, (false, None, None, true, false));
    assert_eq!(non_irr_false_proj, (false, None, None, false, false));
    assert_eq!(
        irr_proj,
        (
            true,
            Some(comp_after),
            Some(IdentityStageCrashRepetitionBehavior::MayRepeatAfterCrash),
            true,
            true,
        )
    );
} // finality_and_side_effect_declarations_project_exact_postures
