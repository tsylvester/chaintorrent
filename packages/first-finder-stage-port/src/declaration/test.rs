//! Unit tests for closed-set canonical ordering, spellings, nonzero wire codes, boundary admission, and finality/phase/policy predicates in [`super`].

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use super::interface::{
    FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase, FirstFinderCheckpointKind,
    FirstFinderCrossSlotRelation, FirstFinderDeclaredSlotKind, FirstFinderEscrowHandoverState,
    FirstFinderEscrowRaceDisposition, FirstFinderInnerFamilySelection,
    FirstFinderOutputInheritanceRule, FirstFinderRandomnessPolicy,
    FirstFinderStageCrashRepetitionPolicy, FirstFinderStageDeclarationDomain,
    FirstFinderStageDeclarationError, FirstFinderStageFinalityMode, FirstFinderStageIdentifier,
    FirstFinderStageInputForm, FirstFinderStageOutputForm, MAX_FIRST_FINDER_TARBALL_BYTES,
    MIN_FIRST_FINDER_TARBALL_BYTES,
};
use super::mock::{
    DeploymentBootstrapInputFormOverrides, EscrowKemAndDeliveryInputFormOverrides,
    ForegroundIngestInputFormOverrides, RegistrationAndSeedingInputFormOverrides,
    build_deployment_bootstrap_input_form, build_escrow_kem_and_delivery_input_form,
    build_foreground_ingest_input_form, build_registration_and_seeding_input_form,
};

fn assert_closed_set_contract<T>(
    all: &[T],
    domain: FirstFinderStageDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> Result<T, FirstFinderStageDeclarationError>,
    wire_code_fn: fn(T) -> u8,
    try_from_wire_code_fn: fn(u8) -> Result<T, FirstFinderStageDeclarationError>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = FirstFinderStageDeclarationError>
        + TryFrom<u8, Error = FirstFinderStageDeclarationError>,
{
    assert!(!all.is_empty());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();

    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_code_fn(pair[0]) < wire_code_fn(pair[1]));
    }

    let ordered: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);

    for (index, &variant) in all.iter().enumerate() {
        let spelling = name_fn(variant);
        let code = wire_code_fn(variant);
        let expected_code =
            u8::try_from(index.checked_add(1).expect("closed set index fits usize"))
                .expect("closed set fits in u8");
        assert!(seen_names.insert(spelling));
        assert!(seen_codes.insert(code));
        assert_eq!(code, expected_code);
        assert_eq!(try_from_name_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(try_from_wire_code_fn(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }

    assert_eq!(
        try_from_name_fn("unrecognized_first_finder_name"),
        Err(FirstFinderStageDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_first_finder_name".to_owned(),
        })
    );
    assert_eq!(
        T::try_from("unrecognized_first_finder_name"),
        Err(FirstFinderStageDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_first_finder_name".to_owned(),
        })
    );
    for invalid_code in [0_u8, u8::MAX] {
        assert_eq!(
            try_from_wire_code_fn(invalid_code),
            Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain,
                wire_code: invalid_code,
            })
        );
        assert_eq!(
            T::try_from(invalid_code),
            Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain,
                wire_code: invalid_code,
            })
        );
    }
}

/// Covers: FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: all 14 closed identifier enums maintain strictly ascending ALL/BTreeSet/wire_code order, distinct snake-case spellings, round-trip name and u8 wire-code admission, and fail-closed unknown-name and unknown-wire-code refusals.
/// Arrange: ALL slices for all 14 closed identifier enums in declaration.
/// Act: verify adjacent Ord/wire_code ordering, BTreeSet iteration order, try_from_name/TryFrom<&str>, try_from_wire_code/TryFrom<u8>, and reserved/unknown refusals across every enum.
/// Assert: every closed identifier enum satisfies exact ordering, distinct spelling, 1..=N wire codes, round-trip admission, and exact UnknownIdentifierName and UnknownWireCode errors, and FirstFinderStageIdentifier::Bootstrap maps to "bootstrap"/1_u8.
#[test]
fn closed_identifier_enums_satisfy_order_spelling_wire_code_and_admission() {
    // Arrange
    let member = FirstFinderStageIdentifier::Bootstrap;

    // Act
    assert_closed_set_contract(
        &FirstFinderStageDeclarationDomain::ALL,
        FirstFinderStageDeclarationDomain::Domain,
        FirstFinderStageDeclarationDomain::name,
        FirstFinderStageDeclarationDomain::try_from_name,
        FirstFinderStageDeclarationDomain::wire_code,
        FirstFinderStageDeclarationDomain::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderStageIdentifier::ALL,
        FirstFinderStageDeclarationDomain::Member,
        FirstFinderStageIdentifier::name,
        FirstFinderStageIdentifier::try_from_name,
        FirstFinderStageIdentifier::wire_code,
        FirstFinderStageIdentifier::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderStageFinalityMode::ALL,
        FirstFinderStageDeclarationDomain::FinalityMode,
        FirstFinderStageFinalityMode::name,
        FirstFinderStageFinalityMode::try_from_name,
        FirstFinderStageFinalityMode::wire_code,
        FirstFinderStageFinalityMode::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderStageCrashRepetitionPolicy::ALL,
        FirstFinderStageDeclarationDomain::CrashRepetitionPolicy,
        FirstFinderStageCrashRepetitionPolicy::name,
        FirstFinderStageCrashRepetitionPolicy::try_from_name,
        FirstFinderStageCrashRepetitionPolicy::wire_code,
        FirstFinderStageCrashRepetitionPolicy::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderBootstrapPhase::ALL,
        FirstFinderStageDeclarationDomain::BootstrapPhase,
        FirstFinderBootstrapPhase::name,
        FirstFinderBootstrapPhase::try_from_name,
        FirstFinderBootstrapPhase::wire_code,
        FirstFinderBootstrapPhase::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderRandomnessPolicy::ALL,
        FirstFinderStageDeclarationDomain::RandomnessPolicy,
        FirstFinderRandomnessPolicy::name,
        FirstFinderRandomnessPolicy::try_from_name,
        FirstFinderRandomnessPolicy::wire_code,
        FirstFinderRandomnessPolicy::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderEscrowRaceDisposition::ALL,
        FirstFinderStageDeclarationDomain::EscrowRaceDisposition,
        FirstFinderEscrowRaceDisposition::name,
        FirstFinderEscrowRaceDisposition::try_from_name,
        FirstFinderEscrowRaceDisposition::wire_code,
        FirstFinderEscrowRaceDisposition::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderEscrowHandoverState::ALL,
        FirstFinderStageDeclarationDomain::EscrowHandoverState,
        FirstFinderEscrowHandoverState::name,
        FirstFinderEscrowHandoverState::try_from_name,
        FirstFinderEscrowHandoverState::wire_code,
        FirstFinderEscrowHandoverState::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderBootstrapOrigin::ALL,
        FirstFinderStageDeclarationDomain::BootstrapOrigin,
        FirstFinderBootstrapOrigin::name,
        FirstFinderBootstrapOrigin::try_from_name,
        FirstFinderBootstrapOrigin::wire_code,
        FirstFinderBootstrapOrigin::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderCheckpointKind::ALL,
        FirstFinderStageDeclarationDomain::CheckpointKind,
        FirstFinderCheckpointKind::name,
        FirstFinderCheckpointKind::try_from_name,
        FirstFinderCheckpointKind::wire_code,
        FirstFinderCheckpointKind::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderDeclaredSlotKind::ALL,
        FirstFinderStageDeclarationDomain::DeclaredSlotKind,
        FirstFinderDeclaredSlotKind::name,
        FirstFinderDeclaredSlotKind::try_from_name,
        FirstFinderDeclaredSlotKind::wire_code,
        FirstFinderDeclaredSlotKind::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderCrossSlotRelation::ALL,
        FirstFinderStageDeclarationDomain::CrossSlotRelation,
        FirstFinderCrossSlotRelation::name,
        FirstFinderCrossSlotRelation::try_from_name,
        FirstFinderCrossSlotRelation::wire_code,
        FirstFinderCrossSlotRelation::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderOutputInheritanceRule::ALL,
        FirstFinderStageDeclarationDomain::OutputInheritanceRule,
        FirstFinderOutputInheritanceRule::name,
        FirstFinderOutputInheritanceRule::try_from_name,
        FirstFinderOutputInheritanceRule::wire_code,
        FirstFinderOutputInheritanceRule::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderInnerFamilySelection::ALL,
        FirstFinderStageDeclarationDomain::InnerFamilySelection,
        FirstFinderInnerFamilySelection::name,
        FirstFinderInnerFamilySelection::try_from_name,
        FirstFinderInnerFamilySelection::wire_code,
        FirstFinderInnerFamilySelection::try_from_wire_code,
    );

    // Assert
    assert_eq!(member.name(), "bootstrap");
    assert_eq!(member.wire_code(), 1_u8);
    assert_eq!(FirstFinderStageDeclarationDomain::ALL.len(), 14);
    assert_eq!(FirstFinderInnerFamilySelection::ALL.len(), 19);
    assert_eq!(
        FirstFinderInnerFamilySelection::Ingest.name(),
        "ingest_port"
    );
    assert_eq!(
        FirstFinderInnerFamilySelection::IdempotencyStore.name(),
        "idempotency_store_port"
    );
} // closed_identifier_enums_satisfy_order_spelling_wire_code_and_admission

/// Covers: FF-01, FF-02, FF-03, FF-04, FF-07, BRANCH-CLOSED-SET-ORDER
/// Contract: FirstFinderStageInputForm and FirstFinderStageOutputForm order deterministically by variant then fields in declared order across BTreeSet insertion, including two values of one variant differing in a single field.
/// Arrange: all four FirstFinderStageInputForm arms (with two ForegroundIngest values differing only in max_tarball_bytes) and all three FirstFinderStageOutputForm arms (with two ForegroundCasServed values differing only in plaintext_root_form codec).
/// Act: insert the reversed input-arm and output-arm slices into BTreeSet and collect back into Vec.
/// Assert: collected Vecs match exact declared variant and single-field order with strictly ascending pairwise comparisons.
#[test]
fn slot_form_sums_order_deterministically_in_declared_variant_order() {
    // Arrange
    let ingest_low = build_foreground_ingest_input_form(ForegroundIngestInputFormOverrides {
        max_tarball_bytes: Some(MIN_FIRST_FINDER_TARBALL_BYTES),
        ..Default::default()
    });
    let ingest_high = build_foreground_ingest_input_form(ForegroundIngestInputFormOverrides {
        max_tarball_bytes: Some(MAX_FIRST_FINDER_TARBALL_BYTES),
        ..Default::default()
    });
    let bootstrap =
        build_deployment_bootstrap_input_form(DeploymentBootstrapInputFormOverrides::default());
    let escrow =
        build_escrow_kem_and_delivery_input_form(EscrowKemAndDeliveryInputFormOverrides::default());
    let registration = build_registration_and_seeding_input_form(
        RegistrationAndSeedingInputFormOverrides::default(),
    );
    let expected_inputs = [
        FirstFinderStageInputForm::ForegroundIngest(ingest_low),
        FirstFinderStageInputForm::ForegroundIngest(ingest_high),
        FirstFinderStageInputForm::DeploymentBootstrap(bootstrap),
        FirstFinderStageInputForm::EscrowKemAndDelivery(escrow),
        FirstFinderStageInputForm::RegistrationAndSeeding(registration),
    ];
    let expected_outputs = [
        FirstFinderStageOutputForm::ForegroundCasServed {
            plaintext_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            upstream_attestation_presence: ingest_high.upstream_attestation_presence(),
        },
        FirstFinderStageOutputForm::ForegroundCasServed {
            plaintext_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            upstream_attestation_presence: ingest_high.upstream_attestation_presence(),
        },
        FirstFinderStageOutputForm::BootstrapCompleted {
            deployment_id_form: bootstrap.deployment_id_form(),
            hash_card_form: registration.hash_card_form(),
            ciphertext_root_form: bootstrap.ciphertext_root_form(),
            sidecar_root_form: bootstrap.sidecar_root_form(),
            ciphertext_locator_form: registration.ciphertext_locator_form(),
            sidecar_locator_form: registration.sidecar_locator_form(),
            self_grant_envelope_form: escrow.self_grant_envelope_form(),
            self_grant_interval_form: escrow.self_grant_interval_form(),
        },
        FirstFinderStageOutputForm::BootstrapCheckpointRecorded {
            outcome_record_version: registration.outcome_record_version(),
            idempotency_scope: registration.idempotency_scope(),
            output_slot_custody_mode: registration.output_slot_custody_mode(),
        },
    ];

    // Act
    let sorted_inputs: Vec<FirstFinderStageInputForm> = expected_inputs
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<FirstFinderStageInputForm>>()
        .into_iter()
        .collect();
    let sorted_outputs: Vec<FirstFinderStageOutputForm> = expected_outputs
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<FirstFinderStageOutputForm>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(sorted_inputs.as_slice(), &expected_inputs);
    assert_eq!(sorted_outputs.as_slice(), &expected_outputs);
    for pair in sorted_inputs.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in sorted_outputs.windows(2) {
        assert!(pair[0] < pair[1]);
    }
} // slot_form_sums_order_deterministically_in_declared_variant_order

#[derive(Debug, PartialEq, Eq)]
struct FinalityModePredicates {
    requires_finalizer_and_compensation: bool,
    is_retried_to_completion_under_key: bool,
    permits_post_admission_refusal: bool,
}

struct FinalityModeCase {
    case_name: &'static str,
    branch_tag: &'static str,
    mode: FirstFinderStageFinalityMode,
    expected: FinalityModePredicates,
}

struct FinalityModeOutcome {
    case_name: &'static str,
    branch_tag: &'static str,
    actual: FinalityModePredicates,
    expected: FinalityModePredicates,
}

/// Covers: FF-03, FF-05, FF-06, FF-07, BRANCH-FINALITY-COMPENSABLE, BRANCH-FINALITY-TERMINAL, BRANCH-FINALITY-RESUMABLE
/// Contract: FirstFinderStageFinalityMode predicates classify Compensable, Terminal, and Resumable exactly.
/// Arrange: named table rows for Compensable, Terminal, and Resumable with branch tags and expected predicate triples.
/// Act: evaluate requires_finalizer_and_compensation, is_retried_to_completion_under_key, and permits_post_admission_refusal for every row.
/// Assert: Compensable yields (true, false, true), Terminal yields (false, false, false), and Resumable yields (false, true, false).
#[test]
fn finality_mode_predicates_match_compensable_terminal_and_resumable_semantics() {
    // Arrange
    let cases = [
        FinalityModeCase {
            case_name: "compensable_mode",
            branch_tag: "BRANCH-FINALITY-COMPENSABLE",
            mode: FirstFinderStageFinalityMode::Compensable,
            expected: FinalityModePredicates {
                requires_finalizer_and_compensation: true,
                is_retried_to_completion_under_key: false,
                permits_post_admission_refusal: true,
            },
        },
        FinalityModeCase {
            case_name: "terminal_mode",
            branch_tag: "BRANCH-FINALITY-TERMINAL",
            mode: FirstFinderStageFinalityMode::Terminal,
            expected: FinalityModePredicates {
                requires_finalizer_and_compensation: false,
                is_retried_to_completion_under_key: false,
                permits_post_admission_refusal: false,
            },
        },
        FinalityModeCase {
            case_name: "resumable_mode",
            branch_tag: "BRANCH-FINALITY-RESUMABLE",
            mode: FirstFinderStageFinalityMode::Resumable,
            expected: FinalityModePredicates {
                requires_finalizer_and_compensation: false,
                is_retried_to_completion_under_key: true,
                permits_post_admission_refusal: false,
            },
        },
    ];

    // Act
    let results: Vec<FinalityModeOutcome> = cases
        .into_iter()
        .map(|case| {
            let mode = case.mode;
            let actual = FinalityModePredicates {
                requires_finalizer_and_compensation: mode.requires_finalizer_and_compensation(),
                is_retried_to_completion_under_key: mode.is_retried_to_completion_under_key(),
                permits_post_admission_refusal: mode.permits_post_admission_refusal(),
            };
            FinalityModeOutcome {
                case_name: case.case_name,
                branch_tag: case.branch_tag,
                actual,
                expected: case.expected,
            }
        })
        .collect();

    // Assert
    for outcome in results {
        let case_name = outcome.case_name;
        let branch_tag = outcome.branch_tag;
        assert_eq!(
            outcome.actual, outcome.expected,
            "{case_name} ({branch_tag})"
        );
    }
} // finality_mode_predicates_match_compensable_terminal_and_resumable_semantics

#[derive(Debug, PartialEq, Eq)]
struct BootstrapPhaseProjection {
    finality_mode: FirstFinderStageFinalityMode,
    runs_in_foreground: bool,
    requires_durable_idempotency_key: bool,
}

struct BootstrapPhaseCase {
    case_name: &'static str,
    branch_tag: &'static str,
    phase: FirstFinderBootstrapPhase,
    expected: BootstrapPhaseProjection,
}

struct BootstrapPhaseOutcome {
    case_name: &'static str,
    branch_tag: &'static str,
    actual: BootstrapPhaseProjection,
    expected: BootstrapPhaseProjection,
}

/// Covers: FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, CR-05, BRANCH-PHASE-FOREGROUND-CAS, BRANCH-PHASE-PRE-RACE-COMPENSABLE, BRANCH-PHASE-RACE-TERMINAL, BRANCH-PHASE-POST-RACE-RESUMABLE
/// Contract: FirstFinderBootstrapPhase maps each of the six phases to its exact finality_mode, runs_in_foreground, and requires_durable_idempotency_key values.
/// Arrange: named table rows for all six phases paired with branch tags and declared finality, foreground, and durable-key expectations.
/// Act: invoke finality_mode(), runs_in_foreground(), and requires_durable_idempotency_key() on every row.
/// Assert: ForegroundCasServe is (Compensable, true, false), pre-race phases are (Compensable, false, true), EscrowRaceRegistration is (Terminal, false, true), and post-race phases are (Resumable, false, true).
#[test]
fn bootstrap_phase_projections_match_foreground_and_durable_finality_contract() {
    // Arrange
    let cases = [
        BootstrapPhaseCase {
            case_name: "foreground_cas_serve",
            branch_tag: "BRANCH-PHASE-FOREGROUND-CAS",
            phase: FirstFinderBootstrapPhase::ForegroundCasServe,
            expected: BootstrapPhaseProjection {
                finality_mode: FirstFinderStageFinalityMode::Compensable,
                runs_in_foreground: true,
                requires_durable_idempotency_key: false,
            },
        },
        BootstrapPhaseCase {
            case_name: "registry_deployment_allocation",
            branch_tag: "BRANCH-PHASE-PRE-RACE-COMPENSABLE",
            phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
            expected: BootstrapPhaseProjection {
                finality_mode: FirstFinderStageFinalityMode::Compensable,
                runs_in_foreground: false,
                requires_durable_idempotency_key: true,
            },
        },
        BootstrapPhaseCase {
            case_name: "kem_setup_and_encryption",
            branch_tag: "BRANCH-PHASE-PRE-RACE-COMPENSABLE",
            phase: FirstFinderBootstrapPhase::KemSetupAndEncryption,
            expected: BootstrapPhaseProjection {
                finality_mode: FirstFinderStageFinalityMode::Compensable,
                runs_in_foreground: false,
                requires_durable_idempotency_key: true,
            },
        },
        BootstrapPhaseCase {
            case_name: "escrow_race_registration",
            branch_tag: "BRANCH-PHASE-RACE-TERMINAL",
            phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
            expected: BootstrapPhaseProjection {
                finality_mode: FirstFinderStageFinalityMode::Terminal,
                runs_in_foreground: false,
                requires_durable_idempotency_key: true,
            },
        },
        BootstrapPhaseCase {
            case_name: "persistent_seed_and_self_grant",
            branch_tag: "BRANCH-PHASE-POST-RACE-RESUMABLE",
            phase: FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant,
            expected: BootstrapPhaseProjection {
                finality_mode: FirstFinderStageFinalityMode::Resumable,
                runs_in_foreground: false,
                requires_durable_idempotency_key: true,
            },
        },
        BootstrapPhaseCase {
            case_name: "escrow_custody_handover",
            branch_tag: "BRANCH-PHASE-POST-RACE-RESUMABLE",
            phase: FirstFinderBootstrapPhase::EscrowCustodyHandover,
            expected: BootstrapPhaseProjection {
                finality_mode: FirstFinderStageFinalityMode::Resumable,
                runs_in_foreground: false,
                requires_durable_idempotency_key: true,
            },
        },
    ];

    // Act
    let results: Vec<BootstrapPhaseOutcome> = cases
        .into_iter()
        .map(|case| {
            let phase = case.phase;
            let actual = BootstrapPhaseProjection {
                finality_mode: phase.finality_mode(),
                runs_in_foreground: phase.runs_in_foreground(),
                requires_durable_idempotency_key: phase.requires_durable_idempotency_key(),
            };
            BootstrapPhaseOutcome {
                case_name: case.case_name,
                branch_tag: case.branch_tag,
                actual,
                expected: case.expected,
            }
        })
        .collect();

    // Assert
    for outcome in results {
        let case_name = outcome.case_name;
        let branch_tag = outcome.branch_tag;
        assert_eq!(
            outcome.actual, outcome.expected,
            "{case_name} ({branch_tag})"
        );
    }
} // bootstrap_phase_projections_match_foreground_and_durable_finality_contract

/// Covers: FF-04, FF-05, FF-06, CR-05, BRANCH-RANDOMNESS-CSPRNG-ONLY, BRANCH-RACE-DISPOSITION-WINNER, BRANCH-RACE-DISPOSITION-LOSER-ZEROIZED, BRANCH-HANDOVER-RETAINED-AWAITING-CLAIM, BRANCH-HANDOVER-ACKNOWLEDGED-ERASED
/// Contract: FirstFinderRandomnessPolicy, FirstFinderEscrowRaceDisposition, and FirstFinderEscrowHandoverState predicates enforce CSPRNG-only draws, winner custody vs loser zeroization, and post-acknowledgement erasure.
/// Arrange: CsprngOnly, CanonicalWinner, RaceLoserZeroizedAndResolved, RetainedAwaitingClaim, and HandoverAcknowledgedErased.
/// Act: evaluate every predicate on all five closed policy/state values.
/// Assert: CsprngOnly returns (true, true); CanonicalWinner returns (true, false); RaceLoserZeroizedAndResolved returns (false, true); RetainedAwaitingClaim returns false; HandoverAcknowledgedErased returns true.
#[test]
fn randomness_race_and_handover_predicates_enforce_custody_and_zeroization_rules() {
    // Arrange
    let randomness = FirstFinderRandomnessPolicy::CsprngOnly;
    let winner = FirstFinderEscrowRaceDisposition::CanonicalWinner;
    let loser = FirstFinderEscrowRaceDisposition::RaceLoserZeroizedAndResolved;
    let retained = FirstFinderEscrowHandoverState::RetainedAwaitingClaim;
    let acknowledged = FirstFinderEscrowHandoverState::HandoverAcknowledgedErased;

    // Act
    let randomness_pair = (
        randomness.requires_entropy_port_draw(),
        randomness.forbids_public_or_seed_derivation(),
    );
    let winner_pair = (
        winner.retains_escrow_issuance_secret(),
        winner.requires_loser_material_zeroization(),
    );
    let loser_pair = (
        loser.retains_escrow_issuance_secret(),
        loser.requires_loser_material_zeroization(),
    );
    let retained_erasure = retained.permits_issuance_secret_erasure();
    let acknowledged_erasure = acknowledged.permits_issuance_secret_erasure();

    // Assert
    assert_eq!(randomness_pair, (true, true));
    assert_eq!(winner_pair, (true, false));
    assert_eq!(loser_pair, (false, true));
    assert!(!retained_erasure);
    assert!(acknowledged_erasure);
} // randomness_race_and_handover_predicates_enforce_custody_and_zeroization_rules
