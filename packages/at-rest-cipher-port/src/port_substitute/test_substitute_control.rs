//! Unit tests covering [`super::InMemoryAtRestCipherPort`] construction, declaration borrow, state control, ledger snapshots, lock poison, secret-free `Debug`, and builders.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCanonicalDeclarationParams, AtRestCipherDeclaration,
    AtRestCipherIdentifier, AtRestCustodySubject,
};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayloadOverrides,
    AtRestCipherPortParamsOverrides, AtRestSealInputOverrides, IAtRestCipherPort,
    build_at_rest_cipher_payload, build_at_rest_cipher_port_params, build_at_rest_seal_input,
};

use super::interface::{
    AtRestSubstituteConstructionError, AtRestSubstituteLedgerQueryParams,
    AtRestSubstituteLedgerQueryPayload, AtRestSubstituteMemberError, AtRestSubstituteServiceState,
    AtRestSubstituteStateTransition, DEFAULT_SUBSTITUTE_TRACKED_CIPHERTEXTS,
    MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS,
};
use super::mock::{
    AtRestSubstituteLedgerQueryParamsOverrides, AtRestSubstituteLedgerQueryPayloadOverrides,
    AtRestSubstituteLedgerSnapshotOverrides, AtRestSubstituteStateTransitionOverrides,
    AtRestSubstituteStateUpdateParamsOverrides, AtRestSubstituteStateUpdatePayloadOverrides,
    InMemoryAtRestCipherPortConstructorParamsOverrides,
    build_at_rest_substitute_ledger_query_params, build_at_rest_substitute_ledger_query_payload,
    build_at_rest_substitute_ledger_snapshot, build_at_rest_substitute_state_transition,
    build_at_rest_substitute_state_update_params, build_at_rest_substitute_state_update_payload,
    build_in_memory_at_rest_cipher_port, build_in_memory_at_rest_cipher_port_constructor_params,
};
use super::substitute::InMemoryAtRestCipherPort;
use super::test::poll_ready;

/// Covers: CR-07@v3, BRANCH-SUBSTITUTE-TRY-NEW-ZERO-SEED
/// Contract: InMemoryAtRestCipherPort::try_new refuses an all-zero 32-byte deterministic_seed with ZeroDeterministicSeed.
/// Arrange: constructor params carrying deterministic_seed == [0_u8; 32].
/// Act: invoke InMemoryAtRestCipherPort::try_new(params).
/// Assert: returns Err(AtRestSubstituteConstructionError::ZeroDeterministicSeed).
#[test]
fn try_new_refuses_all_zero_deterministic_seed() {
    // Arrange
    let params = build_in_memory_at_rest_cipher_port_constructor_params(
        InMemoryAtRestCipherPortConstructorParamsOverrides {
            deterministic_seed: Some([0_u8; AT_REST_AES_256_KEY_BYTES]),
            ..Default::default()
        },
    );

    // Act
    let result = InMemoryAtRestCipherPort::try_new(params);

    // Assert
    assert_eq!(
        result.expect_err("all-zero seed refused"),
        AtRestSubstituteConstructionError::ZeroDeterministicSeed
    );
} // try_new_refuses_all_zero_deterministic_seed

/// Covers: CR-07@v3, BRANCH-SUBSTITUTE-TRY-NEW-INVALID-CAPACITY
/// Contract: InMemoryAtRestCipherPort::try_new refuses zero capacity with EmptyCiphertextCapacity and over-ceiling capacity with CapacityExceedsCeiling.
/// Arrange: constructor params with max_tracked_ciphertexts == 0 and MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS + 1.
/// Act: invoke InMemoryAtRestCipherPort::try_new on both parameter sets.
/// Assert: zero yields EmptyCiphertextCapacity and over-ceiling yields CapacityExceedsCeiling with exact requested and ceiling bounds.
#[test]
fn try_new_refuses_zero_and_over_ceiling_ciphertext_capacities() {
    // Arrange
    let empty_params = build_in_memory_at_rest_cipher_port_constructor_params(
        InMemoryAtRestCipherPortConstructorParamsOverrides {
            max_tracked_ciphertexts: Some(0),
            ..Default::default()
        },
    );
    let over_ceiling = MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS + 1;
    let over_params = build_in_memory_at_rest_cipher_port_constructor_params(
        InMemoryAtRestCipherPortConstructorParamsOverrides {
            max_tracked_ciphertexts: Some(over_ceiling),
            ..Default::default()
        },
    );

    // Act
    let empty_res = InMemoryAtRestCipherPort::try_new(empty_params);
    let over_res = InMemoryAtRestCipherPort::try_new(over_params);

    // Assert
    assert_eq!(
        empty_res.expect_err("zero capacity refused"),
        AtRestSubstituteConstructionError::EmptyCiphertextCapacity
    );
    assert_eq!(
        over_res.expect_err("over-ceiling capacity refused"),
        AtRestSubstituteConstructionError::CapacityExceedsCeiling {
            requested: over_ceiling,
            ceiling: MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS,
        }
    );
} // try_new_refuses_zero_and_over_ceiling_ciphertext_capacities

/// Covers: CR-07@v3, BRANCH-SUBSTITUTE-TRY-NEW-AND-DECLARATION-VALID
/// Contract: InMemoryAtRestCipherPort::try_new admits a non-zero seed and in-range capacity, initializes empty ledgers at counter 0 in initial_state, and borrows declaration.
/// Arrange: valid constructor params at boundary capacities 1 and MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS with explicit initial_state EntropyUnavailable.
/// Act: construct both substitutes via try_new, read declaration(), and inspect initial custody ledgers.
/// Assert: declaration matches canonical Aes256Gcm, initial service_state is EntropyUnavailable, sealed_nonce_counter is 0, and both ledger maps are empty.
#[test]
fn try_new_valid_initializes_empty_ledger_and_borrows_declaration() {
    // Arrange
    let canonical =
        AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
            identifier: AtRestCipherIdentifier::Aes256Gcm,
        });
    let min_params = build_in_memory_at_rest_cipher_port_constructor_params(
        InMemoryAtRestCipherPortConstructorParamsOverrides {
            declaration: Some(canonical.clone()),
            initial_state: Some(AtRestSubstituteServiceState::EntropyUnavailable),
            deterministic_seed: Some([0x7E_u8; AT_REST_AES_256_KEY_BYTES]),
            max_tracked_ciphertexts: Some(1),
        },
    );
    let max_params = build_in_memory_at_rest_cipher_port_constructor_params(
        InMemoryAtRestCipherPortConstructorParamsOverrides {
            max_tracked_ciphertexts: Some(MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS),
            ..Default::default()
        },
    );

    // Act
    let min_port = InMemoryAtRestCipherPort::try_new(min_params).expect("capacity 1 valid");
    let max_port = InMemoryAtRestCipherPort::try_new(max_params).expect("ceiling capacity valid");
    let snapshot = min_port
        .inspect_custody_ledger(
            AtRestSubstituteLedgerQueryParams,
            AtRestSubstituteLedgerQueryPayload,
        )
        .expect("ledger inspection succeeds");

    // Assert
    assert_eq!(min_port.declaration(), &canonical);
    assert_eq!(max_port.declaration(), &canonical);
    assert_eq!(
        snapshot.service_state,
        AtRestSubstituteServiceState::EntropyUnavailable
    );
    assert_eq!(snapshot.max_tracked_ciphertexts, 1);
    assert_eq!(snapshot.sealed_nonce_counter, 0);
    assert!(snapshot.ciphertexts.is_empty());
    assert!(snapshot.key_slots.is_empty());
} // try_new_valid_initializes_empty_ledger_and_borrows_declaration

/// Covers: CR-07@v3, BRANCH-SUBSTITUTE-STATE-UPDATE-AND-LEDGER-SNAPSHOT
/// Contract: set_service_state transitions state and returns (previous_state, current_state); inspect_custody_ledger projects updated state and non-secret ledger entries.
/// Arrange: an Operational InMemoryAtRestCipherPort built via builders, state-update inputs transitioning to KeySlotBackendOffline, and ledger-query inputs.
/// Act: call set_service_state and inspect_custody_ledger, and also exercise snapshot/transition builder helpers.
/// Assert: transition equals (Operational, KeySlotBackendOffline), snapshot reflects KeySlotBackendOffline and default capacity, and builder outputs match defaults.
#[test]
fn state_update_and_ledger_snapshot_reflect_transitions_and_builders() {
    // Arrange
    let port = build_in_memory_at_rest_cipher_port(Default::default());
    let update_params =
        build_at_rest_substitute_state_update_params(AtRestSubstituteStateUpdateParamsOverrides);
    let update_payload = build_at_rest_substitute_state_update_payload(
        AtRestSubstituteStateUpdatePayloadOverrides {
            next_state: Some(AtRestSubstituteServiceState::KeySlotBackendOffline),
        },
    );
    let query_params =
        build_at_rest_substitute_ledger_query_params(AtRestSubstituteLedgerQueryParamsOverrides);
    let query_payload =
        build_at_rest_substitute_ledger_query_payload(AtRestSubstituteLedgerQueryPayloadOverrides);

    // Act
    let transition = port
        .set_service_state(update_params, update_payload)
        .expect("state update succeeds");
    let snapshot = port
        .inspect_custody_ledger(query_params, query_payload)
        .expect("snapshot succeeds");
    let built_transition =
        build_at_rest_substitute_state_transition(AtRestSubstituteStateTransitionOverrides {
            previous_state: Some(AtRestSubstituteServiceState::Operational),
            current_state: Some(AtRestSubstituteServiceState::KeySlotBackendOffline),
        });
    let built_snapshot =
        build_at_rest_substitute_ledger_snapshot(AtRestSubstituteLedgerSnapshotOverrides {
            service_state: Some(AtRestSubstituteServiceState::KeySlotBackendOffline),
            ..Default::default()
        });

    // Assert
    assert_eq!(
        transition,
        AtRestSubstituteStateTransition {
            previous_state: AtRestSubstituteServiceState::Operational,
            current_state: AtRestSubstituteServiceState::KeySlotBackendOffline,
        }
    );
    assert_eq!(transition, built_transition);
    assert_eq!(snapshot, built_snapshot);
    assert_eq!(
        snapshot.max_tracked_ciphertexts,
        DEFAULT_SUBSTITUTE_TRACKED_CIPHERTEXTS
    );
} // state_update_and_ledger_snapshot_reflect_transitions_and_builders

/// Covers: CR-07@v3, BRANCH-SUBSTITUTE-CONTROL-LOCK-POISONED
/// Contract: set_service_state and inspect_custody_ledger fail closed with StateLockPoisoned without panicking when the internal Mutex is poisoned.
/// Arrange: an InMemoryAtRestCipherPort whose internal mutex is poisoned by a joined helper thread.
/// Act: call set_service_state and inspect_custody_ledger on the poisoned substitute.
/// Assert: both methods return Err(AtRestSubstituteMemberError::StateLockPoisoned).
#[test]
fn control_methods_return_state_lock_poisoned_without_panicking() {
    // Arrange
    let port = build_in_memory_at_rest_cipher_port(Default::default());
    port.poison_state_lock_for_test();

    // Act
    let update_res = port.set_service_state(
        build_at_rest_substitute_state_update_params(AtRestSubstituteStateUpdateParamsOverrides),
        build_at_rest_substitute_state_update_payload(
            AtRestSubstituteStateUpdatePayloadOverrides::default(),
        ),
    );
    let snapshot_res = port.inspect_custody_ledger(
        build_at_rest_substitute_ledger_query_params(AtRestSubstituteLedgerQueryParamsOverrides),
        build_at_rest_substitute_ledger_query_payload(AtRestSubstituteLedgerQueryPayloadOverrides),
    );

    // Assert
    assert_eq!(
        update_res,
        Err(AtRestSubstituteMemberError::StateLockPoisoned)
    );
    assert_eq!(
        snapshot_res,
        Err(AtRestSubstituteMemberError::StateLockPoisoned)
    );
} // control_methods_return_state_lock_poisoned_without_panicking

/// Covers: CR-07@v3, BRANCH-SUBSTITUTE-DEBUG-SECRET-FREE
/// Contract: Debug formatting on InMemoryAtRestCipherPort emits member identifier, capacity, and non-secret ledger summaries (or a poisoned marker) without exposing seed, key-slot, or plaintext/ciphertext bytes.
/// Arrange: a substitute constructed with sentinel seed [0xE7; 32] holding one sealed secret [0xD9; 32], plus a second substitute with a poisoned mutex.
/// Act: format both substitutes with format!("{port:?}").
/// Assert: healthy Debug output names Aes256Gcm and ledger counters while omitting sentinel decimal/hex bytes (231, 217, e7, d9), and poisoned Debug output emits a poisoned marker without panicking.
#[test]
fn debug_formatting_omits_seed_and_secret_bytes_and_handles_poisoned_lock() {
    // Arrange
    let port =
        build_in_memory_at_rest_cipher_port(InMemoryAtRestCipherPortConstructorParamsOverrides {
            deterministic_seed: Some([0xE7_u8; AT_REST_AES_256_KEY_BYTES]),
            ..Default::default()
        });
    let params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides::default());
    let payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                        }),
                        secret_bytes: Some(vec![0xD9_u8; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });
    let _ = poll_ready(port.invoke(params, payload)).expect("seal succeeds");

    let poisoned = build_in_memory_at_rest_cipher_port(Default::default());
    poisoned.poison_state_lock_for_test();

    // Act
    let healthy_debug = format!("{port:?}");
    let poisoned_debug = format!("{poisoned:?}");

    // Assert
    assert!(healthy_debug.contains("InMemoryAtRestCipherPort"));
    assert!(healthy_debug.contains("Aes256Gcm"));
    assert!(healthy_debug.contains("sealed_nonce_counter: 1"));
    assert!(healthy_debug.contains("tracked_ciphertexts: 1"));
    assert!(!healthy_debug.contains("231"));
    assert!(!healthy_debug.contains("217"));
    assert!(!healthy_debug.contains("e7"));
    assert!(!healthy_debug.contains("d9"));
    assert!(poisoned_debug.contains("poisoned"));
} // debug_formatting_omits_seed_and_secret_bytes_and_handles_poisoned_lock
