//! Unit tests for closed-set error identifiers canonical `Ord`, `ALL`, `name`, and `Display` contracts in [`super`].

use std::collections::BTreeSet;
use std::fmt::{Debug, Display};

use super::{
    UnixSocketIpcCauseKind, UnixSocketIpcErrorDomain, UnixSocketOperation, UnixSocketOsFailureKind,
    UnixSocketResourceCeiling,
};

fn collect_closed_set_snapshot<T>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
) -> (Vec<&'static str>, Vec<String>, Vec<T>, usize, bool)
where
    T: Copy + Debug + Display + Ord,
{
    let names: Vec<&'static str> = all.iter().map(|&variant| name_fn(variant)).collect();
    let displayed: Vec<String> = all.iter().map(ToString::to_string).collect();
    let ordered: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    let distinct_count = names.iter().copied().collect::<BTreeSet<_>>().len();
    let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    (
        names,
        displayed,
        ordered,
        distinct_count,
        strictly_ascending,
    )
}

// Covers: XA-04, BRANCH-ERROR-CLOSED-SET-ORDER-AND-NAME
// Contract: All five closed-set identifiers declare ALL in strictly ascending Ord order matching BTreeSet iteration and map every variant to its exact canonical lowercase snake-case spelling in name() and Display.
// Arrange: expected canonical name lists for UnixSocketIpcErrorDomain, UnixSocketOperation, UnixSocketOsFailureKind, UnixSocketResourceCeiling, and UnixSocketIpcCauseKind.
// Act: collect name(), Display, BTreeSet iteration order, distinct name count, and pairwise Ord checks for each closed set.
// Assert: every closed set matches its exact expected spellings, Display equals name(), strict ascending order holds, and BTreeSet order matches ALL.
#[test]
fn closed_set_identifiers_match_canonical_order_and_names() {
    // Arrange
    let domain_names = ["socket_operation", "os_failure_kind", "cause_kind"];
    let operation_names = [
        "runtime_directory_setup",
        "socket_bind_and_listen",
        "socket_connect",
        "peer_credential_verification",
        "frame_exchange",
        "presence_nonce_generation",
    ];
    let os_failure_names = [
        "permission_or_ownership_violation",
        "peer_credentials_rejected",
        "token_file_verification_failed",
        "endpoint_unavailable",
        "connection_closed_unexpectedly",
        "socket_io_failed",
        "call_deadline_exceeded",
        "transport_closed",
    ];
    let ceiling_names = [
        "inbound_queue_depth",
        "concurrent_connections",
        "pending_presence_nonces",
    ];
    let cause_kind_names = [
        "os_transport",
        "pre_parse_frame_bound_exceeded",
        "resource_ceiling_reached",
        "presence_confirmation_denied",
        "inner_entropy",
        "boundary_declaration",
        "idempotency_primitive",
    ];

    // Act
    let domain_snap = collect_closed_set_snapshot(
        &UnixSocketIpcErrorDomain::ALL,
        UnixSocketIpcErrorDomain::name,
    );
    let op_snap = collect_closed_set_snapshot(&UnixSocketOperation::ALL, UnixSocketOperation::name);
    let os_snap =
        collect_closed_set_snapshot(&UnixSocketOsFailureKind::ALL, UnixSocketOsFailureKind::name);
    let ceil_snap = collect_closed_set_snapshot(
        &UnixSocketResourceCeiling::ALL,
        UnixSocketResourceCeiling::name,
    );
    let cause_snap =
        collect_closed_set_snapshot(&UnixSocketIpcCauseKind::ALL, UnixSocketIpcCauseKind::name);

    // Assert
    assert_eq!(domain_snap.0.as_slice(), &domain_names);
    assert_eq!(domain_snap.1, domain_names);
    assert_eq!(domain_snap.2.as_slice(), &UnixSocketIpcErrorDomain::ALL);
    assert_eq!(domain_snap.3, domain_names.len());
    assert!(domain_snap.4);

    assert_eq!(op_snap.0.as_slice(), &operation_names);
    assert_eq!(op_snap.1, operation_names);
    assert_eq!(op_snap.2.as_slice(), &UnixSocketOperation::ALL);
    assert_eq!(op_snap.3, operation_names.len());
    assert!(op_snap.4);

    assert_eq!(os_snap.0.as_slice(), &os_failure_names);
    assert_eq!(os_snap.1, os_failure_names);
    assert_eq!(os_snap.2.as_slice(), &UnixSocketOsFailureKind::ALL);
    assert_eq!(os_snap.3, os_failure_names.len());
    assert!(os_snap.4);

    assert_eq!(ceil_snap.0.as_slice(), &ceiling_names);
    assert_eq!(ceil_snap.1, ceiling_names);
    assert_eq!(ceil_snap.2.as_slice(), &UnixSocketResourceCeiling::ALL);
    assert_eq!(ceil_snap.3, ceiling_names.len());
    assert!(ceil_snap.4);

    assert_eq!(cause_snap.0.as_slice(), &cause_kind_names);
    assert_eq!(cause_snap.1, cause_kind_names);
    assert_eq!(cause_snap.2.as_slice(), &UnixSocketIpcCauseKind::ALL);
    assert_eq!(cause_snap.3, cause_kind_names.len());
    assert!(cause_snap.4);
}
