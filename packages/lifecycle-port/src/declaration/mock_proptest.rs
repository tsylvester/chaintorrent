//! Multi-sample seeded `proptest` form builders for lifecycle commands and single-use authorizations in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, INITIAL_FENCING_TOKEN_VALUE,
    MIN_ISSUED_AT_UNIX_MILLIS,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy, any, prop_oneof};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};

use super::interface::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationKind, LifecycleHostPlatform,
    LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope, LifecycleRestartPolicy,
    MAX_LIFECYCLE_DEADLINE_MILLIS, MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS,
    MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleCommandFormDescriptor,
    LifecycleOutcomeFormDescriptor, LifecycleUnitName, LifecycleUnitNameConstructorParams,
};
use super::interface_products::{
    LifecycleAuthorizationView, LifecycleCommandProduct, LifecycleCommandProductConstructorParams,
    LifecycleCommandView, LifecycleLockCommandView, LifecycleServiceCommandView,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
};

/// All closed lock operations (`SingleInstanceLock`).
const LOCK_OPERATIONS: [LifecycleOperationKind; 3] = [
    LifecycleOperationKind::AcquireLock,
    LifecycleOperationKind::ReleaseLock,
    LifecycleOperationKind::InspectLock,
];

/// All closed daemon service operations (`DaemonService`).
const SERVICE_OPERATIONS: [LifecycleOperationKind; 9] = [
    LifecycleOperationKind::InstallService,
    LifecycleOperationKind::StartService,
    LifecycleOperationKind::StopService,
    LifecycleOperationKind::RestartService,
    LifecycleOperationKind::EnableService,
    LifecycleOperationKind::InspectService,
    LifecycleOperationKind::RemoveService,
    LifecycleOperationKind::FinalizeService,
    LifecycleOperationKind::CompensateService,
];

/// Strategy emitting valid `1`-byte, `64`-byte, and interior canonical [`LifecycleUnitName`] values.
pub(super) fn arb_lifecycle_unit_name() -> BoxedStrategy<LifecycleUnitName> {
    let min_boundary = Just("a".to_owned());
    let max_boundary = Just("z".repeat(64));
    let interior = (0_usize..=62_usize, any::<u8>(), any::<u8>()).prop_map(
        |(tail_len, head_seed, body_seed)| {
            let head_alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
            let body_alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut out = String::with_capacity(tail_len + 2);
            let head = head_alphabet[usize::from(head_seed) % head_alphabet.len()];
            out.push(char::from(head));
            if tail_len > 0 {
                out.push('.');
            }
            for idx in 0..tail_len {
                let b = body_alphabet[(usize::from(body_seed) + idx) % body_alphabet.len()];
                out.push(char::from(b));
            }
            out
        },
    );
    prop_oneof![
        1 => min_boundary,
        1 => max_boundary,
        6 => interior,
    ]
    .prop_map(|name| {
        LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams { name })
            .expect("generated unit name must be canonical")
    })
    .boxed()
}

/// Strategy emitting valid non-zero [`PrincipalId`] values for `form`.
pub(super) fn arb_principal_id(form: PrincipalIdFormDescriptor) -> BoxedStrategy<PrincipalId> {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => prop_oneof![
            1 => Just([0x01_u8; EVM_PRINCIPAL_ID_BYTES]),
            1 => Just([0xFF_u8; EVM_PRINCIPAL_ID_BYTES]),
            6 => any::<[u8; EVM_PRINCIPAL_ID_BYTES]>().prop_map(|mut bytes| {
                if bytes == [0_u8; EVM_PRINCIPAL_ID_BYTES] {
                    bytes[0] = 1_u8;
                }
                bytes
            }),
        ]
        .prop_map(|bytes| {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
            })
            .expect("generated EvmBytes20 PrincipalId must be valid")
        })
        .boxed(),
        PrincipalIdFormDescriptor::ProtocolBytes64 => prop_oneof![
            1 => Just([0x01_u8; BYTES64_IDENTIFIER_BYTES]),
            1 => Just([0xFF_u8; BYTES64_IDENTIFIER_BYTES]),
            6 => any::<[u8; BYTES64_IDENTIFIER_BYTES]>().prop_map(|mut bytes| {
                if bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    bytes[0] = 1_u8;
                }
                bytes
            }),
        ]
        .prop_map(|bytes| {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes }),
            })
            .expect("generated ProtocolBytes64 PrincipalId must be valid")
        })
        .boxed(),
    }
}

/// Strategy emitting valid non-zero [`CompatibilitySuiteId`] values for `form`.
pub(super) fn arb_compatibility_suite_id(
    form: CompatibilitySuiteIdFormDescriptor,
) -> BoxedStrategy<CompatibilitySuiteId> {
    prop_oneof![
        1 => Just([0x01_u8; BYTES64_IDENTIFIER_BYTES]),
        1 => Just([0xFE_u8; BYTES64_IDENTIFIER_BYTES]),
        6 => any::<[u8; BYTES64_IDENTIFIER_BYTES]>().prop_map(|mut bytes| {
            if bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                bytes[0] = 1_u8;
            }
            bytes
        }),
    ]
    .prop_map(move |bytes| {
        CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
            form_descriptor: form,
            view: CompatibilitySuiteIdView { bytes },
        })
        .expect("generated CompatibilitySuiteId must be valid")
    })
    .boxed()
}

/// Strategy emitting valid `PlaintextPublic` (`CtMerkle512_4kV1`) [`MerkleRootProduct`] values.
pub(super) fn arb_binary_commitment(
    codec_kind: MerkleCodecKind,
) -> BoxedStrategy<MerkleRootProduct> {
    prop_oneof![
        1 => Just([0x01_u8; MERKLE_ROOT_BYTE_LENGTH]),
        1 => Just([0xFF_u8; MERKLE_ROOT_BYTE_LENGTH]),
        6 => any::<[u8; MERKLE_ROOT_BYTE_LENGTH]>().prop_map(|mut bytes| {
            if bytes == [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
                bytes[0] = 1_u8;
            }
            bytes
        }),
    ]
    .prop_map(move |bytes| {
        let root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes,
        })
        .expect("generated CtMerkle512_4kV1 MerkleRoot must be valid");
        MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
            form: MerkleRootForm::PlaintextPublic { codec_kind },
            view: MerkleRootView::PlaintextPublic { root },
        })
        .expect("generated PlaintextPublic MerkleRootProduct must be valid")
    })
    .boxed()
}

/// Strategy emitting valid [`FencingToken`] values covering boundaries and interior.
pub(super) fn arb_fencing_token() -> BoxedStrategy<FencingToken> {
    prop_oneof![
        1 => Just(INITIAL_FENCING_TOKEN_VALUE),
        1 => Just(u64::MAX),
        6 => INITIAL_FENCING_TOKEN_VALUE..=u64::MAX,
    ]
    .prop_map(|sequence| {
        FencingToken::try_new(FencingTokenConstructorParams { sequence })
            .expect("generated non-zero FencingToken must be valid")
    })
    .boxed()
}

/// Strategy emitting valid non-zero `32`-byte confirmation nonces.
pub(super) fn arb_confirmation_nonce() -> BoxedStrategy<[u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]> {
    prop_oneof![
        1 => Just([0x01_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
        1 => Just([0xFF_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
        6 => any::<[u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]>().prop_map(|mut bytes| {
            if bytes == [0_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES] {
                bytes[0] = 1_u8;
            }
            bytes
        }),
    ]
    .boxed()
}

/// Strategy emitting valid non-zero Unix millisecond timestamps.
pub(super) fn arb_timestamp_millis() -> BoxedStrategy<u64> {
    prop_oneof![
        1 => Just(MIN_ISSUED_AT_UNIX_MILLIS),
        1 => Just(u64::MAX),
        6 => MIN_ISSUED_AT_UNIX_MILLIS..=u64::MAX,
    ]
    .boxed()
}

/// Enumerates all closed [`LifecycleCommandFormDescriptor`] combinations deterministically.
#[must_use]
pub(super) fn all_command_forms() -> Vec<LifecycleCommandFormDescriptor> {
    let mut forms = Vec::new();
    for host_platform in LifecycleHostPlatform::ALL {
        for privilege_scope in LifecyclePrivilegeScope::ALL {
            for lock_scope in LifecycleLockScope::ALL {
                for principal_id_form in PrincipalIdFormDescriptor::ALL {
                    forms.push(LifecycleCommandFormDescriptor::SingleInstanceLock {
                        host_platform,
                        privilege_scope,
                        lock_scope,
                        principal_id_form,
                    });
                    for suite_id_form in CompatibilitySuiteIdFormDescriptor::ALL {
                        for binary_root_codec in MerkleCodecKind::ALL {
                            forms.push(LifecycleCommandFormDescriptor::DaemonService {
                                host_platform,
                                privilege_scope,
                                lock_scope,
                                principal_id_form,
                                suite_id_form,
                                binary_root_codec,
                            });
                        }
                    }
                }
            }
        }
    }
    forms
}

/// Enumerates all closed [`LifecycleAuthorizationFormDescriptor`] combinations deterministically.
#[must_use]
pub(super) fn all_authorization_forms() -> Vec<LifecycleAuthorizationFormDescriptor> {
    let mut forms = Vec::new();
    for authorization_kind in LifecycleAuthorizationKind::ALL {
        for privilege_scope in LifecyclePrivilegeScope::ALL {
            for lock_scope in LifecycleLockScope::ALL {
                for principal_id_form in PrincipalIdFormDescriptor::ALL {
                    forms.push(LifecycleAuthorizationFormDescriptor {
                        authorization_kind,
                        privilege_scope,
                        lock_scope,
                        principal_id_form,
                    });
                }
            }
        }
    }
    forms
}

/// Enumerates all closed [`LifecycleOutcomeFormDescriptor`] combinations deterministically.
#[must_use]
pub(super) fn all_outcome_forms() -> Vec<LifecycleOutcomeFormDescriptor> {
    let mut forms = Vec::new();
    for host_platform in LifecycleHostPlatform::ALL {
        for privilege_scope in LifecyclePrivilegeScope::ALL {
            for lock_scope in LifecycleLockScope::ALL {
                for principal_id_form in PrincipalIdFormDescriptor::ALL {
                    for provisional in [false, true] {
                        forms.push(LifecycleOutcomeFormDescriptor::LockOutcome {
                            host_platform,
                            privilege_scope,
                            lock_scope,
                            principal_id_form,
                            provisional,
                        });
                        for suite_id_form in CompatibilitySuiteIdFormDescriptor::ALL {
                            for binary_root_codec in MerkleCodecKind::ALL {
                                forms.push(LifecycleOutcomeFormDescriptor::ServiceOutcome {
                                    host_platform,
                                    privilege_scope,
                                    lock_scope,
                                    principal_id_form,
                                    suite_id_form,
                                    binary_root_codec,
                                    provisional,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    forms
}

/// Multi-sample seeded `proptest` form builder emitting valid [`LifecycleCommandProduct`] values for `form`.
pub fn arb_lifecycle_command_product_for_form(
    form: LifecycleCommandFormDescriptor,
) -> BoxedStrategy<LifecycleCommandProduct> {
    match form {
        LifecycleCommandFormDescriptor::SingleInstanceLock {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
        } => {
            let lease_ttl = prop_oneof![
                1 => Just(MIN_LIFECYCLE_LEASE_TTL_MILLIS),
                1 => Just(MAX_LIFECYCLE_LEASE_TTL_MILLIS),
                6 => MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS,
            ];
            (
                proptest::sample::select(LOCK_OPERATIONS.to_vec()),
                arb_principal_id(principal_id_form),
                arb_lifecycle_unit_name(),
                arb_fencing_token(),
                lease_ttl,
            )
                .prop_map(
                    move |(
                        operation,
                        owner_principal,
                        service_unit_id,
                        fencing_token,
                        lease_ttl_millis,
                    )| {
                        LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
                            form_descriptor: form,
                            view: LifecycleCommandView::SingleInstanceLock(
                                LifecycleLockCommandView {
                                    operation,
                                    host_platform,
                                    privilege_scope,
                                    lock_scope,
                                    owner_principal,
                                    service_unit_id,
                                    fencing_token,
                                    lease_ttl_millis,
                                },
                            ),
                        })
                        .expect("valid SingleInstanceLock command encoding must succeed")
                    },
                )
                .boxed()
        }
        LifecycleCommandFormDescriptor::DaemonService {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            suite_id_form,
            binary_root_codec,
        } => {
            let deadline = prop_oneof![
                1 => Just(MIN_LIFECYCLE_DEADLINE_MILLIS),
                1 => Just(MAX_LIFECYCLE_DEADLINE_MILLIS),
                6 => MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS,
            ];
            (
                proptest::sample::select(SERVICE_OPERATIONS.to_vec()),
                arb_principal_id(principal_id_form),
                arb_lifecycle_unit_name(),
                arb_compatibility_suite_id(suite_id_form),
                arb_binary_commitment(binary_root_codec),
                proptest::sample::select(LifecycleRestartPolicy::ALL.to_vec()),
                any::<bool>(),
                arb_fencing_token(),
                deadline,
            )
                .prop_map(
                    move |(
                        operation,
                        owner_principal,
                        service_unit_id,
                        compatibility_suite_id,
                        binary_commitment,
                        restart_policy,
                        enable_on_boot,
                        fencing_token,
                        operation_deadline_millis,
                    )| {
                        LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
                            form_descriptor: form,
                            view: LifecycleCommandView::DaemonService(
                                LifecycleServiceCommandView {
                                    operation,
                                    host_platform,
                                    privilege_scope,
                                    lock_scope,
                                    owner_principal,
                                    service_unit_id,
                                    compatibility_suite_id,
                                    binary_commitment,
                                    restart_policy,
                                    enable_on_boot,
                                    fencing_token,
                                    operation_deadline_millis,
                                },
                            ),
                        })
                        .expect("valid DaemonService command encoding must succeed")
                    },
                )
                .boxed()
        }
    }
}

/// Multi-sample seeded `proptest` form builder spanning all closed [`LifecycleCommandFormDescriptor`] variants.
pub fn arb_lifecycle_command_product() -> BoxedStrategy<LifecycleCommandProduct> {
    proptest::sample::select(all_command_forms())
        .prop_flat_map(arb_lifecycle_command_product_for_form)
        .boxed()
}

/// Multi-sample seeded `proptest` form builder emitting valid [`SingleUseLifecycleAuthorizationProduct`] values for `form`.
pub fn arb_single_use_lifecycle_authorization_for_form(
    form: LifecycleAuthorizationFormDescriptor,
) -> BoxedStrategy<SingleUseLifecycleAuthorizationProduct> {
    (
        arb_principal_id(form.principal_id_form),
        arb_lifecycle_unit_name(),
        arb_confirmation_nonce(),
        arb_fencing_token(),
        arb_timestamp_millis(),
    )
        .prop_map(
            move |(
                owner_principal,
                service_unit_id,
                confirmation_nonce,
                minimum_fencing_token,
                issued_at_unix_millis,
            )| {
                SingleUseLifecycleAuthorizationProduct::try_new(
                    SingleUseLifecycleAuthorizationConstructorParams {
                        form_descriptor: form,
                        view: LifecycleAuthorizationView {
                            authorization_kind: form.authorization_kind,
                            privilege_scope: form.privilege_scope,
                            lock_scope: form.lock_scope,
                            owner_principal,
                            service_unit_id,
                            confirmation_nonce,
                            minimum_fencing_token,
                            issued_at_unix_millis,
                        },
                    },
                )
                .expect("valid SingleUseLifecycleAuthorizationProduct encoding must succeed")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` form builder spanning all closed [`LifecycleAuthorizationFormDescriptor`] variants.
pub fn arb_single_use_lifecycle_authorization()
-> BoxedStrategy<SingleUseLifecycleAuthorizationProduct> {
    proptest::sample::select(all_authorization_forms())
        .prop_flat_map(arb_single_use_lifecycle_authorization_for_form)
        .boxed()
}

pub use super::mock_proptest_outcomes::{
    arb_lifecycle_outcome_product, arb_lifecycle_outcome_product_for_form,
    arb_related_lifecycle_input_pair,
};
