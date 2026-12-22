//! Multi-sample deterministic seeded `proptest` valid-form builders and shrinking malformed boundary-input generator for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use proptest::collection::{btree_set, vec as prop_vec};
use proptest::prelude::{Just, Strategy, any, prop_oneof};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_evm_bytes20_principal_view, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimProofClassIdentifier,
    ClaimVoucherFormDescriptor, VoucherNonceConstructorParamsOverrides, build_caip2_chain_id,
    build_voucher_nonce,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};

use super::interface::{
    ClaimSetEstablishmentPolicy, ClaimVerifierCrashRepetitionMode, ClaimVerifierFinalityMode,
    ClaimVerifierIdentifier, ClaimVerifierOperationKind, ClaimVerifierSlotRelation,
    ClaimVerifierTransientFailureKind, ClaimVerifierVoucherVersion, MAX_CALL_DEADLINE_MILLIS,
    MAX_COVERED_ESCROW_RECORDS, MAX_PROOF_MATERIAL_BYTES, MAX_RETRY_ATTEMPTS,
    MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES, MAX_VERIFIER_KEYS_PER_QUERY, MAX_VOUCHER_TTL_SECONDS,
    MIN_CALL_DEADLINE_MILLIS, MIN_COVERED_ESCROW_RECORDS, MIN_PROOF_MATERIAL_BYTES,
    MIN_UNIX_TIMESTAMP_SECONDS, MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES, MIN_VERIFIER_KEYS_PER_QUERY,
    MIN_VOUCHER_TTL_SECONDS, VerifierKeyFormDescriptor, VerifierKeyStatus,
    VoucherReplayKeyingPolicy,
};
use super::interface_error::{
    ClaimVerifierMemberDeclarationStrategy, ClaimVerifierPlanParamsStrategy,
    MalformedDeclarationInputStrategy, VerifierKeyRecordStrategy, VerifierKeySetStrategy,
    VoucherDeduplicationIdentityStrategy,
};
use super::interface_records::{
    ClaimVerifierMemberDeclaration, ClaimVerifierMemberDeclarationConstructorParams,
    ClaimVerifierOperationalBounds, ClaimVerifierOperationalBoundsConstructorParams,
    ClaimVerifierPlanParams, ClaimVerifierPlanParamsConstructorParams, VerifierKeyRecord,
    VerifierKeyRecordConstructorParams, VerifierKeySet, VerifierKeySetConstructorParams,
    VerifierKeyValidityWindow, VerifierKeyValidityWindowConstructorParams,
    VoucherDeduplicationIdentity, VoucherDeduplicationIdentityConstructorParams,
};

fn arb_nonzero_bytes64() -> proptest::prelude::BoxedStrategy<[u8; BYTES64_IDENTIFIER_BYTES]> {
    (
        1_u8..=u8::MAX,
        0_usize..BYTES64_IDENTIFIER_BYTES,
        any::<u8>(),
    )
        .prop_map(|(nonzero, idx, fill)| {
            let mut bytes = [fill; BYTES64_IDENTIFIER_BYTES];
            bytes[idx] = nonzero;
            bytes
        })
        .boxed()
}

fn arb_nonzero_bytes20() -> proptest::prelude::BoxedStrategy<[u8; EVM_PRINCIPAL_ID_BYTES]> {
    (1_u8..=u8::MAX, 0_usize..EVM_PRINCIPAL_ID_BYTES, any::<u8>())
        .prop_map(|(nonzero, idx, fill)| {
            let mut bytes = [fill; EVM_PRINCIPAL_ID_BYTES];
            bytes[idx] = nonzero;
            bytes
        })
        .boxed()
}

fn arb_validity_window() -> proptest::prelude::BoxedStrategy<VerifierKeyValidityWindow> {
    let start_strat = prop_oneof![
        Just(MIN_UNIX_TIMESTAMP_SECONDS),
        Just(1_700_000_000_u64),
        MIN_UNIX_TIMESTAMP_SECONDS..=u64::MAX.saturating_sub(2),
    ];
    start_strat
        .prop_flat_map(|start| {
            let max_delta = u64::MAX
                .saturating_sub(start)
                .min(86_400_u64.saturating_mul(365));
            let delta_strat = prop_oneof![Just(1_u64), Just(max_delta), 1_u64..=max_delta,];
            (Just(start), delta_strat)
        })
        .prop_map(|(start, delta)| {
            VerifierKeyValidityWindow::try_new(VerifierKeyValidityWindowConstructorParams {
                valid_from_unix_seconds: start,
                valid_until_unix_seconds: start.saturating_add(delta),
            })
            .expect("generated validity window satisfies strictly ordered non-zero bounds")
        })
        .boxed()
}

fn arb_key_form_and_scheme()
-> proptest::prelude::BoxedStrategy<(VerifierKeyFormDescriptor, SignatureSchemeId)> {
    prop_oneof![
        Just((
            VerifierKeyFormDescriptor::MlDsa87Primary,
            SignatureSchemeId::MlDsa87,
        )),
        proptest::sample::select(vec![
            SignatureSchemeId::Ed25519,
            SignatureSchemeId::Secp256k1,
            SignatureSchemeId::EcdsaP256,
            SignatureSchemeId::EcdsaP384,
        ])
        .prop_map(|scheme| (VerifierKeyFormDescriptor::BaseDualClassical, scheme)),
        proptest::sample::select(SignatureSchemeId::ALL.to_vec())
            .prop_map(|scheme| (VerifierKeyFormDescriptor::BoundSchemeAlternate, scheme)),
    ]
    .boxed()
}

/// Multi-sample `proptest` strategy emitting valid [`VerifierKeyRecord`] instances across every key form, admitted scheme, lifecycle status, and validity window extreme.
pub fn arb_verifier_key_record() -> VerifierKeyRecordStrategy {
    (
        arb_nonzero_bytes64(),
        arb_key_form_and_scheme(),
        arb_nonzero_bytes64(),
        proptest::sample::select(VerifierKeyStatus::ALL.to_vec()),
        arb_validity_window(),
    )
        .prop_map(
            |(verifier_key_id, (key_form, scheme_id), key_commitment, status, validity_window)| {
                VerifierKeyRecord::try_new(VerifierKeyRecordConstructorParams {
                    verifier_key_id,
                    key_form,
                    scheme_id,
                    key_commitment,
                    status,
                    validity_window,
                })
                .expect("generated VerifierKeyRecord satisfies key-form and non-zero invariants")
            },
        )
        .boxed()
}

/// Multi-sample `proptest` strategy emitting valid [`VerifierKeySet`] instances with distinct key IDs across boundary and interior sizes.
pub fn arb_verifier_key_set() -> VerifierKeySetStrategy {
    prop_vec(arb_verifier_key_record(), 1..=8)
        .prop_map(|mut records| {
            for (index, record) in records.iter_mut().enumerate() {
                let mut distinct_id = *record.verifier_key_id();
                distinct_id[0] = u8::try_from(index).unwrap_or(0_u8).saturating_add(1_u8);
                distinct_id[1] = distinct_id[1].max(1_u8);
                *record = VerifierKeyRecord::try_new(VerifierKeyRecordConstructorParams {
                    verifier_key_id: distinct_id,
                    key_form: record.key_form(),
                    scheme_id: record.scheme_id(),
                    key_commitment: *record.key_commitment(),
                    status: record.status(),
                    validity_window: record.validity_window(),
                })
                .expect("distinct-ID key record remains valid");
            }
            VerifierKeySet::try_new(VerifierKeySetConstructorParams { records })
                .expect("distinct-ID non-empty key records form a valid VerifierKeySet")
        })
        .boxed()
}

/// Multi-sample `proptest` strategy emitting valid [`VoucherDeduplicationIdentity`] instances across both `Eip155` and `ChainPq` namespaces and exact nonce/chain bounds.
pub fn arb_voucher_deduplication_identity() -> VoucherDeduplicationIdentityStrategy {
    let chain_num = prop_oneof![
        Just(1_u64),
        Just(8_453_u64),
        Just(512_001_u64),
        Just(u64::MAX),
        1_u64..=u64::MAX,
    ];
    let nonce_num = prop_oneof![Just(1_u64), Just(u64::MAX), 1_u64..=u64::MAX];
    prop_oneof![
        (
            chain_num.clone(),
            arb_nonzero_bytes20(),
            arb_nonzero_bytes64(),
            nonce_num.clone(),
        )
            .prop_map(|(chain_id, evm_bytes, verifier_key_id, nonce)| {
                VoucherDeduplicationIdentity::try_new(
                    VoucherDeduplicationIdentityConstructorParams {
                        chain_id: build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::Eip155),
                            chain_id: Some(chain_id),
                        }),
                        registry_contract: build_principal_id(
                            PrincipalIdConstructorParamsOverrides {
                                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                                view: Some(PrincipalIdView::EvmBytes20(
                                    build_evm_bytes20_principal_view(
                                        EvmBytes20PrincipalViewOverrides {
                                            bytes: Some(evm_bytes),
                                        },
                                    ),
                                )),
                            },
                        ),
                        verifier_key_id,
                        voucher_nonce: build_voucher_nonce(
                            VoucherNonceConstructorParamsOverrides {
                                replay_mode: None,
                                nonce: Some(nonce),
                            },
                        ),
                    },
                )
                .expect("generated Eip155 VoucherDeduplicationIdentity is valid")
            }),
        (
            chain_num,
            arb_nonzero_bytes64(),
            arb_nonzero_bytes64(),
            nonce_num,
        )
            .prop_map(|(chain_id, proto_bytes, verifier_key_id, nonce)| {
                VoucherDeduplicationIdentity::try_new(
                    VoucherDeduplicationIdentityConstructorParams {
                        chain_id: build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(chain_id),
                        }),
                        registry_contract: build_principal_id(
                            PrincipalIdConstructorParamsOverrides {
                                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                                view: Some(PrincipalIdView::ProtocolBytes64(
                                    build_protocol_bytes64_principal_view(
                                        ProtocolBytes64PrincipalViewOverrides {
                                            bytes: Some(proto_bytes),
                                        },
                                    ),
                                )),
                            },
                        ),
                        verifier_key_id,
                        voucher_nonce: build_voucher_nonce(
                            VoucherNonceConstructorParamsOverrides {
                                replay_mode: None,
                                nonce: Some(nonce),
                            },
                        ),
                    },
                )
                .expect("generated ChainPq VoucherDeduplicationIdentity is valid")
            }),
    ]
    .boxed()
}

/// Multi-sample `proptest` strategy emitting valid [`ClaimVerifierPlanParams`] instances across every operation, chain namespace, TLS profile, proof-class subset, and exact TTL/deadline/retry bounds.
pub fn arb_claim_verifier_plan_params() -> ClaimVerifierPlanParamsStrategy {
    let ttl_strat = prop_oneof![
        Just(MIN_VOUCHER_TTL_SECONDS),
        Just(MAX_VOUCHER_TTL_SECONDS),
        MIN_VOUCHER_TTL_SECONDS..=MAX_VOUCHER_TTL_SECONDS,
    ];
    let deadline_strat = prop_oneof![
        Just(MIN_CALL_DEADLINE_MILLIS),
        Just(MAX_CALL_DEADLINE_MILLIS),
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
    ];
    let retry_strat = prop_oneof![
        Just(0_u8),
        Just(MAX_RETRY_ATTEMPTS),
        0_u8..=MAX_RETRY_ATTEMPTS
    ];
    (
        proptest::sample::select(ClaimVerifierOperationKind::ALL.to_vec()),
        proptest::sample::select(Caip2ChainNamespace::ALL.to_vec()),
        prop_oneof![
            Just(1_u64),
            Just(8_453_u64),
            Just(512_001_u64),
            1_u64..=1_000_000_u64
        ],
        proptest::sample::select(TlsProfileDescriptorFormDescriptor::ALL.to_vec()),
        btree_set(
            proptest::sample::select(ClaimProofClassIdentifier::ALL.to_vec()),
            1..=2,
        ),
        any::<bool>(),
        any::<bool>(),
        ttl_strat,
        deadline_strat,
        retry_strat,
    )
        .prop_map(
            |(
                operation_kind,
                namespace,
                chain_id,
                required_tls_profile_form,
                admitted_proof_classes,
                include_alternate_key_form,
                allow_rotated_keys_for_verification,
                max_voucher_ttl_seconds,
                call_deadline_millis,
                max_retry_attempts,
            )| {
                let mut admitted_verifier_key_forms =
                    BTreeSet::from([VerifierKeyFormDescriptor::MlDsa87Primary]);
                match namespace {
                    Caip2ChainNamespace::Eip155 => {
                        admitted_verifier_key_forms
                            .insert(VerifierKeyFormDescriptor::BaseDualClassical);
                    }
                    Caip2ChainNamespace::ChainPq => {}
                }
                if include_alternate_key_form {
                    admitted_verifier_key_forms
                        .insert(VerifierKeyFormDescriptor::BoundSchemeAlternate);
                }
                ClaimVerifierPlanParams::try_new(ClaimVerifierPlanParamsConstructorParams {
                    member_id: ClaimVerifierIdentifier::Attestor,
                    operation_kind,
                    caip2_chain_id: build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(namespace),
                        chain_id: Some(chain_id),
                    }),
                    required_voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
                    required_tls_profile_form,
                    admitted_proof_classes,
                    admitted_verifier_key_forms,
                    allow_rotated_keys_for_verification,
                    max_voucher_ttl_seconds,
                    call_deadline_millis,
                    max_retry_attempts,
                })
                .expect("generated ClaimVerifierPlanParams satisfy plan invariants")
            },
        )
        .boxed()
}

/// Multi-sample `proptest` strategy emitting valid [`ClaimVerifierMemberDeclaration`] instances across coherent voucher/namespace/principal/key/scheme subsets and operational bound extremes.
pub fn arb_claim_verifier_member_declaration() -> ClaimVerifierMemberDeclarationStrategy {
    let ops = btree_set(
        proptest::sample::select(ClaimVerifierOperationKind::ALL.to_vec()),
        1..=3,
    );
    let vouchers = btree_set(
        proptest::sample::select(ClaimVoucherFormDescriptor::ALL.to_vec()),
        1..=2,
    );
    let proofs = btree_set(
        proptest::sample::select(ClaimProofClassIdentifier::ALL.to_vec()),
        1..=2,
    );
    let tls_forms = btree_set(
        proptest::sample::select(TlsProfileDescriptorFormDescriptor::ALL.to_vec()),
        1..=2,
    );
    let relations = btree_set(
        proptest::sample::select(ClaimVerifierSlotRelation::ALL.to_vec()),
        1..=6,
    );
    let bounds = (
        prop_oneof![
            Just(MIN_CALL_DEADLINE_MILLIS),
            Just(MAX_CALL_DEADLINE_MILLIS),
            MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        ],
        0_u8..=MAX_RETRY_ATTEMPTS,
        btree_set(
            proptest::sample::select(ClaimVerifierTransientFailureKind::ALL.to_vec()),
            0..=3,
        ),
        prop_oneof![
            Just(MIN_COVERED_ESCROW_RECORDS),
            Just(MAX_COVERED_ESCROW_RECORDS),
            MIN_COVERED_ESCROW_RECORDS..=MAX_COVERED_ESCROW_RECORDS,
        ],
        prop_oneof![
            Just(MIN_VERIFIER_KEYS_PER_QUERY),
            Just(MAX_VERIFIER_KEYS_PER_QUERY),
            MIN_VERIFIER_KEYS_PER_QUERY..=MAX_VERIFIER_KEYS_PER_QUERY,
        ],
        prop_oneof![
            Just(MIN_PROOF_MATERIAL_BYTES),
            Just(MAX_PROOF_MATERIAL_BYTES),
            MIN_PROOF_MATERIAL_BYTES..=MAX_PROOF_MATERIAL_BYTES,
        ],
        prop_oneof![
            Just(MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES),
            Just(MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES),
            MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES..=MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES,
        ],
    )
        .prop_map(
            |(
                max_call_deadline_millis,
                max_retry_attempts,
                retryable_failures,
                max_covered_escrow_records,
                max_verifier_keys_per_query,
                max_proof_material_bytes,
                max_upstream_target_bytes,
            )| {
                ClaimVerifierOperationalBounds::try_new(
                    ClaimVerifierOperationalBoundsConstructorParams {
                        max_call_deadline_millis,
                        max_retry_attempts,
                        retryable_failures,
                        max_covered_escrow_records,
                        max_verifier_keys_per_query,
                        max_proof_material_bytes,
                        max_upstream_target_bytes,
                    },
                )
                .expect("generated operational bounds satisfy declared ceilings")
            },
        );
    (
        ops,
        vouchers,
        proofs,
        tls_forms,
        relations,
        any::<bool>(),
        any::<bool>(),
        bounds,
    )
        .prop_map(
            |(
                supported_operations,
                accepted_voucher_forms,
                accepted_proof_classes,
                accepted_tls_profile_forms,
                slot_relations,
                uses_service_varying_verifier_keys,
                can_raise_post_admission_refusal,
                operational_bounds,
            )| {
                let mut accepted_caip2_namespaces = BTreeSet::new();
                let mut accepted_principal_forms = BTreeSet::new();
                let mut accepted_verifier_key_forms =
                    BTreeSet::from([VerifierKeyFormDescriptor::MlDsa87Primary]);
                let mut required_signature_schemes = BTreeSet::from([SignatureSchemeId::MlDsa87]);

                for &voucher_form in &accepted_voucher_forms {
                    match voucher_form {
                        ClaimVoucherFormDescriptor::BaseDualSigned => {
                            accepted_caip2_namespaces.insert(Caip2ChainNamespace::Eip155);
                            accepted_principal_forms.insert(PrincipalIdFormDescriptor::EvmBytes20);
                            accepted_verifier_key_forms
                                .insert(VerifierKeyFormDescriptor::BaseDualClassical);
                            required_signature_schemes.insert(SignatureSchemeId::Ed25519);
                        }
                        ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
                            accepted_caip2_namespaces.insert(Caip2ChainNamespace::ChainPq);
                            accepted_principal_forms
                                .insert(PrincipalIdFormDescriptor::ProtocolBytes64);
                        }
                    }
                }

                let proof_len = operational_bounds
                    .max_proof_material_bytes()
                    .clamp(MIN_PROOF_MATERIAL_BYTES, MAX_PROOF_MATERIAL_BYTES);
                let accepted_proof_material_forms =
                    BTreeSet::from([SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: proof_len,
                        },
                    }]);

                ClaimVerifierMemberDeclaration::try_new(
                    ClaimVerifierMemberDeclarationConstructorParams {
                        member_id: ClaimVerifierIdentifier::Attestor,
                        supported_operations,
                        accepted_voucher_versions: ClaimVerifierVoucherVersion::ALL
                            .into_iter()
                            .collect(),
                        accepted_voucher_forms,
                        accepted_proof_classes,
                        accepted_caip2_namespaces,
                        accepted_principal_forms,
                        accepted_verifier_key_forms,
                        accepted_tls_profile_forms,
                        accepted_proof_material_forms,
                        replay_keying_policy: VoucherReplayKeyingPolicy::ExplicitVoucherNonce,
                        claim_set_policy:
                            ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification,
                        slot_relations,
                        required_signature_schemes,
                        uses_service_varying_verifier_keys,
                        performs_irreversible_side_effect: false,
                        finality_mode: ClaimVerifierFinalityMode::NonIrreversible,
                        crash_repetition_mode:
                            ClaimVerifierCrashRepetitionMode::IdempotentWithoutCustody,
                        can_raise_post_admission_refusal,
                        refusal_can_follow_own_effect: false,
                        operational_bounds,
                    },
                )
                .expect("generated ClaimVerifierMemberDeclaration satisfies invariants")
            },
        )
        .boxed()
}

/// Shrinking `proptest` generator emitting malformed untrusted boundary byte slices for fuzz seeding and unit-test refusal checks.
pub fn arb_malformed_claim_verifier_declaration_input() -> MalformedDeclarationInputStrategy {
    prop_oneof![
        Just(Vec::new()),
        Just(vec![0_u8; BYTES64_IDENTIFIER_BYTES]),
        Just(vec![0xFF_u8; 300]),
        Just(b"mock_attestor".to_vec()),
        Just(b"CT-CLAIM-VOUCHER-V2".to_vec()),
        Just(b"signature_bytes_replay".to_vec()),
        Just(b"first_finder_salt".to_vec()),
        Just(b"pkg with space".to_vec()),
        Just(b"pkg\x00ctrl".to_vec()),
        Just(vec![0xFF_u8, 0xFE_u8, 0x00_u8, 0x80_u8]),
        prop_vec(any::<u8>(), 0..=512),
    ]
    .boxed()
}
