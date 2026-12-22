//! Coverage-guided `libfuzzer-sys` fuzz target exercising the public and `test-support` surface of `claim_verifier_port::declaration` across all thirteen closed identifier boundary admissions and all nine value, operational-bounds, plan-parameter, and member-declaration constructors (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).

#![no_main]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use claim_verifier_port::declaration::{
    CalldataVerifierPublicKey, CalldataVerifierPublicKeyConstructorParams,
    ClaimSetEstablishmentPolicy, ClaimVerifierCrashRepetitionMode, ClaimVerifierDeclarationSetSlot,
    ClaimVerifierDomain, ClaimVerifierFinalityMode, ClaimVerifierIdentifier,
    ClaimVerifierMemberDeclaration, ClaimVerifierMemberDeclarationConstructorParamsOverrides,
    ClaimVerifierOperationalBounds, ClaimVerifierOperationalBoundsConstructorParams,
    ClaimVerifierOperationKind, ClaimVerifierPlanParams,
    ClaimVerifierPlanParamsConstructorParamsOverrides, ClaimVerifierSlotRelation,
    ClaimVerifierTransientFailureKind, ClaimVerifierUpstreamTargetConstructorParams,
    ClaimVerifierUpstreamTargetDescriptor, ClaimVerifierVoucherVersion, VerifierKeyFormDescriptor,
    VerifierKeyRecord, VerifierKeyRecordConstructorParams, VerifierKeySet,
    VerifierKeySetConstructorParams, VerifierKeyStatus, VerifierKeyValidityWindow,
    VerifierKeyValidityWindowConstructorParams, VoucherDeduplicationIdentity,
    VoucherDeduplicationIdentityConstructorParams, VoucherReplayKeyingPolicy,
    arb_malformed_claim_verifier_declaration_input,
    build_claim_verifier_member_declaration_constructor_params,
    build_claim_verifier_plan_params_constructor_params, build_verifier_key_validity_window,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    VoucherNonceConstructorParamsOverrides, build_caip2_chain_id, build_voucher_nonce,
};
use protocol_products::key_commitment::SignatureSchemeId;

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x53_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn fill_bytes64(data: &[u8], offset: usize) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    for (i, slot) in out.iter_mut().enumerate() {
        if let Some(&b) = data.get(offset.saturating_add(i)) {
            *slot = b;
        }
    }
    out
}

fn read_u64_le(data: &[u8], offset: usize) -> u64 {
    let mut buf = [0_u8; 8];
    for (i, slot) in buf.iter_mut().enumerate() {
        if let Some(&b) = data.get(offset.saturating_add(i)) {
            *slot = b;
        }
    }
    u64::from_le_bytes(buf)
}

macro_rules! check_closed_wire_codes {
    ($byte:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_wire_code($byte) {
                assert_eq!(variant.wire_code(), $byte);
                assert_eq!($ty::try_from($byte), Ok(variant));
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($text:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_name($text) {
                assert_eq!(variant.name(), $text);
                assert_eq!($ty::try_from($text), Ok(variant));
            }
        )*
    };
}

fn exercise_slice(data: &[u8]) {
    for &byte in data.iter().take(32) {
        check_closed_wire_codes!(
            byte,
            [
                ClaimVerifierDomain,
                ClaimVerifierIdentifier,
                ClaimVerifierOperationKind,
                ClaimVerifierVoucherVersion,
                VerifierKeyStatus,
                VerifierKeyFormDescriptor,
                VoucherReplayKeyingPolicy,
                ClaimSetEstablishmentPolicy,
                ClaimVerifierSlotRelation,
                ClaimVerifierFinalityMode,
                ClaimVerifierCrashRepetitionMode,
                ClaimVerifierTransientFailureKind,
                ClaimVerifierDeclarationSetSlot,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                ClaimVerifierDomain,
                ClaimVerifierIdentifier,
                ClaimVerifierOperationKind,
                ClaimVerifierVoucherVersion,
                VerifierKeyStatus,
                VerifierKeyFormDescriptor,
                VoucherReplayKeyingPolicy,
                ClaimSetEstablishmentPolicy,
                ClaimVerifierSlotRelation,
                ClaimVerifierFinalityMode,
                ClaimVerifierCrashRepetitionMode,
                ClaimVerifierTransientFailureKind,
                ClaimVerifierDeclarationSetSlot,
            ]
        );
        let _ = ClaimVerifierUpstreamTargetDescriptor::try_new(
            ClaimVerifierUpstreamTargetConstructorParams {
                package_identifier: text.to_owned(),
                version_specifier_digest: fill_bytes64(data, 0),
                requested_max_covered_records: u32::try_from(read_u64_le(data, 0) & 0xFFFF)
                    .unwrap_or(0),
            },
        );
    }

    let valid_from = read_u64_le(data, 0);
    let valid_until = read_u64_le(data, 8);
    let window = VerifierKeyValidityWindow::try_new(VerifierKeyValidityWindowConstructorParams {
        valid_from_unix_seconds: valid_from,
        valid_until_unix_seconds: valid_until,
    })
    .unwrap_or_else(|_| build_verifier_key_validity_window(Default::default()));

    let key_form = VerifierKeyFormDescriptor::ALL[usize::from(data.first().copied().unwrap_or(0))
        .checked_rem(VerifierKeyFormDescriptor::ALL.len())
        .unwrap_or(0)];
    let scheme_id = SignatureSchemeId::ALL[usize::from(data.get(1).copied().unwrap_or(0))
        .checked_rem(SignatureSchemeId::ALL.len())
        .unwrap_or(0)];
    let status = VerifierKeyStatus::ALL[usize::from(data.get(2).copied().unwrap_or(0))
        .checked_rem(VerifierKeyStatus::ALL.len())
        .unwrap_or(0)];

    if let Ok(record) = VerifierKeyRecord::try_new(VerifierKeyRecordConstructorParams {
        verifier_key_id: fill_bytes64(data, 0),
        key_form,
        scheme_id,
        key_commitment: fill_bytes64(data, 16),
        status,
        validity_window: window,
    }) {
        let _ = VerifierKeySet::try_new(VerifierKeySetConstructorParams {
            records: vec![record, record],
        });
    } else {
        let _ = VerifierKeySet::try_new(VerifierKeySetConstructorParams {
            records: Vec::new(),
        });
    }

    let namespace = Caip2ChainNamespace::ALL[usize::from(data.get(3).copied().unwrap_or(0))
        .checked_rem(Caip2ChainNamespace::ALL.len())
        .unwrap_or(0)];
    let principal_form =
        PrincipalIdFormDescriptor::ALL[usize::from(data.get(4).copied().unwrap_or(0))
            .checked_rem(PrincipalIdFormDescriptor::ALL.len())
            .unwrap_or(0)];
    let _ = VoucherDeduplicationIdentity::try_new(VoucherDeduplicationIdentityConstructorParams {
        chain_id: build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(namespace),
            chain_id: Some(read_u64_le(data, 0).max(1)),
        }),
        registry_contract: build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(principal_form),
            view: None,
        }),
        verifier_key_id: fill_bytes64(data, 0),
        voucher_nonce: build_voucher_nonce(VoucherNonceConstructorParamsOverrides {
            replay_mode: None,
            nonce: Some(read_u64_le(data, 8).max(1)),
        }),
    });

    let _ = CalldataVerifierPublicKey::try_new(CalldataVerifierPublicKeyConstructorParams {
        verifier_key_id: fill_bytes64(data, 0),
        scheme_id,
        public_key_bytes: data.to_vec(),
    });

    let _ = ClaimVerifierOperationalBounds::try_new(ClaimVerifierOperationalBoundsConstructorParams {
        max_call_deadline_millis: read_u64_le(data, 0),
        max_retry_attempts: data.get(5).copied().unwrap_or(0),
        retryable_failures: BTreeSet::new(),
        max_covered_escrow_records: u32::from(data.get(6).copied().unwrap_or(0)),
        max_verifier_keys_per_query: u16::from(data.get(7).copied().unwrap_or(0)),
        max_proof_material_bytes: data.len(),
        max_upstream_target_bytes: usize::from(data.get(8).copied().unwrap_or(0)),
    });

    let _ = ClaimVerifierPlanParams::try_new(build_claim_verifier_plan_params_constructor_params(
        ClaimVerifierPlanParamsConstructorParamsOverrides {
            max_voucher_ttl_seconds: Some(read_u64_le(data, 0)),
            call_deadline_millis: Some(read_u64_le(data, 8)),
            max_retry_attempts: Some(data.get(9).copied().unwrap_or(0)),
            ..Default::default()
        },
    ));

    let _ = ClaimVerifierMemberDeclaration::try_new(
        build_claim_verifier_member_declaration_constructor_params(
            ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                accepted_proof_material_forms: Some(BTreeSet::from([
                    SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: data.len(),
                        },
                    },
                ])),
                performs_irreversible_side_effect: Some(
                    data.first().copied().unwrap_or(0) & 1 == 1,
                ),
                refusal_can_follow_own_effect: Some(data.get(1).copied().unwrap_or(0) & 1 == 1),
                ..Default::default()
            },
        ),
    );
}

fuzz_target!(|data: &[u8]| {
    exercise_slice(data);
    let seed = derive_seed_32(data);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    if let Ok(tree) = arb_malformed_claim_verifier_declaration_input().new_tree(&mut runner) {
        exercise_slice(&tree.current());
    }
});
