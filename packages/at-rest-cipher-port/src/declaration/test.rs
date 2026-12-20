//! Unit tests for closed-set ordering, closed identifiers, and suite/purpose/target/context projections.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use super::interface::InternalAdmissionReturn;
use super::mock_plan_and_decl::{
    AtRestCanonicalDeclarationParamsOverrides, AtRestCipherDeclarationConstructorParamsOverrides,
    AtRestCipherPlanParamsOverrides, AtRestSealInputSlotsOverrides,
};
use super::{
    AES_256_GCM_NONCE_BYTES, AES_256_GCM_TAG_BYTES, AT_REST_AES_256_KEY_BYTES,
    AtRestCanonicalDeclarationParams, AtRestCipherDeclarationError, AtRestCipherDomain,
    AtRestCipherEncodingVersion, AtRestCipherFinalityMode, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestCipherPlanParams, AtRestCipherSuiteIdentifier,
    AtRestCiphertextFormDescriptor, AtRestCiphertextFormKind, AtRestComputedOutputForms,
    AtRestContextFormDescriptor, AtRestCrashRepetitionPolicy, AtRestCustodyPurpose,
    AtRestDeclarationConformanceCheck, AtRestErasureReason, AtRestErasureReceiptFormDescriptor,
    AtRestErasureReceiptFormKind, AtRestInnerDependencyKind, AtRestInputSlotForms,
    AtRestKeyBindingMode, AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind,
    AtRestSlotRelationRule, DeviceCustodyRole, MAX_AT_REST_CONTEXT_ENCODED_BYTES,
    MIN_AT_REST_CONTEXT_ENCODED_BYTES, PlaintextByteBounds,
    build_at_rest_canonical_declaration_params, build_at_rest_cipher_declaration,
    build_at_rest_cipher_plan_params, build_at_rest_erase_input_slots,
    build_at_rest_open_input_slots, build_at_rest_seal_input_slots,
};

fn assert_strictly_ascending_closed_set<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    wire_code_fn: Option<fn(T) -> u8>,
) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        if let Some(code_fn) = wire_code_fn {
            assert!(code_fn(pair[0]) > 0);
            assert!(code_fn(pair[0]) < code_fn(pair[1]));
        }
    }
    if let (Some(&first), Some(code_fn)) = (all.first(), wire_code_fn) {
        assert!(code_fn(first) > 0);
    }
    let reversed: Vec<T> = all.iter().copied().rev().collect();
    let ordered_set: BTreeSet<T> = reversed.into_iter().collect();
    let collected: Vec<T> = ordered_set.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
}

fn assert_strictly_ascending_variants<T: Copy + Ord + std::fmt::Debug>(variants: &[T]) {
    for pair in variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
}

fn assert_wire_code_domain<T>(
    all: &[T],
    domain: AtRestCipherDomain,
    wire_code_fn: fn(T) -> u8,
    admit_fn: fn(u8) -> InternalAdmissionReturn<T>,
) where
    T: Copy + Eq + std::fmt::Debug + TryFrom<u8, Error = AtRestCipherDeclarationError>,
{
    for &variant in all {
        let code = wire_code_fn(variant);
        assert!(code > 0);
        assert_eq!(admit_fn(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }
    assert_eq!(
        admit_fn(0_u8),
        Err(AtRestCipherDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        admit_fn(0xFE_u8),
        Err(AtRestCipherDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0xFE_u8,
        })
    );
}

fn assert_name_domain<T>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    admit_fn: fn(&str) -> InternalAdmissionReturn<T>,
) where
    T: Copy + Eq + std::fmt::Debug + for<'a> TryFrom<&'a str, Error = AtRestCipherDeclarationError>,
{
    let names: BTreeSet<&'static str> = all.iter().map(|&variant| name_fn(variant)).collect();
    assert_eq!(names.len(), all.len());
    for &variant in all {
        let spelling = name_fn(variant);
        assert_eq!(admit_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
    }
}

macro_rules! assert_name_domain {
    ($ty:ty) => {
        assert_name_domain(&<$ty>::ALL, <$ty>::name, <$ty>::try_from_name);
    };
}

macro_rules! assert_ascending_wire_set {
    ($ty:ty) => {
        assert_strictly_ascending_closed_set(&<$ty>::ALL, Some(<$ty>::wire_code));
    };
}

macro_rules! assert_wire_domain {
    ($ty:ty, $domain:ident) => {
        assert_wire_code_domain(
            &<$ty>::ALL,
            AtRestCipherDomain::$domain,
            <$ty>::wire_code,
            <$ty>::try_from_wire_code,
        );
    };
}

/// Covers: CR-07@v4, IW-05@v4, BRANCH-CLOSED-SET-ORDER@v3
/// Contract: every closed set and ordered declaration parameter struct in declaration orders strictly in ascending declaration and wire_code order under derived Ord and BTreeSet.
/// Arrange: ALL slices of every closed identifier (including two-variant AtRestInnerDependencyKind [ProcessEntropy, ProcessClock]), AtRestContextFormDescriptor, AtRestDeclarationConformanceCheck, AtRestCanonicalDeclarationParams, and every declared variant plus single-field variations of parameterized descriptors and slot bundles.
/// Act: compare adjacent ALL pairs, reversed BTreeSet collection, canonical declaration params set deduplication, and parameterized variant and single-field ordering.
/// Assert: every ALL slice is strictly ascending under Ord and wire_code, AtRestInnerDependencyKind::ALL equals [ProcessEntropy, ProcessClock], reversed BTreeSet reproduces ALL, AtRestCanonicalDeclarationParams orders deterministically in BTreeSet, and every parameterized closed set orders strictly across all declared variants and single-field differences.
#[test]
fn closed_sets_order_strictly_by_all_wire_code_and_variant_fields() {
    // Arrange
    let suite = AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag;
    let pt_small = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 16,
        },
    };
    let pt_large = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
    };
    let pt_deploy = AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
        deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let pt_cred_multi = AtRestPlaintextFormDescriptor::DecryptedCredential {
        credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
        single_use: false,
    };
    let pt_cred_single = AtRestPlaintextFormDescriptor::DecryptedCredential {
        credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
        single_use: true,
    };
    let pt_variants = [
        pt_small,
        AtRestPlaintextFormDescriptor::SingleUseBuffer {
            single_use_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                },
            },
        },
        AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
            key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
        },
        AtRestPlaintextFormDescriptor::IssuanceSecret {
            issuance_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
        },
        pt_deploy,
        AtRestPlaintextFormDescriptor::SignedIntent {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
        },
        AtRestPlaintextFormDescriptor::ClaimVoucher {
            voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
        },
        pt_cred_multi,
        AtRestPlaintextFormDescriptor::ReissueWitness {
            witness_form: ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
        },
        AtRestPlaintextFormDescriptor::EncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
            single_use: false,
        },
        AtRestPlaintextFormDescriptor::PieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            single_use: false,
        },
        AtRestPlaintextFormDescriptor::WrapCoins {
            wrap_coins_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
        },
    ];
    let ct_keyring = AtRestCiphertextFormDescriptor::HolderKeyringBlob {
        suite,
        context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        plaintext_form: pt_small,
    };
    let ct_keyring_pq = AtRestCiphertextFormDescriptor::HolderKeyringBlob {
        suite,
        context_form: AtRestContextFormDescriptor::HolderKeyringRootPq,
        plaintext_form: pt_small,
    };
    let ct_variants = [
        ct_keyring,
        AtRestCiphertextFormDescriptor::InFlightLeaseRecord {
            suite,
            context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
            plaintext_form: pt_deploy,
        },
        AtRestCiphertextFormDescriptor::SettledOutcomeRecordSlot {
            suite,
            context_form: AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm,
            plaintext_form: pt_large,
        },
        AtRestCiphertextFormDescriptor::PairwiseEnvelopeSyncPayload {
            suite,
            context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: 32,
                },
            },
        },
    ];
    let er_keyring = AtRestErasureReceiptFormDescriptor::resolve(
        suite,
        AtRestContextFormDescriptor::HolderKeyringRootEvm,
    );
    let er_keyring_pq = AtRestErasureReceiptFormDescriptor::resolve(
        suite,
        AtRestContextFormDescriptor::HolderKeyringRootPq,
    );
    let er_variants = [
        er_keyring,
        AtRestErasureReceiptFormDescriptor::resolve(
            suite,
            AtRestContextFormDescriptor::InFlightLeaseEvm,
        ),
        AtRestErasureReceiptFormDescriptor::resolve(
            suite,
            AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm,
        ),
        AtRestErasureReceiptFormDescriptor::resolve(
            suite,
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
        ),
    ];
    let plan_seal: AtRestCipherPlanParams = build_at_rest_cipher_plan_params(Default::default());
    let plan_open = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        operation: Some(AtRestCipherOperation::Open),
        ..Default::default()
    });
    let slots_seal = AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(Default::default()));
    let seal_pq_inner = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(AtRestContextFormDescriptor::HolderKeyringRootPq),
        ..Default::default()
    });
    let slots_seal_pq = AtRestInputSlotForms::Seal(seal_pq_inner);
    let slots_open = AtRestInputSlotForms::Open(build_at_rest_open_input_slots(Default::default()));
    let slots_erase =
        AtRestInputSlotForms::Erase(build_at_rest_erase_input_slots(Default::default()));
    let slot_variants = [slots_seal, slots_open, slots_erase];
    let out_ct = AtRestComputedOutputForms::SealedCiphertext {
        ciphertext_form: ct_keyring,
    };
    let out_pt = AtRestComputedOutputForms::OpenedPlaintext {
        plaintext_form: pt_small,
    };
    let out_pt_large = AtRestComputedOutputForms::OpenedPlaintext {
        plaintext_form: pt_large,
    };
    let out_er = AtRestComputedOutputForms::ErasureConfirmed {
        erasure_receipt_form: er_keyring,
    };
    let out_variants = [out_ct, out_pt, out_er];
    let decl_low =
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            max_plaintext_bytes: Some(300_000),
            ..Default::default()
        });
    let decl_high = build_at_rest_cipher_declaration(Default::default());
    let canonical_params_a: AtRestCanonicalDeclarationParams =
        build_at_rest_canonical_declaration_params(Default::default());
    let canonical_params_b =
        build_at_rest_canonical_declaration_params(AtRestCanonicalDeclarationParamsOverrides {
            identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
        });
    let canonical_params_set = BTreeSet::from([canonical_params_a, canonical_params_b]);

    // Act
    assert_ascending_wire_set!(AtRestCipherDomain);
    assert_ascending_wire_set!(AtRestCipherEncodingVersion);
    assert_ascending_wire_set!(AtRestCipherIdentifier);
    assert_ascending_wire_set!(AtRestCipherSuiteIdentifier);
    assert_ascending_wire_set!(AtRestCipherOperation);
    assert_ascending_wire_set!(DeviceCustodyRole);
    assert_ascending_wire_set!(AtRestCustodyPurpose);
    assert_ascending_wire_set!(AtRestKeyBindingMode);
    assert_ascending_wire_set!(AtRestPlaintextTargetKind);
    assert_ascending_wire_set!(AtRestErasureReason);
    assert_ascending_wire_set!(AtRestCipherFinalityMode);
    assert_ascending_wire_set!(AtRestCrashRepetitionPolicy);
    assert_ascending_wire_set!(AtRestSlotRelationRule);
    assert_ascending_wire_set!(AtRestInnerDependencyKind);
    assert_ascending_wire_set!(AtRestCiphertextFormKind);
    assert_ascending_wire_set!(AtRestErasureReceiptFormKind);
    assert_ascending_wire_set!(AtRestContextFormDescriptor);
    assert_strictly_ascending_closed_set(&AtRestDeclarationConformanceCheck::ALL, None);
    assert_strictly_ascending_variants(&pt_variants);
    assert_strictly_ascending_variants(&ct_variants);
    assert_strictly_ascending_variants(&er_variants);
    assert_strictly_ascending_variants(&slot_variants);
    assert_strictly_ascending_variants(&out_variants);

    // Assert
    assert!(pt_small < pt_large);
    assert!(pt_cred_multi < pt_cred_single);
    assert!(ct_keyring < ct_keyring_pq);
    assert!(er_keyring < er_keyring_pq);
    assert!(plan_seal < plan_open);
    assert!(slots_seal < slots_seal_pq);
    assert!(out_pt < out_pt_large);
    assert!(decl_low < decl_high);
    assert_eq!(
        AtRestInnerDependencyKind::ALL,
        [
            AtRestInnerDependencyKind::ProcessEntropy,
            AtRestInnerDependencyKind::ProcessClock,
        ]
    );
    assert_eq!(canonical_params_set.len(), 1);
    assert!(canonical_params_a <= canonical_params_b);
} // closed_sets_order_strictly_by_all_wire_code_and_variant_fields

/// Covers: CR-07@v4, IW-05@v4, BRANCH-IDENTIFIER-SPELLING@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v2
/// Contract: every closed identifier and AtRestContextFormDescriptor maps to a distinct lowercase snake-case spelling and admits known spellings via try_from_name and TryFrom<&str>.
/// Arrange: ALL slices of all 16 closed identifiers (including AtRestInnerDependencyKind ProcessEntropy and ProcessClock) and AtRestContextFormDescriptor.
/// Act: evaluate name(), try_from_name(name), and TryFrom::<&str>::try_from(name) across every variant.
/// Assert: spellings within each domain are distinct, ProcessEntropy and ProcessClock map to "process_entropy" and "process_clock", and every spelling admits back to its exact variant.
#[test]
fn closed_identifiers_map_distinct_spellings_and_admit_known_names() {
    // Arrange
    let domains = AtRestCipherDomain::ALL;
    let contexts = AtRestContextFormDescriptor::ALL;

    // Act
    let domain_names: BTreeSet<&'static str> = domains.iter().map(|v| v.name()).collect();
    let context_names: BTreeSet<&'static str> = contexts.iter().map(|v| v.name()).collect();

    // Assert
    assert_eq!(domain_names.len(), 17);
    assert_eq!(AtRestCipherDomain::Domain.name(), "domain");
    assert_eq!(
        AtRestCipherDomain::ErasureReceiptFormKind.name(),
        "erasure_receipt_form_kind"
    );
    assert_eq!(context_names.len(), 14);
    assert_name_domain!(AtRestCipherDomain);
    assert_name_domain!(AtRestCipherEncodingVersion);
    assert_name_domain!(AtRestCipherIdentifier);
    assert_name_domain!(AtRestCipherSuiteIdentifier);
    assert_name_domain!(AtRestCipherOperation);
    assert_name_domain!(DeviceCustodyRole);
    assert_name_domain!(AtRestCustodyPurpose);
    assert_name_domain!(AtRestKeyBindingMode);
    assert_name_domain!(AtRestPlaintextTargetKind);
    assert_name_domain!(AtRestErasureReason);
    assert_name_domain!(AtRestCipherFinalityMode);
    assert_name_domain!(AtRestCrashRepetitionPolicy);
    assert_name_domain!(AtRestSlotRelationRule);
    assert_name_domain!(AtRestInnerDependencyKind);
    assert_name_domain!(AtRestCiphertextFormKind);
    assert_name_domain!(AtRestErasureReceiptFormKind);
    assert_name_domain!(AtRestContextFormDescriptor);
    assert_eq!(
        AtRestInnerDependencyKind::ProcessEntropy.name(),
        "process_entropy"
    );
    assert_eq!(
        AtRestInnerDependencyKind::ProcessClock.name(),
        "process_clock"
    );
    assert_eq!(
        AtRestInnerDependencyKind::try_from_name("process_clock"),
        Ok(AtRestInnerDependencyKind::ProcessClock)
    );
} // closed_identifiers_map_distinct_spellings_and_admit_known_names

/// Covers: CR-07@v4, IW-05@v4, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: unrecognized boundary text fails closed with AtRestCipherDeclarationError::UnknownIdentifierName naming the target domain.
/// Arrange: unrecognized strings "admin_delegate_role" and "pairwise_x25519_reader_evm" tested against DeviceCustodyRole and AtRestContextFormDescriptor.
/// Act: invoke try_from_name on DeviceCustodyRole and AtRestContextFormDescriptor.
/// Assert: both return Err(UnknownIdentifierName) with their exact AtRestCipherDomain and owned unrecognized_name.
#[test]
fn closed_identifiers_refuse_unknown_boundary_names() {
    // Arrange
    let bad_role = "admin_delegate_role";
    let bad_context = "pairwise_x25519_reader_evm";

    // Act
    let role_err = DeviceCustodyRole::try_from_name(bad_role);
    let ctx_err = AtRestContextFormDescriptor::try_from_name(bad_context);

    // Assert
    assert_eq!(
        role_err,
        Err(AtRestCipherDeclarationError::UnknownIdentifierName {
            domain: AtRestCipherDomain::DeviceRole,
            unrecognized_name: bad_role.to_owned(),
        })
    );
    assert_eq!(
        ctx_err,
        Err(AtRestCipherDeclarationError::UnknownIdentifierName {
            domain: AtRestCipherDomain::ContextForm,
            unrecognized_name: bad_context.to_owned(),
        })
    );
} // closed_identifiers_refuse_unknown_boundary_names

/// Covers: CR-07@v4, IW-05@v4, BRANCH-IDENTIFIER-WIRE-CODE@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2
/// Contract: every closed identifier and AtRestContextFormDescriptor maps to nonzero u8 wire codes, admits known codes, and refuses 0_u8 and out-of-range codes.
/// Arrange: ALL slices of all 16 closed identifiers (including AtRestInnerDependencyKind wire codes 1_u8 and 2_u8) and AtRestContextFormDescriptor alongside reserved 0_u8, 3_u8 on InnerDependency, and out-of-range 0xFE_u8.
/// Act: evaluate wire_code(), try_from_wire_code, and TryFrom<u8> across valid and invalid codes on every closed domain.
/// Assert: every variant round-trips its nonzero wire code, ProcessEntropy/ProcessClock map to 1_u8/2_u8 while 3_u8 fails under InnerDependency, and 0_u8 / 0xFE_u8 return Err(UnknownWireCode) on every closed domain.
#[test]
fn closed_identifiers_round_trip_nonzero_wire_codes_and_refuse_zero_or_unknown() {
    // Arrange
    let zero_code = 0_u8;
    let out_of_range = 0xFE_u8;

    // Act
    let zero_domain = AtRestCipherDomain::try_from_wire_code(zero_code);
    let high_ctx = AtRestContextFormDescriptor::try_from_wire_code(out_of_range);
    let unknown_inner_dep = AtRestInnerDependencyKind::try_from_wire_code(3_u8);

    // Assert
    assert_wire_domain!(AtRestCipherDomain, Domain);
    assert_wire_domain!(AtRestCipherEncodingVersion, EncodingVersion);
    assert_wire_domain!(AtRestCipherIdentifier, MemberIdentifier);
    assert_wire_domain!(AtRestCipherSuiteIdentifier, CipherSuite);
    assert_wire_domain!(AtRestCipherOperation, Operation);
    assert_wire_domain!(DeviceCustodyRole, DeviceRole);
    assert_wire_domain!(AtRestCustodyPurpose, CustodyPurpose);
    assert_wire_domain!(AtRestKeyBindingMode, KeyBindingMode);
    assert_wire_domain!(AtRestPlaintextTargetKind, PlaintextTargetKind);
    assert_wire_domain!(AtRestErasureReason, ErasureReason);
    assert_wire_domain!(AtRestCipherFinalityMode, FinalityMode);
    assert_wire_domain!(AtRestCrashRepetitionPolicy, CrashRepetition);
    assert_wire_domain!(AtRestSlotRelationRule, SlotRelation);
    assert_wire_domain!(AtRestInnerDependencyKind, InnerDependency);
    assert_wire_domain!(AtRestCiphertextFormKind, CiphertextFormKind);
    assert_wire_domain!(AtRestErasureReceiptFormKind, ErasureReceiptFormKind);
    assert_wire_domain!(AtRestContextFormDescriptor, ContextForm);
    assert_eq!(AtRestInnerDependencyKind::ProcessEntropy.wire_code(), 1_u8);
    assert_eq!(AtRestInnerDependencyKind::ProcessClock.wire_code(), 2_u8);
    assert_eq!(
        unknown_inner_dep,
        Err(AtRestCipherDeclarationError::UnknownWireCode {
            domain: AtRestCipherDomain::InnerDependency,
            wire_code: 3_u8,
        })
    );
    assert_eq!(
        zero_domain,
        Err(AtRestCipherDeclarationError::UnknownWireCode {
            domain: AtRestCipherDomain::Domain,
            wire_code: zero_code,
        })
    );
    assert_eq!(
        high_ctx,
        Err(AtRestCipherDeclarationError::UnknownWireCode {
            domain: AtRestCipherDomain::ContextForm,
            wire_code: out_of_range,
        })
    );
} // closed_identifiers_round_trip_nonzero_wire_codes_and_refuse_zero_or_unknown

/// Covers: CR-07@v4, IW-05@v4, BRANCH-SUITE-PURPOSE-AND-CONTEXT-PROJECTIONS
/// Contract: suite, purpose, target-kind, and context-form projections return fixed widths, key-binding modes, memory-only classifications, and exact context frame bounds.
/// Arrange: AtRestCipherIdentifier::Aes256Gcm, all AtRestCustodyPurpose, AtRestPlaintextTargetKind, and AtRestContextFormDescriptor variants.
/// Act: query suite widths, key_binding_mode, is_always_memory_only, and context projections including encoded_byte_bounds.
/// Assert: widths equal (32, 12, 16), PairwiseReaderSync alone selects PairwiseSessionDerived, exactly five target kinds report always-memory-only, every context form stays within 139..=7_620, SettledOutcome*Evm equals 139..=139, and Pairwise*ReaderPq max equals 7_620.
#[test]
fn suite_purpose_target_and_context_projections_match_declared_contracts() {
    // Arrange
    let member = AtRestCipherIdentifier::Aes256Gcm;
    let suite = member.suite();
    let settled_evm = AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm;
    let pairwise_pq = AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderPq;

    // Act
    let widths = (
        suite.key_byte_length(),
        suite.nonce_byte_length(),
        suite.tag_byte_length(),
    );
    let memory_only_targets: BTreeSet<AtRestPlaintextTargetKind> = AtRestPlaintextTargetKind::ALL
        .into_iter()
        .filter(|target| target.is_always_memory_only())
        .collect();
    let settled_bounds = settled_evm.encoded_byte_bounds();
    let pairwise_bounds = pairwise_pq.encoded_byte_bounds();

    // Assert
    assert_eq!(
        widths,
        (
            AT_REST_AES_256_KEY_BYTES,
            AES_256_GCM_NONCE_BYTES,
            AES_256_GCM_TAG_BYTES
        )
    );
    assert_eq!(
        AtRestCustodyPurpose::HolderKeyring.key_binding_mode(),
        AtRestKeyBindingMode::HolderManagedSlot
    );
    assert_eq!(
        AtRestCustodyPurpose::InFlightLease.key_binding_mode(),
        AtRestKeyBindingMode::HolderManagedSlot
    );
    assert_eq!(
        AtRestCustodyPurpose::SettledOutcomeSlot.key_binding_mode(),
        AtRestKeyBindingMode::HolderManagedSlot
    );
    assert_eq!(
        AtRestCustodyPurpose::PairwiseReaderSync.key_binding_mode(),
        AtRestKeyBindingMode::PairwiseSessionDerived
    );
    assert_eq!(
        memory_only_targets,
        BTreeSet::from([
            AtRestPlaintextTargetKind::DecryptedCredential,
            AtRestPlaintextTargetKind::ReissueWitness,
            AtRestPlaintextTargetKind::EncapsulatedKey,
            AtRestPlaintextTargetKind::PieceGroupKey,
            AtRestPlaintextTargetKind::WrapCoins,
        ])
    );
    for ctx in AtRestContextFormDescriptor::ALL {
        assert_eq!(ctx.key_binding_mode(), ctx.purpose().key_binding_mode());
        let bounds = ctx.encoded_byte_bounds();
        assert!(bounds.min_bytes >= MIN_AT_REST_CONTEXT_ENCODED_BYTES);
        assert!(bounds.min_bytes <= bounds.max_bytes);
        assert!(bounds.max_bytes <= MAX_AT_REST_CONTEXT_ENCODED_BYTES);
    }
    assert_eq!(
        settled_bounds,
        PlaintextByteBounds {
            min_bytes: MIN_AT_REST_CONTEXT_ENCODED_BYTES,
            max_bytes: MIN_AT_REST_CONTEXT_ENCODED_BYTES,
        }
    );
    assert_eq!(
        settled_evm.outcome_custody_mode(),
        Some(OutputSlotCustodyMode::EncryptedMultiUse)
    );
    assert_eq!(
        pairwise_pq.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(pairwise_pq.device_role(), Some(DeviceCustodyRole::Reader));
    assert_eq!(
        pairwise_pq.pairwise_algebra(),
        Some(EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise)
    );
    assert_eq!(pairwise_bounds.max_bytes, MAX_AT_REST_CONTEXT_ENCODED_BYTES);
} // suite_purpose_target_and_context_projections_match_declared_contracts
