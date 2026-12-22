//! Coverage-guided `libfuzzer-sys` fuzz target for `submission_port::declaration` untrusted boundary intakes (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).

#![no_main]

use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, QuotaAllowanceReceiptParams, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeReceiptParams, SubmissionCrashRepetitionPolicy, SubmissionDeclarationDomain,
    SubmissionDeclarationSetKind, SubmissionDeduplicationKey, SubmissionEncodingVersion,
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionInheritanceSource, SubmissionOperationKind, SubmissionOutcomeRecord,
    SubmissionOutputProperty, SubmissionPaymentClassForm, SubmissionReceiptFormDescriptor,
    SubmissionReceiptReceiptParams, SubmissionSettlementStatus, SubmissionSlotIdentifier,
    arb_malformed_quota_allowance, arb_malformed_sponsorship_envelope,
    arb_malformed_submission_outcome_record, arb_malformed_submission_receipt, arb_quota_allowance,
    arb_sponsorship_envelope, arb_submission_outcome_record, arb_submission_receipt,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xA7_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        if let Some(cell) = seed.get_mut(slot) {
            *cell ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

macro_rules! check_closed_wire_codes {
    ($b:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($b) {
                assert_eq!(v.wire_code(), $b);
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($t:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_name($t) {
                assert_eq!(v.name(), $t);
            }
        )*
    };
}

fn exercise_boundary_identifiers(data: &[u8]) {
    for &b in data.iter().take(16) {
        check_closed_wire_codes!(
            b,
            [
                SubmissionDeclarationDomain,
                SubmissionEncodingVersion,
                SubmissionIdentifier,
                SubmissionFundingMode,
                SubmissionDeclarationSetKind,
                SubmissionFinalityMode,
                SubmissionOperationKind,
                SubmissionSlotIdentifier,
                SubmissionPaymentClassForm,
                SubmissionCrashRepetitionPolicy,
                SponsorshipEnvelopeFormDescriptor,
                QuotaAllowanceFormDescriptor,
                SubmissionReceiptFormDescriptor,
                SubmissionSettlementStatus,
                SubmissionOutputProperty,
                SubmissionInheritanceSource,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                SubmissionDeclarationDomain,
                SubmissionEncodingVersion,
                SubmissionIdentifier,
                SubmissionFundingMode,
                SubmissionDeclarationSetKind,
                SubmissionFinalityMode,
                SubmissionOperationKind,
                SubmissionSlotIdentifier,
                SubmissionPaymentClassForm,
                SubmissionCrashRepetitionPolicy,
                SponsorshipEnvelopeFormDescriptor,
                QuotaAllowanceFormDescriptor,
                SubmissionReceiptFormDescriptor,
                SubmissionSettlementStatus,
                SubmissionOutputProperty,
                SubmissionInheritanceSource,
            ]
        );
    }
}

fn exercise_seeded_generators(data: &[u8]) {
    let seed = derive_seed_32(data);
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    if let Ok(tree) = arb_sponsorship_envelope().new_tree(&mut runner) {
        let env = tree.current();
        let form = env.form_descriptor();
        assert!(
            env.decode_receipt(SponsorshipEnvelopeReceiptParams {
                accepted_form: form
            })
            .is_ok()
        );
    }
    if let Ok(tree) = arb_malformed_sponsorship_envelope().new_tree(&mut runner) {
        let env = tree.current();
        let form = env.form_descriptor();
        assert!(
            env.decode_receipt(SponsorshipEnvelopeReceiptParams {
                accepted_form: form
            })
            .is_err()
        );
    }
    if let Ok(tree) = arb_quota_allowance().new_tree(&mut runner) {
        let quota = tree.current();
        let form = quota.form_descriptor();
        assert!(
            quota
                .decode_receipt(QuotaAllowanceReceiptParams {
                    accepted_form: form
                })
                .is_ok()
        );
    }
    if let Ok(tree) = arb_malformed_quota_allowance().new_tree(&mut runner) {
        let quota = tree.current();
        let form = quota.form_descriptor();
        assert!(
            quota
                .decode_receipt(QuotaAllowanceReceiptParams {
                    accepted_form: form
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_submission_receipt().new_tree(&mut runner) {
        let receipt = tree.current();
        let form = receipt.form_descriptor();
        assert!(
            receipt
                .decode_receipt(SubmissionReceiptReceiptParams {
                    accepted_form: form
                })
                .is_ok()
        );
    }
    if let Ok(tree) = arb_malformed_submission_receipt().new_tree(&mut runner) {
        let receipt = tree.current();
        let form = receipt.form_descriptor();
        assert!(
            receipt
                .decode_receipt(SubmissionReceiptReceiptParams {
                    accepted_form: form
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_submission_outcome_record().new_tree(&mut runner) {
        let record = tree.current();
        if let Ok(encoded) = record.encode_canonical() {
            assert_eq!(
                SubmissionOutcomeRecord::decode_canonical(&encoded),
                Ok(record)
            );
        }
    }
    if let Ok(tree) = arb_malformed_submission_outcome_record().new_tree(&mut runner) {
        let bad_bytes = tree.current();
        assert!(SubmissionOutcomeRecord::decode_canonical(&bad_bytes).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    exercise_boundary_identifiers(data);
    if let Ok(key) = SubmissionDeduplicationKey::decode_canonical(data) {
        assert_eq!(key.encode_canonical().as_deref(), Ok(data));
    }
    if let Ok(record) = SubmissionOutcomeRecord::decode_canonical(data) {
        assert_eq!(record.encode_canonical().as_deref(), Ok(data));
    }
    exercise_seeded_generators(data);
});
