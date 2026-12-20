//! Coverage-guided `libfuzzer-sys` fuzz target for `custody_port::declaration` untrusted boundary intakes (`IW-02`, `IW-04`, `IW-05`, `CR-07`).

#![no_main]

use custody_port::declaration::{
    CompensableRefusalTiming, CustodyBlobHeader, CustodyBlobVersion,
    CustodyCrashRepetitionBehavior, CustodyCrossSlotRelation, CustodyDeclarationDomain,
    CustodyDerivationBranch, CustodyFinalityMode, CustodyIdentifier, CustodyInheritedProperty,
    CustodyInputSlot, CustodyKdfProfile, CustodyOperationKind, CustodyOutputSlot,
    CustodyRecordKind, CustodyRecoveryMode, CustodyUserPresenceMode, DeviceAdmissionCapability,
    DeviceRole, IssuanceCustodyOrigin, MultiDeviceCustodyMode, ReaderCustodyRecordKind,
    ReaderDerivationBranch, RecipientEnvelopeAlgebra, WrappingKeyProtectionKind,
    arb_custody_blob_header, arb_malformed_custody_blob_header_bytes,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xC9_u8; 32];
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
                CustodyDeclarationDomain,
                CustodyIdentifier,
                DeviceRole,
                CustodyBlobVersion,
                CustodyRecordKind,
                ReaderCustodyRecordKind,
                WrappingKeyProtectionKind,
                CustodyKdfProfile,
                CustodyDerivationBranch,
                ReaderDerivationBranch,
                RecipientEnvelopeAlgebra,
                IssuanceCustodyOrigin,
                MultiDeviceCustodyMode,
                DeviceAdmissionCapability,
                CustodyRecoveryMode,
                CustodyUserPresenceMode,
                CustodyFinalityMode,
                CompensableRefusalTiming,
                CustodyCrashRepetitionBehavior,
                CustodyOperationKind,
                CustodyInputSlot,
                CustodyOutputSlot,
                CustodyInheritedProperty,
                CustodyCrossSlotRelation,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                CustodyDeclarationDomain,
                CustodyIdentifier,
                DeviceRole,
                CustodyBlobVersion,
                CustodyRecordKind,
                ReaderCustodyRecordKind,
                WrappingKeyProtectionKind,
                CustodyKdfProfile,
                CustodyDerivationBranch,
                ReaderDerivationBranch,
                RecipientEnvelopeAlgebra,
                IssuanceCustodyOrigin,
                MultiDeviceCustodyMode,
                DeviceAdmissionCapability,
                CustodyRecoveryMode,
                CustodyUserPresenceMode,
                CustodyFinalityMode,
                CompensableRefusalTiming,
                CustodyCrashRepetitionBehavior,
                CustodyOperationKind,
                CustodyInputSlot,
                CustodyOutputSlot,
                CustodyInheritedProperty,
                CustodyCrossSlotRelation,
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
    if let Ok(valid_tree) = arb_custody_blob_header().new_tree(&mut runner) {
        let header = valid_tree.current();
        let encoded = header.encode_wire();
        let decoded = CustodyBlobHeader::decode_wire(&encoded);
        assert_eq!(decoded, Ok(header));
    }
    if let Ok(malformed_tree) = arb_malformed_custody_blob_header_bytes().new_tree(&mut runner) {
        let bad_bytes = malformed_tree.current();
        assert!(CustodyBlobHeader::decode_wire(&bad_bytes).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    exercise_boundary_identifiers(data);
    if let Ok(header) = CustodyBlobHeader::decode_wire(data) {
        assert_eq!(header.encode_wire().as_slice(), data);
    }
    exercise_seeded_generators(data);
});
