//! Coverage-guided `libfuzzer-sys` fuzz target for `ingest_port::declaration` untrusted boundary intakes and product receipt decoders (`FF-01`, `PC-02`, `LC08`, `S30`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60` (bounded per-input length and run duration).

#![no_main]

use ingest_port::declaration::{
    AdmitTarballBytesParams, AttestationPresenceKind, AttestationStatementConstructorParams,
    AttestationStatementPreimage, DecodeEscrowProvenanceParams, DecodeReleaseAttestationParams,
    DecodeUpstreamTarballParams, EscrowAuthorityPosture, EscrowProvenanceFormDescriptor,
    IngestAttestationSchemePolicy, IngestCallBudget, IngestCallBudgetConstructorParams,
    IngestCrashRepetition, IngestCrossSlotRelation, IngestDomain, IngestEffectPosture,
    IngestEncodingVersion, IngestIdentifier, IngestInheritedProperty, IngestInnerSelection,
    IngestInputSlot, IngestOperationKind, IngestOutputSlot, IngestTransientFailureKind,
    PublishedSourceKey, PublishedSourceKeyConstructorParams, ReleaseAttestationFormDescriptor,
    TarballMutabilityPosture, UpstreamTarballFormDescriptor, UpstreamTarballSizeCeiling,
    UpstreamTarballSizeCeilingConstructorParams, arb_malformed_escrow_provenance_product,
    arb_malformed_release_attestation_product, arb_malformed_upstream_tarball_product,
};
use libfuzzer_sys::fuzz_target;
use package_host_port::declaration::PackageNamespaceIdentifier;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x49_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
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

fn exercise_boundary_admissions(data: &[u8]) {
    for &byte in data.iter().take(16) {
        check_closed_wire_codes!(
            byte,
            [
                IngestDomain,
                IngestIdentifier,
                IngestEncodingVersion,
                IngestAttestationSchemePolicy,
                AttestationPresenceKind,
                TarballMutabilityPosture,
                IngestTransientFailureKind,
                EscrowAuthorityPosture,
                IngestOperationKind,
                IngestInputSlot,
                IngestOutputSlot,
                IngestInheritedProperty,
                IngestCrossSlotRelation,
                IngestInnerSelection,
                IngestEffectPosture,
                IngestCrashRepetition,
            ]
        );
    }

    let ceiling = UpstreamTarballSizeCeiling::try_new(UpstreamTarballSizeCeilingConstructorParams {
        max_bytes: 2_048,
    })
    .expect("2048 is a valid upstream tarball ceiling");
    let _ = ceiling.admit_tarball_bytes(AdmitTarballBytesParams {
        raw_bytes: data,
        declared_content_length: None,
    });
    let _ = ceiling.admit_tarball_bytes(AdmitTarballBytesParams {
        raw_bytes: data,
        declared_content_length: u64::try_from(data.len()).ok(),
    });

    let d_lo = data.first().copied().unwrap_or(0);
    let d_hi = data.get(1).copied().unwrap_or(0);
    let attempts = data.get(2).copied().unwrap_or(0);
    let backoff = u64::from(data.get(3).copied().unwrap_or(0));
    let _ = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: u64::from(u16::from_le_bytes([d_lo, d_hi])),
        max_attempts: attempts,
        base_backoff_millis: backoff,
    });

    let mut key_id = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let copy_len = data.len().min(BYTES64_IDENTIFIER_BYTES);
    key_id[..copy_len].copy_from_slice(&data[..copy_len]);
    let scheme_id = if d_lo & 1 == 0 {
        SignatureSchemeId::EcdsaP256
    } else {
        SignatureSchemeId::EcdsaP384
    };
    let _ = PublishedSourceKey::try_new(PublishedSourceKeyConstructorParams {
        source_id: IngestIdentifier::Npm,
        scheme_id,
        key_id,
        public_key_bytes: data.to_vec(),
        active_from_unix_millis: u64::from(d_lo),
        revoked_at_unix_millis: if d_hi == 0 {
            None
        } else {
            Some(u64::from(d_hi))
        },
    });

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                IngestDomain,
                IngestIdentifier,
                IngestEncodingVersion,
                IngestAttestationSchemePolicy,
                AttestationPresenceKind,
                TarballMutabilityPosture,
                IngestTransientFailureKind,
                EscrowAuthorityPosture,
                IngestOperationKind,
                IngestInputSlot,
                IngestOutputSlot,
                IngestInheritedProperty,
                IngestCrossSlotRelation,
                IngestInnerSelection,
                IngestEffectPosture,
                IngestCrashRepetition,
            ]
        );
        if let Ok(preimage) =
            AttestationStatementPreimage::try_new(AttestationStatementConstructorParams {
                statement: text.to_owned(),
            })
        {
            assert_eq!(preimage.as_str(), text);
        }
    }
}

fn exercise_malformed_product_decoders(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let ceiling = UpstreamTarballSizeCeiling::try_new(UpstreamTarballSizeCeilingConstructorParams {
        max_bytes: 2_048,
    })
    .expect("2048 is valid");
    let budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: 5_000,
        max_attempts: 2,
        base_backoff_millis: 100,
    })
    .expect("budget is valid");

    let tarball_forms = [
        UpstreamTarballFormDescriptor::FetchRequest {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            tarball_ceiling: ceiling,
            call_budget: budget,
            mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
            tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        },
        UpstreamTarballFormDescriptor::VerifiedTarball {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            tarball_ceiling: ceiling,
            mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        },
    ];
    for form in tarball_forms {
        if let Ok(tree) = arb_malformed_upstream_tarball_product(form).new_tree(&mut runner) {
            let malformed = tree.current();
            assert!(
                malformed
                    .decode_receipt(DecodeUpstreamTarballParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }

    let attestation_forms = [
        ReleaseAttestationFormDescriptor::VerificationQuery {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        },
        ReleaseAttestationFormDescriptor::ValidatedAttestation {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        },
    ];
    for form in attestation_forms {
        if let Ok(tree) = arb_malformed_release_attestation_product(form).new_tree(&mut runner) {
            let malformed = tree.current();
            assert!(
                malformed
                    .decode_receipt(DecodeReleaseAttestationParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }

    let escrow_forms = [
        EscrowProvenanceFormDescriptor::BindingInput {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
        },
        EscrowProvenanceFormDescriptor::EscrowRecord {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
        },
    ];
    for form in escrow_forms {
        if let Ok(tree) = arb_malformed_escrow_provenance_product(form).new_tree(&mut runner) {
            let malformed = tree.current();
            assert!(
                malformed
                    .decode_receipt(DecodeEscrowProvenanceParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_boundary_admissions(bounded);
    exercise_malformed_product_decoders(&seed);
});
