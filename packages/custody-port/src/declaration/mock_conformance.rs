//! Reusable four-slot conformance runner [`run_custody_declaration_conformance`] with persisted regression replay ahead of seeded `proptest` generation.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::{
    CompensableRefusalTiming, CustodyBlobHeader, CustodyBlobHeaderRegressionCase,
    CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyCrossSlotRelation,
    CustodyDeclarationConformanceCheck, CustodyDeclarationConformanceDeps,
    CustodyDeclarationConformanceError, CustodyDeclarationConformanceParams,
    CustodyDeclarationConformancePayload, CustodyDeclarationConformanceReturn,
    CustodyDeclarationConformanceSuccessReturn, CustodyDeclarationDomain, CustodyDeclarationError,
    CustodyDerivationBranch, CustodyFinalityMode, CustodyIdentifier, CustodyInheritedProperty,
    CustodyInputSlot, CustodyKdfProfile, CustodyOperationKind, CustodyOutputSlot,
    CustodyRecordKind, CustodyRecoveryMode, CustodyUserPresenceMode, DeviceAdmissionCapability,
    DeviceRole, IdentifierNameAdmissionFn, IdentifierNameOfFn, IdentifierWireAdmissionFn,
    IdentifierWireCodeOfFn, IssuanceCustodyOrigin, MultiDeviceCustodyMode, ReaderCustodyRecordKind,
    ReaderDerivationBranch, RecipientEnvelopeAlgebra, WrappingKeyProtectionKind,
};
use super::mock_proptest::arb_custody_blob_header;
use super::mock_proptest_malformed::arb_malformed_custody_blob_header_bytes;

impl CustodyDeclarationConformanceCheck {
    /// Complete ordered array of all five conformance checks.
    pub const ALL: [Self; 5] = [
        Self::BlobHeaderValidRoundTrip,
        Self::BlobHeaderDeterministicReencode,
        Self::BlobHeaderMalformedRejected,
        Self::IdentifierBoundaryRoundTrip,
        Self::RoleAndMemoryOnlyConfinement,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BlobHeaderValidRoundTrip => "blob_header_valid_round_trip",
            Self::BlobHeaderDeterministicReencode => "blob_header_deterministic_reencode",
            Self::BlobHeaderMalformedRejected => "blob_header_malformed_rejected",
            Self::IdentifierBoundaryRoundTrip => "identifier_boundary_round_trip",
            Self::RoleAndMemoryOnlyConfinement => "role_and_memory_only_confinement",
        }
    }
}

impl Display for CustodyDeclarationConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidHeaderDecodeFailed { check, error, .. } => {
                write!(
                    f,
                    "conformance check {} failed decode: {error}",
                    check.name()
                )
            }
            Self::NonDeterministicHeaderReencode {
                check,
                first_byte_length,
                second_byte_length,
                ..
            } => write!(
                f,
                "conformance check {} non-deterministic re-encode ({first_byte_length}B vs {second_byte_length}B)",
                check.name()
            ),
            Self::MalformedHeaderAccepted { check, .. } => {
                write!(
                    f,
                    "conformance check {} accepted malformed header",
                    check.name()
                )
            }
            Self::InvariantCheckFailed { check, .. } => {
                write!(
                    f,
                    "conformance check {} failed invariant check",
                    check.name()
                )
            }
        }
    }
}

impl Error for CustodyDeclarationConformanceError {}

fn check_identifier_round_trip<T: Copy + Eq>(
    all: &[T],
    name_of: IdentifierNameOfFn<T>,
    wire_of: IdentifierWireCodeOfFn<T>,
    from_name: IdentifierNameAdmissionFn<T>,
    from_wire: IdentifierWireAdmissionFn<T>,
) -> bool {
    for &variant in all {
        if from_name(name_of(variant)) != Ok(variant) || from_wire(wire_of(variant)) != Ok(variant)
        {
            return false;
        }
    }
    from_name("__unknown_custody_identifier__").is_err() && from_wire(0_u8).is_err()
}

fn verify_identifier_boundaries() -> bool {
    check_identifier_round_trip(
        &CustodyDeclarationDomain::ALL,
        CustodyDeclarationDomain::name,
        CustodyDeclarationDomain::wire_code,
        CustodyDeclarationDomain::try_from_name,
        CustodyDeclarationDomain::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyIdentifier::ALL,
        CustodyIdentifier::name,
        CustodyIdentifier::wire_code,
        CustodyIdentifier::try_from_name,
        CustodyIdentifier::try_from_wire_code,
    ) && check_identifier_round_trip(
        &DeviceRole::ALL,
        DeviceRole::name,
        DeviceRole::wire_code,
        DeviceRole::try_from_name,
        DeviceRole::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyBlobVersion::ALL,
        CustodyBlobVersion::name,
        CustodyBlobVersion::wire_code,
        CustodyBlobVersion::try_from_name,
        CustodyBlobVersion::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyRecordKind::ALL,
        CustodyRecordKind::name,
        CustodyRecordKind::wire_code,
        CustodyRecordKind::try_from_name,
        CustodyRecordKind::try_from_wire_code,
    ) && check_identifier_round_trip(
        &ReaderCustodyRecordKind::ALL,
        ReaderCustodyRecordKind::name,
        ReaderCustodyRecordKind::wire_code,
        ReaderCustodyRecordKind::try_from_name,
        ReaderCustodyRecordKind::try_from_wire_code,
    ) && check_identifier_round_trip(
        &WrappingKeyProtectionKind::ALL,
        WrappingKeyProtectionKind::name,
        WrappingKeyProtectionKind::wire_code,
        WrappingKeyProtectionKind::try_from_name,
        WrappingKeyProtectionKind::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyKdfProfile::ALL,
        CustodyKdfProfile::name,
        CustodyKdfProfile::wire_code,
        CustodyKdfProfile::try_from_name,
        CustodyKdfProfile::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyDerivationBranch::ALL,
        CustodyDerivationBranch::name,
        CustodyDerivationBranch::wire_code,
        CustodyDerivationBranch::try_from_name,
        CustodyDerivationBranch::try_from_wire_code,
    ) && check_identifier_round_trip(
        &ReaderDerivationBranch::ALL,
        ReaderDerivationBranch::name,
        ReaderDerivationBranch::wire_code,
        ReaderDerivationBranch::try_from_name,
        ReaderDerivationBranch::try_from_wire_code,
    ) && check_identifier_round_trip(
        &RecipientEnvelopeAlgebra::ALL,
        RecipientEnvelopeAlgebra::name,
        RecipientEnvelopeAlgebra::wire_code,
        RecipientEnvelopeAlgebra::try_from_name,
        RecipientEnvelopeAlgebra::try_from_wire_code,
    ) && check_identifier_round_trip(
        &IssuanceCustodyOrigin::ALL,
        IssuanceCustodyOrigin::name,
        IssuanceCustodyOrigin::wire_code,
        IssuanceCustodyOrigin::try_from_name,
        IssuanceCustodyOrigin::try_from_wire_code,
    ) && check_identifier_round_trip(
        &MultiDeviceCustodyMode::ALL,
        MultiDeviceCustodyMode::name,
        MultiDeviceCustodyMode::wire_code,
        MultiDeviceCustodyMode::try_from_name,
        MultiDeviceCustodyMode::try_from_wire_code,
    ) && check_identifier_round_trip(
        &DeviceAdmissionCapability::ALL,
        DeviceAdmissionCapability::name,
        DeviceAdmissionCapability::wire_code,
        DeviceAdmissionCapability::try_from_name,
        DeviceAdmissionCapability::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyRecoveryMode::ALL,
        CustodyRecoveryMode::name,
        CustodyRecoveryMode::wire_code,
        CustodyRecoveryMode::try_from_name,
        CustodyRecoveryMode::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyUserPresenceMode::ALL,
        CustodyUserPresenceMode::name,
        CustodyUserPresenceMode::wire_code,
        CustodyUserPresenceMode::try_from_name,
        CustodyUserPresenceMode::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyFinalityMode::ALL,
        CustodyFinalityMode::name,
        CustodyFinalityMode::wire_code,
        CustodyFinalityMode::try_from_name,
        CustodyFinalityMode::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CompensableRefusalTiming::ALL,
        CompensableRefusalTiming::name,
        CompensableRefusalTiming::wire_code,
        CompensableRefusalTiming::try_from_name,
        CompensableRefusalTiming::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyCrashRepetitionBehavior::ALL,
        CustodyCrashRepetitionBehavior::name,
        CustodyCrashRepetitionBehavior::wire_code,
        CustodyCrashRepetitionBehavior::try_from_name,
        CustodyCrashRepetitionBehavior::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyOperationKind::ALL,
        CustodyOperationKind::name,
        CustodyOperationKind::wire_code,
        CustodyOperationKind::try_from_name,
        CustodyOperationKind::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyInputSlot::ALL,
        CustodyInputSlot::name,
        CustodyInputSlot::wire_code,
        CustodyInputSlot::try_from_name,
        CustodyInputSlot::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyOutputSlot::ALL,
        CustodyOutputSlot::name,
        CustodyOutputSlot::wire_code,
        CustodyOutputSlot::try_from_name,
        CustodyOutputSlot::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyInheritedProperty::ALL,
        CustodyInheritedProperty::name,
        CustodyInheritedProperty::wire_code,
        CustodyInheritedProperty::try_from_name,
        CustodyInheritedProperty::try_from_wire_code,
    ) && check_identifier_round_trip(
        &CustodyCrossSlotRelation::ALL,
        CustodyCrossSlotRelation::name,
        CustodyCrossSlotRelation::wire_code,
        CustodyCrossSlotRelation::try_from_name,
        CustodyCrossSlotRelation::try_from_wire_code,
    )
}

fn verify_role_and_memory_only_confinement() -> bool {
    let mem_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let trapdoor_form = SecretFormDescriptor::TrapdoorSetupIntermediate {
        declared_byte_length: 32,
    };
    let seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 32,
    };
    let mem_refused = DeviceRole::Root.admit_secret_form(mem_form)
        == Err(
            CustodyDeclarationError::MemoryOnlySecretPersistenceForbidden {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
        );
    let trapdoor_refused = DeviceRole::Root.admit_secret_form(trapdoor_form)
        == Err(
            CustodyDeclarationError::MemoryOnlySecretPersistenceForbidden {
                material_kind: SecretMaterialKind::TrapdoorSetupIntermediate,
            },
        );
    let reader_seed_refused = DeviceRole::Reader.admit_secret_form(seed_form)
        == Err(CustodyDeclarationError::RootOnlyMaterialRefusedOnReader {
            material_kind: SecretMaterialKind::HolderSeed,
        });
    let pairwise_refused = RecipientEnvelopeAlgebra::try_from_envelope_algebra(
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
    )
    .is_err()
        && RecipientEnvelopeAlgebra::try_from_envelope_algebra(
            EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
        )
        .is_err();
    let custody_class_ok =
        SecretMaterialKind::DecryptedCredential.custody_class() == SecretCustodyClass::MemoryOnly;
    mem_refused && trapdoor_refused && reader_seed_refused && pairwise_refused && custody_class_ok
}

fn verify_regression_case(
    regression: &CustodyBlobHeaderRegressionCase,
) -> CustodyDeclarationConformanceReturn {
    match regression.check {
        CustodyDeclarationConformanceCheck::BlobHeaderValidRoundTrip
        | CustodyDeclarationConformanceCheck::BlobHeaderDeterministicReencode => {
            let decoded =
                CustodyBlobHeader::decode_wire(&regression.header_bytes).map_err(|error| {
                    CustodyDeclarationConformanceError::ValidHeaderDecodeFailed {
                        check: regression.check,
                        minimized_regression: regression.clone(),
                        error,
                    }
                })?;
            let reencoded = decoded.encode_wire();
            if reencoded.as_slice() != regression.header_bytes.as_slice() {
                return Err(
                    CustodyDeclarationConformanceError::NonDeterministicHeaderReencode {
                        check: CustodyDeclarationConformanceCheck::BlobHeaderDeterministicReencode,
                        minimized_regression: regression.clone(),
                        first_byte_length: regression.header_bytes.len(),
                        second_byte_length: reencoded.len(),
                    },
                );
            }
            Ok(CustodyDeclarationConformanceSuccessReturn { cases_verified: 1 })
        }
        CustodyDeclarationConformanceCheck::BlobHeaderMalformedRejected => {
            if CustodyBlobHeader::decode_wire(&regression.header_bytes).is_ok() {
                return Err(
                    CustodyDeclarationConformanceError::MalformedHeaderAccepted {
                        check: regression.check,
                        minimized_regression: regression.clone(),
                    },
                );
            }
            Ok(CustodyDeclarationConformanceSuccessReturn { cases_verified: 1 })
        }
        CustodyDeclarationConformanceCheck::IdentifierBoundaryRoundTrip => {
            if !verify_identifier_boundaries() {
                return Err(CustodyDeclarationConformanceError::InvariantCheckFailed {
                    check: regression.check,
                    minimized_regression: regression.clone(),
                });
            }
            Ok(CustodyDeclarationConformanceSuccessReturn { cases_verified: 1 })
        }
        CustodyDeclarationConformanceCheck::RoleAndMemoryOnlyConfinement => {
            if !verify_role_and_memory_only_confinement() {
                return Err(CustodyDeclarationConformanceError::InvariantCheckFailed {
                    check: regression.check,
                    minimized_regression: regression.clone(),
                });
            }
            Ok(CustodyDeclarationConformanceSuccessReturn { cases_verified: 1 })
        }
    }
}

/// Reusable four-slot conformance runner replaying persisted regressions ahead of identifier, confinement, and seeded `proptest` valid/malformed header checks.
pub fn run_custody_declaration_conformance(
    _deps: &CustodyDeclarationConformanceDeps,
    params: CustodyDeclarationConformanceParams,
    payload: CustodyDeclarationConformancePayload,
) -> CustodyDeclarationConformanceReturn {
    let mut cases_verified: usize = 0;
    for regression in &payload.regression_cases {
        cases_verified += verify_regression_case(regression)?.cases_verified;
    }

    let id_case = CustodyBlobHeaderRegressionCase {
        check: CustodyDeclarationConformanceCheck::IdentifierBoundaryRoundTrip,
        header_bytes: Vec::new(),
    };
    cases_verified += verify_regression_case(&id_case)?.cases_verified;

    let conf_case = CustodyBlobHeaderRegressionCase {
        check: CustodyDeclarationConformanceCheck::RoleAndMemoryOnlyConfinement,
        header_bytes: Vec::new(),
    };
    cases_verified += verify_regression_case(&conf_case)?.cases_verified;

    let cases_count =
        usize::try_from(params.proptest_cases).expect("u32 proptest_cases fits in usize");
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };

    let mut valid_runner = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
    );
    match valid_runner.run(&arb_custody_blob_header(), |header| {
        let candidate = CustodyBlobHeaderRegressionCase {
            check: CustodyDeclarationConformanceCheck::BlobHeaderValidRoundTrip,
            header_bytes: header.encode_wire().to_vec(),
        };
        verify_regression_case(&candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    }) {
        Ok(()) => cases_verified += cases_count,
        Err(TestError::Fail(_, shrunk_header)) => {
            let shrunk = CustodyBlobHeaderRegressionCase {
                check: CustodyDeclarationConformanceCheck::BlobHeaderValidRoundTrip,
                header_bytes: shrunk_header.encode_wire().to_vec(),
            };
            return verify_regression_case(&shrunk);
        }
        Err(TestError::Abort(_)) => {
            return Err(CustodyDeclarationConformanceError::InvariantCheckFailed {
                check: CustodyDeclarationConformanceCheck::BlobHeaderValidRoundTrip,
                minimized_regression: id_case,
            });
        }
    }

    let mut malformed_runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
    );
    match malformed_runner.run(&arb_malformed_custody_blob_header_bytes(), |bad_bytes| {
        let candidate = CustodyBlobHeaderRegressionCase {
            check: CustodyDeclarationConformanceCheck::BlobHeaderMalformedRejected,
            header_bytes: bad_bytes,
        };
        verify_regression_case(&candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    }) {
        Ok(()) => cases_verified += cases_count,
        Err(TestError::Fail(_, shrunk_bytes)) => {
            let shrunk = CustodyBlobHeaderRegressionCase {
                check: CustodyDeclarationConformanceCheck::BlobHeaderMalformedRejected,
                header_bytes: shrunk_bytes,
            };
            return verify_regression_case(&shrunk);
        }
        Err(TestError::Abort(_)) => {
            return Err(
                CustodyDeclarationConformanceError::MalformedHeaderAccepted {
                    check: CustodyDeclarationConformanceCheck::BlobHeaderMalformedRejected,
                    minimized_regression: CustodyBlobHeaderRegressionCase {
                        check: CustodyDeclarationConformanceCheck::BlobHeaderMalformedRejected,
                        header_bytes: Vec::new(),
                    },
                },
            );
        }
    }

    Ok(CustodyDeclarationConformanceSuccessReturn { cases_verified })
}
