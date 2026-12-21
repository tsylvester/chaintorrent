//! Private `#[cfg(test)]` fault-injection enum and output/attestation mutation helpers for [`super::test_harness::ConfigurableTestPort`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseWrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::declaration::{
    ArtifactReleaseVersionConstructorParamsOverrides, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactVerifierIdentifier, ArtifactVerifierOutput, NativeArtifactRole,
    SigningKeyLifecycleState, VerifiedArtifactAttestation,
    VerifiedArtifactAttestationConstructorParams, VerifiedArtifactAttestationFormDescriptor,
    VerifiedArtifactAttestationView, arb_malformed_verified_artifact_attestation,
    build_artifact_release_version,
};

use super::test_harness::sample_from_strategy;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestPortFault {
    None,
    YieldOnceBeforeSuccess,
    ForcePreEffectFailure { code: u16 },
    ForceValueRefusal { code: u16 },
    WrongOutputAttestationForm,
    CorruptOutputAttestation,
    CorruptAttestationVerifier,
    CorruptAttestationTargetMatrix,
    CorruptAttestationReleaseVersion,
    CorruptAttestationDigest,
    CorruptAttestationSignerBinding,
    CorruptAttestationSignerLifecycle,
    CorruptAttestationSuiteDigest,
    OmitSingleUseCommitReceipt,
    SpuriousSingleUseCommitReceipt,
    WrongSingleUseCommitMode,
    DropTicketOnRefusal,
    MutateTicketBytesOnRefusal,
    ReturnPreEffectFailureOnRefusal,
    SkipReceiptAcceptance,
    MisclassifyReceiptFormSlot,
    ForceSucceedEvenOnInvalid,
}

pub(super) fn build_faulted_verified_output(
    verifier: ArtifactVerifierIdentifier,
    fault: TestPortFault,
    expected_form: VerifiedArtifactAttestationFormDescriptor,
    mut att_view: VerifiedArtifactAttestationView,
    mut ticket: Option<SingleUseWrapper>,
) -> ArtifactVerifierOutput {
    let mut att_form = expected_form;
    let target_arch = att_view.target_arch;
    let lifecycle = att_view.signer_lifecycle_state;

    match fault {
        TestPortFault::WrongOutputAttestationForm => {
            att_form = match expected_form {
                VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation => {
                    att_view.artifact_role = NativeArtifactRole::AtomicUpdatePackage;
                    VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover
                }
                VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover => {
                    att_view.artifact_role = NativeArtifactRole::StandaloneExecutable;
                    VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation
                }
            };
        }
        TestPortFault::CorruptAttestationVerifier => {
            att_view.verifier = ArtifactVerifierIdentifier::Sigstore;
            if verifier == ArtifactVerifierIdentifier::Sigstore {
                att_view.verifier = ArtifactVerifierIdentifier::Authenticode;
                att_view.target_os = ArtifactTargetOs::Windows;
            }
        }
        TestPortFault::CorruptAttestationTargetMatrix => {
            att_view.target_arch = match target_arch {
                ArtifactTargetArchitecture::X86_64 => ArtifactTargetArchitecture::Aarch64,
                ArtifactTargetArchitecture::Aarch64 => ArtifactTargetArchitecture::X86_64,
            };
        }
        TestPortFault::CorruptAttestationReleaseVersion => {
            att_view.release_version =
                build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
                    major: Some(99),
                    ..Default::default()
                });
        }
        TestPortFault::CorruptAttestationDigest => {
            att_view.artifact_sha512_digest = [0x99_u8; BYTES64_IDENTIFIER_BYTES];
        }
        TestPortFault::CorruptAttestationSignerBinding => {
            att_view.verified_signer_key_commitment = [0x98_u8; BYTES64_IDENTIFIER_BYTES];
        }
        TestPortFault::CorruptAttestationSignerLifecycle => {
            att_view.signer_lifecycle_state = match lifecycle {
                SigningKeyLifecycleState::Active => SigningKeyLifecycleState::RetiredHistorical,
                SigningKeyLifecycleState::RetiredHistorical | SigningKeyLifecycleState::Revoked => {
                    SigningKeyLifecycleState::Active
                }
            };
        }
        TestPortFault::CorruptAttestationSuiteDigest => {
            att_view.compatibility_suite_digest = [0x97_u8; BYTES64_IDENTIFIER_BYTES];
        }
        TestPortFault::None
        | TestPortFault::YieldOnceBeforeSuccess
        | TestPortFault::ForcePreEffectFailure { .. }
        | TestPortFault::ForceValueRefusal { .. }
        | TestPortFault::CorruptOutputAttestation
        | TestPortFault::OmitSingleUseCommitReceipt
        | TestPortFault::SpuriousSingleUseCommitReceipt
        | TestPortFault::WrongSingleUseCommitMode
        | TestPortFault::DropTicketOnRefusal
        | TestPortFault::MutateTicketBytesOnRefusal
        | TestPortFault::ReturnPreEffectFailureOnRefusal
        | TestPortFault::SkipReceiptAcceptance
        | TestPortFault::MisclassifyReceiptFormSlot
        | TestPortFault::ForceSucceedEvenOnInvalid => {}
    }

    let verified_attestation = if matches!(fault, TestPortFault::CorruptOutputAttestation) {
        sample_from_strategy(arb_malformed_verified_artifact_attestation(expected_form))
    } else {
        VerifiedArtifactAttestation::try_new(VerifiedArtifactAttestationConstructorParams {
            form_descriptor: att_form,
            view: att_view,
        })
        .expect("constructed test attestation is valid")
    };

    let commit_receipt = if matches!(fault, TestPortFault::OmitSingleUseCommitReceipt) {
        None
    } else if matches!(fault, TestPortFault::SpuriousSingleUseCommitReceipt) {
        Some(SingleUseCommitReceipt {
            form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 16,
            },
            commit_mode: SingleUseCommitMode::OutputEmission,
        })
    } else if matches!(fault, TestPortFault::WrongSingleUseCommitMode) {
        ticket.take().map(|t| SingleUseCommitReceipt {
            form_descriptor: t.form_descriptor(),
            commit_mode: SingleUseCommitMode::DurableStoreCustody,
        })
    } else {
        ticket.take().map(|t| {
            t.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("commit succeeds")
        })
    };

    ArtifactVerifierOutput {
        verified_attestation,
        single_use_commit_receipt: commit_receipt,
    }
}
