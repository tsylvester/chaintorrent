//! Pure-`std` bounded [`std::task::Waker`] future polling, accepted-plan and declared-bound fixture coverage checks, and emitted output conformance validation shared across [`super::run_envelope_producer_contract`] and [`super::run_envelope_consumer_contract`].

use std::collections::BTreeSet;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUsePayloadKind};
use protocol_products::credential_forms::CredentialProductReceiptParams;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams, PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductReceiptParams, EnvelopePublicKeyProductReceiptParams,
    EnvelopeSecretKeyProductReceiptParams, PopStatementProductReceiptParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentReceiptParams,
};

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeInputForms, EnvelopeInputSlot, EnvelopeMemberDeclaration,
    EnvelopeOutputForms, EnvelopeOutputSlot, EnvelopeStagePlanParams,
};
use crate::port::{
    EnvelopeGenerateKeysOutput, EnvelopeUnwrapOutput, EnvelopeVerifyPopInput,
    EnvelopeVerifyPopOutput, EnvelopeWrapOutput, PairwiseVerifyPopInput, RecipientVerifyPopInput,
};

use super::interface::{
    EnvelopeAcceptedStageFixture, EnvelopeCallFuture, EnvelopeCallOutput, EnvelopeCallReturn,
    EnvelopeOutputConformanceFailure, MAX_CONTRACT_FUTURE_POLLS,
};
use super::mock_proptest_accepted::required_accepted_stage_plans;

/// Polls `future` up to [`MAX_CONTRACT_FUTURE_POLLS`] (`4_096`) times using a pure-`std` no-op [`Waker`] and `u32::checked_add`, returning `None` if it remains `Poll::Pending`.
pub(super) fn poll_call_future_bounded(
    mut future: EnvelopeCallFuture<'_>,
) -> Option<EnvelopeCallReturn> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut polls: u32 = 0;
    while polls < MAX_CONTRACT_FUTURE_POLLS {
        if let Poll::Ready(outcome) = future.as_mut().poll(&mut cx) {
            return Some(outcome);
        }
        polls = polls.checked_add(1)?;
    }
    None
}

/// Returns the first required accepted [`EnvelopeStagePlanParams`] of `declaration` absent from `fixtures`, if any.
pub(super) fn find_missing_required_plan(
    declaration: &EnvelopeMemberDeclaration,
    fixtures: &[EnvelopeAcceptedStageFixture],
) -> Option<EnvelopeStagePlanParams> {
    let present: BTreeSet<EnvelopeStagePlanParams> =
        fixtures.iter().map(|fixture| fixture.plan_params).collect();
    required_accepted_stage_plans(declaration)
        .into_iter()
        .find(|required| !present.contains(required))
}

pub(super) struct MissingBoundSpec {
    pub(super) slot: EnvelopeInputSlot,
    pub(super) expected_byte_length: usize,
    pub(super) material_kind: SecretMaterialKind,
}

/// Returns the first exact declared byte-length bound (`32`/`64` B seeds across `DerivedKeyMaterial` and `EntropyDraw`, plus `16`/`262_128` B pairwise secret bundles on pairwise members) absent from `fixtures`.
pub(super) fn find_missing_declared_bound_fixture(
    declaration: &EnvelopeMemberDeclaration,
    fixtures: &[EnvelopeAcceptedStageFixture],
) -> Option<MissingBoundSpec> {
    let mut seen_seeds: BTreeSet<SecretFormDescriptor> = BTreeSet::new();
    let mut seen_pairwise_secrets: BTreeSet<SecretFormDescriptor> = BTreeSet::new();

    for fixture in fixtures {
        match fixture.input.input_forms() {
            EnvelopeInputForms::RecipientGenerateKeys(forms) => {
                seen_seeds.insert(forms.key_generation_seed_form);
            }
            EnvelopeInputForms::PairwiseGenerateKeys(forms) => {
                seen_seeds.insert(forms.key_generation_seed_form);
            }
            EnvelopeInputForms::PairwiseWrap(forms) => {
                seen_pairwise_secrets.insert(forms.pairwise_secrets_form);
            }
            EnvelopeInputForms::RecipientVerifyPop(_)
            | EnvelopeInputForms::PairwiseVerifyPop(_)
            | EnvelopeInputForms::RecipientWrap(_)
            | EnvelopeInputForms::RecipientUnwrap(_)
            | EnvelopeInputForms::PairwiseUnwrap(_) => {}
        }
    }

    for (material_kind, expected_byte_length, expected_desc) in [
        (
            SecretMaterialKind::DerivedKeyMaterial,
            declaration.min_seed_bytes(),
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: declaration.min_seed_bytes(),
            },
        ),
        (
            SecretMaterialKind::DerivedKeyMaterial,
            declaration.max_seed_bytes(),
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: declaration.max_seed_bytes(),
            },
        ),
        (
            SecretMaterialKind::EntropyDraw,
            declaration.min_seed_bytes(),
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: declaration.min_seed_bytes(),
            },
        ),
        (
            SecretMaterialKind::EntropyDraw,
            declaration.max_seed_bytes(),
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: declaration.max_seed_bytes(),
            },
        ),
    ] {
        if !seen_seeds.contains(&expected_desc) {
            return Some(MissingBoundSpec {
                slot: EnvelopeInputSlot::KeyGenerationSeed,
                expected_byte_length,
                material_kind,
            });
        }
    }

    if declaration.channel_role() == EnvelopeChannelRole::PairwiseDevicePairing {
        for expected_byte_length in [
            declaration.min_pairwise_plaintext_secrets_bytes(),
            declaration.max_pairwise_plaintext_secrets_bytes(),
        ] {
            let expected_desc = SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: expected_byte_length,
            };
            if !seen_pairwise_secrets.contains(&expected_desc) {
                return Some(MissingBoundSpec {
                    slot: EnvelopeInputSlot::PairwiseSecretsPayload,
                    expected_byte_length,
                    material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                });
            }
        }
    }

    None
}

fn verify_recipient_verify_pop_witness(
    expected_input: &RecipientVerifyPopInput,
    out: &crate::port::RecipientVerifyPopOutput,
) -> super::interface_contract::InternalOutputConformanceCheckReturn {
    out.recipient_public_key
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: expected_input.recipient_public_key.form_descriptor(),
        })
        .map_err(EnvelopeOutputConformanceFailure::EnvelopeForms)?;
    out.compatibility_suite
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(EnvelopeOutputConformanceFailure::DeploymentIdentity)?;
    out.recipient_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expected_input.recipient_principal.form_descriptor(),
        })
        .map_err(EnvelopeOutputConformanceFailure::DeploymentIdentity)?;
    out.signer_key_commitment
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: expected_input.signer_key_commitment.form_descriptor(),
        })
        .map_err(EnvelopeOutputConformanceFailure::KeyCommitment)?;

    if out.recipient_public_key != expected_input.recipient_public_key {
        return Err(
            EnvelopeOutputConformanceFailure::VerifyPopWitnessProductMismatch {
                slot: EnvelopeInputSlot::RecipientPublicKey,
            },
        );
    }
    if out.compatibility_suite != expected_input.compatibility_suite {
        return Err(
            EnvelopeOutputConformanceFailure::VerifyPopWitnessProductMismatch {
                slot: EnvelopeInputSlot::CompatibilitySuite,
            },
        );
    }
    if out.recipient_principal != expected_input.recipient_principal {
        return Err(
            EnvelopeOutputConformanceFailure::VerifyPopWitnessProductMismatch {
                slot: EnvelopeInputSlot::RecipientPrincipal,
            },
        );
    }
    if out.signer_key_commitment != expected_input.signer_key_commitment {
        return Err(
            EnvelopeOutputConformanceFailure::VerifyPopWitnessProductMismatch {
                slot: EnvelopeInputSlot::SignerKeyCommitment,
            },
        );
    }
    Ok(())
}

fn verify_pairwise_verify_pop_witness(
    expected_input: &PairwiseVerifyPopInput,
    out: &crate::port::PairwiseVerifyPopOutput,
) -> super::interface_contract::InternalOutputConformanceCheckReturn {
    out.recipient_public_key
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: expected_input.recipient_public_key.form_descriptor(),
        })
        .map_err(EnvelopeOutputConformanceFailure::EnvelopeForms)?;
    out.reader_pq_anchor
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
        .map_err(EnvelopeOutputConformanceFailure::KeyCommitment)?;

    if out.recipient_public_key != expected_input.recipient_public_key {
        return Err(
            EnvelopeOutputConformanceFailure::VerifyPopWitnessProductMismatch {
                slot: EnvelopeInputSlot::RecipientPublicKey,
            },
        );
    }
    if out.reader_pq_anchor != expected_input.reader_pq_anchor {
        return Err(
            EnvelopeOutputConformanceFailure::VerifyPopWitnessProductMismatch {
                slot: EnvelopeInputSlot::ReaderPqAnchor,
            },
        );
    }
    Ok(())
}

/// Validates an emitted [`EnvelopeCallOutput`] against `expected_output_forms` from [`crate::acceptance::accept_envelope`], optional `VerifyPop` input witnesses, and stage `commit_mode`.
pub(super) fn verify_emitted_output_conformance(
    expected_output_forms: EnvelopeOutputForms,
    plan_params: EnvelopeStagePlanParams,
    verify_pop_input_snapshot: Option<&EnvelopeVerifyPopInput>,
    output: &EnvelopeCallOutput,
) -> super::interface_contract::InternalOutputConformanceCheckReturn {
    match (expected_output_forms, output) {
        (
            EnvelopeOutputForms::RecipientGenerateKeys(forms),
            EnvelopeCallOutput::GenerateKeys(EnvelopeGenerateKeysOutput::RecipientDelivery(out)),
        ) => {
            out.generated_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: forms.public_key_form,
                })
                .map_err(EnvelopeOutputConformanceFailure::EnvelopeForms)?;
            out.generated_secret_key
                .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                    accepted_form: forms.secret_key_form,
                })
                .map_err(EnvelopeOutputConformanceFailure::EnvelopeForms)?;
            out.generated_secret_key
                .expose_for_custody()
                .map_err(EnvelopeOutputConformanceFailure::EnvelopeForms)?;
            out.registration_pop
                .decode_receipt(PopStatementProductReceiptParams {
                    accepted_form: forms.pop_statement_form,
                })
                .map_err(EnvelopeOutputConformanceFailure::EnvelopeForms)?;
            Ok(())
        }
        (
            EnvelopeOutputForms::PairwiseGenerateKeys(forms),
            EnvelopeCallOutput::GenerateKeys(EnvelopeGenerateKeysOutput::PairwiseDevicePairing(
                out,
            )),
        ) => {
            out.generated_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: forms.public_key_form,
                })
                .map_err(EnvelopeOutputConformanceFailure::EnvelopeForms)?;
            out.generated_secret_key
                .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                    accepted_form: forms.secret_key_form,
                })
                .map_err(EnvelopeOutputConformanceFailure::EnvelopeForms)?;
            if out.generated_secret_key.expose_for_custody().is_ok() {
                return Err(
                    EnvelopeOutputConformanceFailure::UnexpectedCustodyPersistenceAdmission {
                        output_slot: EnvelopeOutputSlot::GeneratedSecretKey,
                        expected_custody_class: SecretCustodyClass::MemoryOnly,
                    },
                );
            }
            Ok(())
        }
        (
            EnvelopeOutputForms::RecipientVerifyPop(forms),
            EnvelopeCallOutput::VerifyPop(EnvelopeVerifyPopOutput::RecipientDelivery(out)),
        ) => {
            if out.verified_pop_form != forms.verified_pop_form {
                return Err(
                    EnvelopeOutputConformanceFailure::VerifiedPopDescriptorDisagreement {
                        expected_form: forms.verified_pop_form,
                        actual_form: out.verified_pop_form,
                    },
                );
            }
            if let Some(EnvelopeVerifyPopInput::RecipientDelivery(expected_in)) =
                verify_pop_input_snapshot
            {
                verify_recipient_verify_pop_witness(expected_in, out)?;
            }
            Ok(())
        }
        (
            EnvelopeOutputForms::PairwiseVerifyPop(forms),
            EnvelopeCallOutput::VerifyPop(EnvelopeVerifyPopOutput::PairwiseDevicePairing(out)),
        ) => {
            if out.verified_pop_form != forms.verified_pop_form {
                return Err(
                    EnvelopeOutputConformanceFailure::VerifiedPopDescriptorDisagreement {
                        expected_form: forms.verified_pop_form,
                        actual_form: out.verified_pop_form,
                    },
                );
            }
            if let Some(EnvelopeVerifyPopInput::PairwiseDevicePairing(expected_in)) =
                verify_pop_input_snapshot
            {
                verify_pairwise_verify_pop_witness(expected_in, out)?;
            }
            Ok(())
        }
        (
            EnvelopeOutputForms::RecipientWrap(forms),
            EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::RecipientDelivery(out)),
        ) => {
            out.wrapped_envelope
                .decode_receipt(EnvelopeProductReceiptParams {
                    accepted_form: forms.envelope_form,
                })
                .map_err(EnvelopeOutputConformanceFailure::EnvelopeForms)?;
            let expected_mode = match plan_params {
                EnvelopeStagePlanParams::RecipientWrap(p) => p.commit_mode,
                EnvelopeStagePlanParams::RecipientGenerateKeys(_)
                | EnvelopeStagePlanParams::PairwiseGenerateKeys(_)
                | EnvelopeStagePlanParams::RecipientVerifyPop(_)
                | EnvelopeStagePlanParams::PairwiseVerifyPop(_)
                | EnvelopeStagePlanParams::PairwiseWrap(_)
                | EnvelopeStagePlanParams::RecipientUnwrap(_)
                | EnvelopeStagePlanParams::PairwiseUnwrap(_) => SingleUseCommitMode::OutputEmission,
            };
            let actual_scope = out.wrap_coins_commit_receipt.form_descriptor.scope();
            let actual_mode = out.wrap_coins_commit_receipt.commit_mode;
            if actual_scope != forms.wrap_coins_commit_scope
                || actual_mode != expected_mode
                || out.wrap_coins_commit_receipt.form_descriptor.payload_kind()
                    != SingleUsePayloadKind::Secret
            {
                return Err(
                    EnvelopeOutputConformanceFailure::WrapCoinsCommitReceiptMismatch {
                        expected_scope: forms.wrap_coins_commit_scope,
                        actual_scope,
                        expected_mode,
                        actual_mode,
                    },
                );
            }
            Ok(())
        }
        (
            EnvelopeOutputForms::PairwiseWrap(forms),
            EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::PairwiseDevicePairing(out)),
        ) => {
            out.wrapped_envelope
                .decode_receipt(EnvelopeProductReceiptParams {
                    accepted_form: forms.envelope_form,
                })
                .map_err(EnvelopeOutputConformanceFailure::EnvelopeForms)?;
            let expected_mode = match plan_params {
                EnvelopeStagePlanParams::PairwiseWrap(p) => p.commit_mode,
                EnvelopeStagePlanParams::RecipientGenerateKeys(_)
                | EnvelopeStagePlanParams::PairwiseGenerateKeys(_)
                | EnvelopeStagePlanParams::RecipientVerifyPop(_)
                | EnvelopeStagePlanParams::PairwiseVerifyPop(_)
                | EnvelopeStagePlanParams::RecipientWrap(_)
                | EnvelopeStagePlanParams::RecipientUnwrap(_)
                | EnvelopeStagePlanParams::PairwiseUnwrap(_) => SingleUseCommitMode::OutputEmission,
            };
            let actual_scope = out.wrap_coins_commit_receipt.form_descriptor.scope();
            let actual_mode = out.wrap_coins_commit_receipt.commit_mode;
            if actual_scope != forms.wrap_coins_commit_scope
                || actual_mode != expected_mode
                || out.wrap_coins_commit_receipt.form_descriptor.payload_kind()
                    != SingleUsePayloadKind::Secret
            {
                return Err(
                    EnvelopeOutputConformanceFailure::WrapCoinsCommitReceiptMismatch {
                        expected_scope: forms.wrap_coins_commit_scope,
                        actual_scope,
                        expected_mode,
                        actual_mode,
                    },
                );
            }
            Ok(())
        }
        (
            EnvelopeOutputForms::RecipientUnwrap(forms),
            EnvelopeCallOutput::Unwrap(EnvelopeUnwrapOutput::RecipientDelivery(out)),
        ) => {
            out.decrypted_credential
                .decode_receipt(CredentialProductReceiptParams {
                    accepted_form: forms.credential_form,
                })
                .map_err(EnvelopeOutputConformanceFailure::CredentialForms)?;
            if out.decrypted_credential.expose_for_custody().is_ok() {
                return Err(
                    EnvelopeOutputConformanceFailure::UnexpectedCustodyPersistenceAdmission {
                        output_slot: EnvelopeOutputSlot::DecryptedCredential,
                        expected_custody_class: SecretCustodyClass::MemoryOnly,
                    },
                );
            }
            Ok(())
        }
        (
            EnvelopeOutputForms::PairwiseUnwrap(forms),
            EnvelopeCallOutput::Unwrap(EnvelopeUnwrapOutput::PairwiseDevicePairing(out)),
        ) => {
            if out.synced_secrets_form != forms.synced_secrets_form {
                return Err(
                    EnvelopeOutputConformanceFailure::PairwiseSyncedSecretsDescriptorMismatch {
                        expected_form: forms.synced_secrets_form,
                        actual_form: out.synced_secrets_form,
                    },
                );
            }
            let secret_desc = out.synced_envelope_secrets.form_descriptor();
            let min_bytes = forms.synced_secrets_form.min_byte_length();
            let max_bytes = forms.synced_secrets_form.max_byte_length();
            let actual_bytes = secret_desc.declared_byte_length();
            let actual_material_kind = secret_desc.material_kind();
            if actual_material_kind != forms.synced_secrets_form.material_kind()
                || actual_bytes < min_bytes
                || actual_bytes > max_bytes
                || out.synced_envelope_secrets.expose_secret_bytes().len() != actual_bytes
            {
                return Err(
                    EnvelopeOutputConformanceFailure::PairwiseSyncedSecretsMaterialOrBoundsViolation {
                        actual_material_kind,
                        min_bytes,
                        max_bytes,
                        actual_bytes,
                    },
                );
            }
            out.synced_envelope_secrets
                .expose_for_custody()
                .map_err(EnvelopeOutputConformanceFailure::SecretWrapper)?;
            Ok(())
        }
        (
            EnvelopeOutputForms::RecipientGenerateKeys(_)
            | EnvelopeOutputForms::PairwiseGenerateKeys(_)
            | EnvelopeOutputForms::RecipientVerifyPop(_)
            | EnvelopeOutputForms::PairwiseVerifyPop(_)
            | EnvelopeOutputForms::RecipientWrap(_)
            | EnvelopeOutputForms::PairwiseWrap(_)
            | EnvelopeOutputForms::RecipientUnwrap(_)
            | EnvelopeOutputForms::PairwiseUnwrap(_),
            EnvelopeCallOutput::GenerateKeys(_)
            | EnvelopeCallOutput::VerifyPop(_)
            | EnvelopeCallOutput::Wrap(_)
            | EnvelopeCallOutput::Unwrap(_),
        ) => Err(
            EnvelopeOutputConformanceFailure::UnexpectedCustodyPersistenceAdmission {
                output_slot: EnvelopeOutputSlot::GeneratedPublicKey,
                expected_custody_class: SecretCustodyClass::MemoryOnly,
            },
        ),
    }
}
