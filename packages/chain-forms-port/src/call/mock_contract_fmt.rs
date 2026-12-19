//! `Debug`, `Display`, `std::error::Error`, closed check `ALL`/`name` mappings, and non-consuming single-use snapshot helpers for `test-support` contract runners in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParams, ClaimVoucherFormDescriptor, ClaimVoucherProduct,
    ClaimVoucherReceiptParams, SignedIntentConstructorParams, SignedIntentFormDescriptor,
    SignedIntentProduct, SignedIntentReceiptParams,
};
use subtle::ConstantTimeEq;

use crate::error::{ChainFormsSingleUseInput, ChainFormsSingleUseInputKind};
use crate::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, EncodeUnsignedIntentTranscriptInput,
    ExtractSignedIntentTranscriptInput, IntentClaimVoucherAttachment,
    IntentDeploymentAllocationAttachment, IntentSingleUseAttachments,
};

use super::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerContractDeps,
    ChainFormsConsumerContractError, ChainFormsProducerContractCheck,
    ChainFormsProducerContractDeps, ChainFormsProducerContractError, ChainFormsReceiptDecodeError,
};

impl Debug for ChainFormsProducerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainFormsProducerContractDeps")
            .field("member", &"Arc<dyn IChainFormsPort>")
            .finish()
    }
}

impl Debug for ChainFormsConsumerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainFormsConsumerContractDeps")
            .field("member", &"Arc<dyn IChainFormsPort>")
            .finish()
    }
}

impl ChainFormsProducerContractCheck {
    /// Complete ordered array of all five closed [`ChainFormsProducerContractCheck`] variants in ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::PrincipalDerivation,
        Self::StatementTranscriptFrame,
        Self::UnsignedIntentDigest,
        Self::SignedIntentAssembly,
        Self::IntentTranscriptExtraction,
    ];

    /// Total canonical lowercase snake-case spelling for this producer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrincipalDerivation => "producer_principal_derivation",
            Self::StatementTranscriptFrame => "producer_statement_transcript_frame",
            Self::UnsignedIntentDigest => "producer_unsigned_intent_digest",
            Self::SignedIntentAssembly => "producer_signed_intent_assembly",
            Self::IntentTranscriptExtraction => "producer_intent_transcript_extraction",
        }
    }
}

impl Display for ChainFormsProducerContractCheck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl ChainFormsConsumerContractCheck {
    /// Complete ordered array of all five closed [`ChainFormsConsumerContractCheck`] variants in ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::AcceptedFormsAndBounds,
        Self::UnacceptedDescriptorVariants,
        Self::OutsideDeclaredLimits,
        Self::MalformedEncodingValueRefusal,
        Self::StatelessResumeKeyMismatch,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormsAndBounds => "consumer_accepted_forms_and_bounds",
            Self::UnacceptedDescriptorVariants => "consumer_unaccepted_descriptor_variants",
            Self::OutsideDeclaredLimits => "consumer_outside_declared_limits",
            Self::MalformedEncodingValueRefusal => "consumer_malformed_encoding_value_refusal",
            Self::StatelessResumeKeyMismatch => "consumer_stateless_resume_key_mismatch",
        }
    }
}

impl Display for ChainFormsConsumerContractCheck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Display for ChainFormsReceiptDecodeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TranscriptDeclaration(err) => {
                write!(
                    f,
                    "chain-forms transcript declaration receipt decode failed: {err}"
                )
            }
            Self::DeploymentIdentity(err) => {
                write!(f, "deployment-identity receipt decode failed: {err}")
            }
            Self::MerkleRoot(err) => {
                write!(f, "merkle-commitment receipt decode failed: {err}")
            }
            Self::KeyAnchor(err) => {
                write!(f, "key-commitment receipt decode failed: {err}")
            }
            Self::CredentialMaterial(err) => {
                write!(f, "credential-forms receipt decode failed: {err}")
            }
            Self::RecipientEnvelope(err) => {
                write!(f, "envelope-and-pop-forms receipt decode failed: {err}")
            }
            Self::DeliveryStatement(err) => {
                write!(f, "delivery-statements receipt decode failed: {err}")
            }
            Self::IntentOrVoucher(err) => {
                write!(f, "intent-and-voucher-forms receipt decode failed: {err}")
            }
            Self::CompatibilitySuite(err) => {
                write!(f, "compatibility-suite receipt decode failed: {err}")
            }
        }
    }
}

impl Error for ChainFormsReceiptDecodeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::TranscriptDeclaration(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::MerkleRoot(err) => Some(err),
            Self::KeyAnchor(err) => Some(err),
            Self::CredentialMaterial(err) => Some(err),
            Self::RecipientEnvelope(err) => Some(err),
            Self::DeliveryStatement(err) => Some(err),
            Self::IntentOrVoucher(err) => Some(err),
            Self::CompatibilitySuite(err) => Some(err),
        }
    }
}

impl Display for ChainFormsProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMemberDeclaration { identifier, source } => write!(
                f,
                "chain-forms producer contract invalid declaration for {}: {source}",
                identifier.name()
            ),
            Self::ZeroProptestCases { identifier } => write!(
                f,
                "chain-forms producer contract requires proptest_cases >= 1 for {}",
                identifier.name()
            ),
            Self::CaseCountOverflow { cases_verified } => write!(
                f,
                "chain-forms producer contract cases_verified overflowed at {cases_verified}"
            ),
            Self::AcceptedInputRefused {
                check,
                identifier,
                operation,
                source,
            } => write!(
                f,
                "chain-forms producer contract check {} ({}/{}) refused accepted input: {source}",
                check.name(),
                identifier.name(),
                operation.name()
            ),
            Self::EmittedDescriptorMismatch {
                check,
                identifier,
                operation,
            } => write!(
                f,
                "chain-forms producer contract check {} ({}/{}) emitted mismatched output descriptor",
                check.name(),
                identifier.name(),
                operation.name()
            ),
            Self::ReceiptConformanceFailed {
                check,
                identifier,
                operation,
                source,
            } => write!(
                f,
                "chain-forms producer contract check {} ({}/{}) failed receipt conformance: {source}",
                check.name(),
                identifier.name(),
                operation.name()
            ),
            Self::SingleUseAttachmentLostOrMutated {
                check,
                identifier,
                operation,
            } => write!(
                f,
                "chain-forms producer contract check {} ({}/{}) lost or mutated single-use attachment",
                check.name(),
                identifier.name(),
                operation.name()
            ),
            Self::NonDeterministicOutputOrTxid {
                check,
                identifier,
                operation,
            } => write!(
                f,
                "chain-forms producer contract check {} ({}/{}) violated output determinism or X33 txid invariance",
                check.name(),
                identifier.name(),
                operation.name()
            ),
        }
    }
}

impl Error for ChainFormsProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidMemberDeclaration { source, .. } => Some(source),
            Self::AcceptedInputRefused { source, .. } => Some(source),
            Self::ReceiptConformanceFailed { source, .. } => Some(source),
            Self::ZeroProptestCases { .. }
            | Self::CaseCountOverflow { .. }
            | Self::EmittedDescriptorMismatch { .. }
            | Self::SingleUseAttachmentLostOrMutated { .. }
            | Self::NonDeterministicOutputOrTxid { .. } => None,
        }
    }
}

impl Display for ChainFormsConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMemberDeclaration { identifier, source } => write!(
                f,
                "chain-forms consumer contract invalid declaration for {}: {source}",
                identifier.name()
            ),
            Self::ZeroProptestCases { identifier } => write!(
                f,
                "chain-forms consumer contract requires proptest_cases >= 1 for {}",
                identifier.name()
            ),
            Self::CaseCountOverflow { cases_verified } => write!(
                f,
                "chain-forms consumer contract cases_verified overflowed at {cases_verified}"
            ),
            Self::AcceptedBoundarySampleRefused {
                check,
                identifier,
                operation,
                source,
            } => write!(
                f,
                "chain-forms consumer contract check {} ({}/{}) refused accepted boundary sample: {source}",
                check.name(),
                identifier.name(),
                operation.name()
            ),
            Self::UnacceptedFormOrBoundAdmitted {
                check,
                identifier,
                operation,
            } => write!(
                f,
                "chain-forms consumer contract check {} ({}/{}) admitted unaccepted descriptor or out-of-bound sample",
                check.name(),
                identifier.name(),
                operation.name()
            ),
            Self::MalformedOrResumeSamplePassed {
                check,
                identifier,
                operation,
            } => write!(
                f,
                "chain-forms consumer contract check {} ({}/{}) passed malformed encoding or stateless ResumeByKey",
                check.name(),
                identifier.name(),
                operation.name()
            ),
            Self::UnexpectedErrorDispositionOrContext {
                check,
                identifier,
                operation,
                expected_disposition,
                actual_error,
            } => write!(
                f,
                "chain-forms consumer contract check {} ({}/{}) expected disposition {}, got {actual_error}",
                check.name(),
                identifier.name(),
                operation.name(),
                expected_disposition.name()
            ),
            Self::UnconsumedSingleUseRecoveryMismatch {
                check,
                identifier,
                operation,
                expected_inputs,
                actual_error,
            } => write!(
                f,
                "chain-forms consumer contract check {} ({}/{}) expected {expected_inputs} recovered single-use inputs on {actual_error}",
                check.name(),
                identifier.name(),
                operation.name()
            ),
        }
    }
}

impl Error for ChainFormsConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidMemberDeclaration { source, .. } => Some(source),
            Self::AcceptedBoundarySampleRefused { source, .. } => Some(source),
            Self::ZeroProptestCases { .. }
            | Self::CaseCountOverflow { .. }
            | Self::UnacceptedFormOrBoundAdmitted { .. }
            | Self::MalformedOrResumeSamplePassed { .. }
            | Self::UnexpectedErrorDispositionOrContext { .. }
            | Self::UnconsumedSingleUseRecoveryMismatch { .. } => None,
        }
    }
}

pub(super) struct SingleUseExpectationSnapshot {
    kind: ChainFormsSingleUseInputKind,
    twin: Option<ChainFormsSingleUseInput>,
    signed_form: Option<SignedIntentFormDescriptor>,
    voucher_form: Option<ClaimVoucherFormDescriptor>,
    custody_bytes: Option<Vec<u8>>,
}

pub(super) fn clone_single_use_wrapper_for_test(wrapper: &SingleUseWrapper) -> SingleUseWrapper {
    let form = wrapper.form_descriptor();
    let raw = wrapper.expose_secret_bytes().to_vec();
    match form {
        SingleUseFormDescriptor::PublicUnscoped { .. } => {
            SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: form,
                material: SingleUseMaterial::Public(raw),
            })
            .expect("cloning valid PublicUnscoped SingleUseWrapper in test-support")
        }
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: raw,
            })
            .expect("cloning valid SecretWrapper in test-support");
            SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: form,
                material: SingleUseMaterial::Secret(secret),
            })
            .expect("cloning valid secret-backed SingleUseWrapper in test-support")
        }
    }
}

pub(super) fn try_clone_claim_voucher_for_test(
    voucher: &ClaimVoucherProduct,
) -> Option<ClaimVoucherProduct> {
    let form = voucher.form_descriptor();
    let view = voucher
        .decode_receipt(ClaimVoucherReceiptParams {
            accepted_form: form,
        })
        .ok()?;
    ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
        form_descriptor: form,
        view,
    })
    .ok()
}

pub(super) fn try_clone_signed_intent_for_test(
    signed: &SignedIntentProduct,
) -> Option<SignedIntentProduct> {
    let form = signed.form_descriptor();
    let view = signed
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: form,
        })
        .ok()?;
    SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor: form,
        view,
    })
    .ok()
}

pub(super) fn snapshot_input_single_use(
    input: &ChainFormsInput,
) -> Vec<SingleUseExpectationSnapshot> {
    match input {
        ChainFormsInput::DerivePrincipal(_)
        | ChainFormsInput::EncodeStatementTranscript(_)
        | ChainFormsInput::AssembleSignedIntent(_) => Vec::new(),
        ChainFormsInput::EncodeUnsignedIntentTranscript(boxed) => {
            let mut out = Vec::new();
            match &boxed.single_use_attachments.deployment_allocation {
                IntentDeploymentAllocationAttachment::Absent => (),
                IntentDeploymentAllocationAttachment::SingleUseAllocation(wrapper) => {
                    out.push(SingleUseExpectationSnapshot {
                        kind: ChainFormsSingleUseInputKind::BoundaryWrapper,
                        twin: Some(ChainFormsSingleUseInput::BoundaryWrapper(
                            clone_single_use_wrapper_for_test(wrapper),
                        )),
                        signed_form: None,
                        voucher_form: None,
                        custody_bytes: wrapper.expose_for_custody().ok().map(<[u8]>::to_vec),
                    });
                }
            }
            match &boxed.single_use_attachments.claim_voucher {
                IntentClaimVoucherAttachment::Absent => (),
                IntentClaimVoucherAttachment::ClaimVoucher(voucher) => {
                    out.push(SingleUseExpectationSnapshot {
                        kind: ChainFormsSingleUseInputKind::ClaimVoucher,
                        twin: try_clone_claim_voucher_for_test(voucher)
                            .map(ChainFormsSingleUseInput::ClaimVoucher),
                        signed_form: None,
                        voucher_form: Some(voucher.form_descriptor()),
                        custody_bytes: voucher.expose_for_custody().ok().map(<[u8]>::to_vec),
                    });
                }
            }
            out
        }
        ChainFormsInput::ExtractSignedIntentTranscript(extract) => {
            vec![SingleUseExpectationSnapshot {
                kind: ChainFormsSingleUseInputKind::SignedIntent,
                twin: try_clone_signed_intent_for_test(&extract.signed_intent)
                    .map(ChainFormsSingleUseInput::SignedIntent),
                signed_form: Some(extract.signed_intent.form_descriptor()),
                voucher_form: None,
                custody_bytes: extract
                    .signed_intent
                    .expose_for_custody()
                    .ok()
                    .map(<[u8]>::to_vec),
            }]
        }
    }
}

pub(super) fn snapshot_envelope_single_use(
    envelope: &ChainFormsInvocationEnvelope,
) -> Vec<SingleUseExpectationSnapshot> {
    match envelope {
        ChainFormsInvocationEnvelope::ResumeByKey => Vec::new(),
        ChainFormsInvocationEnvelope::Fresh(input) => snapshot_input_single_use(input),
    }
}

pub(super) fn verify_recovered_single_use_snapshots(
    expected_count: usize,
    snapshots: &[SingleUseExpectationSnapshot],
    actual: &[ChainFormsSingleUseInput],
) -> bool {
    if actual.len() != expected_count || actual.len() != snapshots.len() {
        return false;
    }
    for (snap, recovered) in snapshots.iter().zip(actual.iter()) {
        if recovered.kind() != snap.kind {
            return false;
        }
        if let Some(ref twin) = snap.twin {
            if recovered != twin {
                return false;
            }
            continue;
        }
        if recovered.signed_intent_form_descriptor() != snap.signed_form
            || recovered.claim_voucher_form_descriptor() != snap.voucher_form
        {
            return false;
        }
        let actual_bytes = match recovered {
            ChainFormsSingleUseInput::BoundaryWrapper(w) => {
                w.expose_for_custody().ok().map(<[u8]>::to_vec)
            }
            ChainFormsSingleUseInput::SignedIntent(s) => {
                s.expose_for_custody().ok().map(<[u8]>::to_vec)
            }
            ChainFormsSingleUseInput::ClaimVoucher(v) => {
                v.expose_for_custody().ok().map(<[u8]>::to_vec)
            }
        };
        match (&snap.custody_bytes, &actual_bytes) {
            (Some(exp_b), Some(act_b)) => {
                if exp_b.len() != act_b.len()
                    || !bool::from(exp_b.as_slice().ct_eq(act_b.as_slice()))
                {
                    return false;
                }
            }
            (None, None) => (),
            (Some(_), None) | (None, Some(_)) => return false,
        }
    }
    true
}

pub(super) fn try_clone_valid_attachments(
    attachments: &IntentSingleUseAttachments,
) -> Option<IntentSingleUseAttachments> {
    let deployment_allocation = match &attachments.deployment_allocation {
        IntentDeploymentAllocationAttachment::Absent => {
            IntentDeploymentAllocationAttachment::Absent
        }
        IntentDeploymentAllocationAttachment::SingleUseAllocation(w) => {
            IntentDeploymentAllocationAttachment::SingleUseAllocation(
                clone_single_use_wrapper_for_test(w),
            )
        }
    };
    let claim_voucher = match &attachments.claim_voucher {
        IntentClaimVoucherAttachment::Absent => IntentClaimVoucherAttachment::Absent,
        IntentClaimVoucherAttachment::ClaimVoucher(v) => {
            IntentClaimVoucherAttachment::ClaimVoucher(try_clone_claim_voucher_for_test(v)?)
        }
    };
    Some(IntentSingleUseAttachments {
        deployment_allocation,
        claim_voucher,
    })
}

pub(super) fn try_clone_valid_input(input: &ChainFormsInput) -> Option<ChainFormsInput> {
    match input {
        ChainFormsInput::DerivePrincipal(d) => Some(ChainFormsInput::DerivePrincipal(d.clone())),
        ChainFormsInput::EncodeStatementTranscript(s) => {
            Some(ChainFormsInput::EncodeStatementTranscript(s.clone()))
        }
        ChainFormsInput::AssembleSignedIntent(a) => {
            Some(ChainFormsInput::AssembleSignedIntent(a.clone()))
        }
        ChainFormsInput::EncodeUnsignedIntentTranscript(u) => {
            Some(ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                EncodeUnsignedIntentTranscriptInput {
                    caip2_chain_id: u.caip2_chain_id.clone(),
                    target_contract: u.target_contract.clone(),
                    acting_identity: u.acting_identity.clone(),
                    action_kind: u.action_kind,
                    intent_nonce: u.intent_nonce,
                    expires_at_unix_seconds: u.expires_at_unix_seconds,
                    call_payload: u.call_payload.clone(),
                    protocol_attachments: u.protocol_attachments.clone(),
                    single_use_attachments: try_clone_valid_attachments(&u.single_use_attachments)?,
                },
            )))
        }
        ChainFormsInput::ExtractSignedIntentTranscript(e) => Some(
            ChainFormsInput::ExtractSignedIntentTranscript(ExtractSignedIntentTranscriptInput {
                signed_intent: try_clone_signed_intent_for_test(&e.signed_intent)?,
            }),
        ),
    }
}
