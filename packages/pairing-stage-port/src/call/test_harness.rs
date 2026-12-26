//! Private `#[cfg(test)]` bounded future poller and narrowed declaration helper for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use crate::declaration::{
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingSasConfirmationFormDescriptor,
    PairingSessionFormDescriptor, PairingStageDeclaration,
    PairingStageDeclarationConstructorParamsOverrides, RecipientDeliverySecretForm,
    VerifiedAdmissionSettlementTier, build_pairing_stage_declaration,
};

const MAX_TEST_FUTURE_POLLS: u32 = 128;

/// Polls a pure-`std` future to completion in bounded steps using a no-op [`Waker`].
pub(super) fn poll_ready_once<F: Future>(future: F) -> F::Output {
    let mut future = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..MAX_TEST_FUTURE_POLLS {
        if let Poll::Ready(output) = Pin::as_mut(&mut future).poll(&mut cx) {
            return output;
        }
    }
    panic!("test future did not resolve within bounded polls");
}

/// Builds a narrowed single-combination `PairingStageDeclaration` for fast targeted contract tests.
pub(super) fn narrowed_single_suite_declaration(
    session_forms: BTreeSet<PairingSessionFormDescriptor>,
) -> PairingStageDeclaration {
    build_pairing_stage_declaration(PairingStageDeclarationConstructorParamsOverrides {
        accepted_kem_suites: Some(BTreeSet::from([PairingKemSuite::PureMlKem1024])),
        accepted_commit_reveal_forms: Some(BTreeSet::from([
            PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
        ])),
        accepted_sas_confirmation_forms: Some(BTreeSet::from([
            PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
        ])),
        accepted_session_forms: Some(session_forms),
        accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
        accepted_pq_anchor_forms: Some(BTreeSet::from([
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        ])),
        accepted_recipient_secret_forms: Some(BTreeSet::from([
            RecipientDeliverySecretForm::ModuleLweCat5,
        ])),
        minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
        ..Default::default()
    })
}
