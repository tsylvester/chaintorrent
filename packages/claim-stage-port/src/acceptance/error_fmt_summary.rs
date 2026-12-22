//! Secret-free descriptor and capability-set formatting helpers for [`super::error_fmt`].

use std::collections::BTreeSet;
use std::fmt::{Formatter, Result as FmtResult};

use protocol_products::merkle_commitment::MerkleRootForm;
use protocol_products::swarm_locators::SwarmLocatorForm;

use crate::declaration::{
    ClaimStageInnerCapability, ClaimStageInputFormDescriptor, ClaimStageOutputFormDescriptor,
};

pub(super) fn write_capability_set(
    formatter: &mut Formatter<'_>,
    capabilities: &BTreeSet<ClaimStageInnerCapability>,
) -> FmtResult {
    formatter.write_str("[")?;
    for (index, capability) in capabilities.iter().enumerate() {
        if index > 0 {
            formatter.write_str(", ")?;
        }
        formatter.write_str(capability.name())?;
    }
    formatter.write_str("]")
}

pub(super) fn write_merkle_root_form(
    formatter: &mut Formatter<'_>,
    form: MerkleRootForm,
) -> FmtResult {
    match form.scheme_id() {
        Some(scheme_id) => write!(
            formatter,
            "{}/{}/{}",
            form.role().name(),
            scheme_id.name(),
            form.codec_kind().name()
        ),
        None => write!(
            formatter,
            "{}/{}",
            form.role().name(),
            form.codec_kind().name()
        ),
    }
}

pub(super) fn write_swarm_locator_form(
    formatter: &mut Formatter<'_>,
    form: SwarmLocatorForm,
) -> FmtResult {
    write!(
        formatter,
        "{}/{}/{}/{}",
        form.locator_kind().name(),
        form.scope().name(),
        form.scheme_id().name(),
        form.codec_kind().name()
    )
}

pub(super) fn write_input_form_summary(
    formatter: &mut Formatter<'_>,
    form: ClaimStageInputFormDescriptor,
) -> FmtResult {
    match form {
        ClaimStageInputFormDescriptor::Voucher {
            voucher_form,
            proof_class,
            ..
        } => write!(
            formatter,
            "{}({}, {})",
            form.input_slot().name(),
            voucher_form.name(),
            proof_class.name()
        ),
        ClaimStageInputFormDescriptor::Intent {
            intent_form,
            caip2_namespace,
            action_kind,
            ..
        } => write!(
            formatter,
            "{}({}, {}, {})",
            form.input_slot().name(),
            intent_form.name(),
            caip2_namespace.name(),
            action_kind.name()
        ),
        ClaimStageInputFormDescriptor::ClaimantParameterSet {
            parameter_set_form,
            lifecycle_action,
            ..
        } => write!(
            formatter,
            "{}({}, {})",
            form.input_slot().name(),
            parameter_set_form.name(),
            lifecycle_action.name()
        ),
        ClaimStageInputFormDescriptor::ClaimantPqAnchor {
            pq_commitment_form,
            signer_scheme,
        } => write!(
            formatter,
            "{}({}, {})",
            form.input_slot().name(),
            pq_commitment_form.name(),
            signer_scheme.name()
        ),
        ClaimStageInputFormDescriptor::VerifierKey {
            handshake_form,
            verifier_scheme,
            ..
        } => write!(
            formatter,
            "{}({}, {})",
            form.input_slot().name(),
            handshake_form.name(),
            verifier_scheme.name()
        ),
        ClaimStageInputFormDescriptor::EscrowHashCard {
            hash_card_form,
            statement_form,
            chain_forms,
            ..
        } => write!(
            formatter,
            "{}({}, {}, {})",
            form.input_slot().name(),
            hash_card_form.name(),
            statement_form.name(),
            chain_forms.name()
        ),
        ClaimStageInputFormDescriptor::HandoverSecret {
            issuance_secret_form,
            handover_envelope_form,
            ..
        } => write!(
            formatter,
            "{}({}, {})",
            form.input_slot().name(),
            issuance_secret_form.name(),
            handover_envelope_form.name()
        ),
        ClaimStageInputFormDescriptor::HandoverProof {
            statement_form,
            proof_form,
            verifier_form,
        } => write!(
            formatter,
            "{}({}, {}, {})",
            form.input_slot().name(),
            statement_form.name(),
            proof_form.name(),
            verifier_form.name()
        ),
        ClaimStageInputFormDescriptor::SidecarBundle {
            sidecar_entry_form,
            mutation_policy,
            ..
        } => write!(
            formatter,
            "{}({}, {})",
            form.input_slot().name(),
            sidecar_entry_form.name(),
            mutation_policy.name()
        ),
        ClaimStageInputFormDescriptor::SuccessorDeployment {
            deployment_id_form,
            content_terms_form,
            ..
        } => write!(
            formatter,
            "{}({}, {})",
            form.input_slot().name(),
            deployment_id_form.name(),
            content_terms_form.name()
        ),
        ClaimStageInputFormDescriptor::ReplacementDelivery {
            statement_form,
            credential_form,
            purpose,
            ..
        } => write!(
            formatter,
            "{}({}, {}, {})",
            form.input_slot().name(),
            statement_form.name(),
            credential_form.name(),
            purpose.name()
        ),
    }
}

pub(super) fn write_output_form_summary(
    formatter: &mut Formatter<'_>,
    form: ClaimStageOutputFormDescriptor,
) -> FmtResult {
    match form {
        ClaimStageOutputFormDescriptor::AuthorityReceipt {
            voucher_form,
            claimant_parameter_set_form,
            ..
        } => write!(
            formatter,
            "{}({}, {})",
            form.output_slot().name(),
            voucher_form.name(),
            claimant_parameter_set_form.name()
        ),
        ClaimStageOutputFormDescriptor::HandoverAcceptance {
            issuance_secret_form,
            envelope_algebra,
            ..
        } => write!(
            formatter,
            "{}({}, {})",
            form.output_slot().name(),
            issuance_secret_form.name(),
            envelope_algebra.name()
        ),
        ClaimStageOutputFormDescriptor::AddedSidecar {
            sidecar_entry_form,
            mutation_policy,
            ..
        } => write!(
            formatter,
            "{}({}, {})",
            form.output_slot().name(),
            sidecar_entry_form.name(),
            mutation_policy.name()
        ),
        ClaimStageOutputFormDescriptor::SuccessorHashCard {
            hash_card_form,
            sidecar_entry_form,
            ..
        } => write!(
            formatter,
            "{}({}, {})",
            form.output_slot().name(),
            hash_card_form.name(),
            sidecar_entry_form.name()
        ),
        ClaimStageOutputFormDescriptor::MigratedCredential {
            statement_form,
            envelope_form,
            purpose,
            ..
        } => write!(
            formatter,
            "{}({}, {}, {})",
            form.output_slot().name(),
            statement_form.name(),
            envelope_form.name(),
            purpose.name()
        ),
        ClaimStageOutputFormDescriptor::RetiredParameterSet {
            parameter_set_digest_form,
            lifecycle_action,
            ..
        } => write!(
            formatter,
            "{}({}, {})",
            form.output_slot().name(),
            parameter_set_digest_form.name(),
            lifecycle_action.name()
        ),
    }
}
