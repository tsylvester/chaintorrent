//! Form-descriptor-only, secret-free `Debug` and `Display` implementations for all secret- and single-use-bearing port input, envelope, payload, parameter, and parts records in [`super`].

use std::fmt::{self, Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::capsule_and_key_forms::{
    SingleUseEncapsulatedKeyProduct, SingleUsePieceGroupKeyProduct,
};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use super::interface_inputs::{
    DeploymentBootstrapInput, DeploymentBootstrapInputConstructorParams,
    DeploymentBootstrapInputParts, EscrowKemAndDeliveryInput,
    EscrowKemAndDeliveryInputConstructorParams, EscrowKemAndDeliveryInputParts,
    FirstFinderDurableBootstrapInput, FirstFinderDurableBootstrapInputConstructorParams,
    FirstFinderDurableBootstrapInputParts, FirstFinderStageFreshInput,
    FirstFinderStageInvocationEnvelope, FirstFinderStagePortPayload,
    FirstFinderStagePortPayloadParams, FirstFinderStagePortPayloadParts,
    RegistrationAndSeedingInput, RegistrationAndSeedingInputConstructorParams,
    RegistrationAndSeedingInputParts,
};

struct DeploymentBootstrapDebugFields<'a> {
    type_name: &'static str,
    origin_name: &'static str,
    statement_form: protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor,
    release_form: protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor,
    deployment_id_form: protocol_products::deployment_identity::DeploymentIdFormDescriptor,
    iv_form: boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor,
    geometry_form: protocol_products::piece_geometry::PieceGeometryForm,
    group_count: usize,
    key_forms: &'a [protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor],
    entropy_form: boundary_wrappers::secret_wrapper::SecretFormDescriptor,
    cipher_state_form: boundary_wrappers::secret_wrapper::SecretFormDescriptor,
    trapdoor_form: Option<boundary_wrappers::secret_wrapper::SecretFormDescriptor>,
    closure_count: usize,
}

fn fmt_deployment_bootstrap_summary(
    f: &mut Formatter<'_>,
    fields: &DeploymentBootstrapDebugFields<'_>,
) -> fmt::Result {
    f.debug_struct(fields.type_name)
        .field("origin", &fields.origin_name)
        .field("compatibility_statement_form", &fields.statement_form)
        .field("admitted_release_set_form", &fields.release_form)
        .field("deployment_id_form", &fields.deployment_id_form)
        .field("payload_cipher_iv_form", &fields.iv_form)
        .field("piece_geometry_form", &fields.geometry_form)
        .field("group_index_count", &fields.group_count)
        .field("piece_group_key_forms", &fields.key_forms)
        .field("entropy_draw_form", &fields.entropy_form)
        .field("cipher_state_form", &fields.cipher_state_form)
        .field("trapdoor_intermediate_form", &fields.trapdoor_form)
        .field("dependency_closure_count", &fields.closure_count)
        .finish()
}

impl Debug for DeploymentBootstrapInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let key_forms: Vec<_> = self
            .piece_group_keys
            .iter()
            .map(SingleUsePieceGroupKeyProduct::form_descriptor)
            .collect();
        fmt_deployment_bootstrap_summary(
            f,
            &DeploymentBootstrapDebugFields {
                type_name: "DeploymentBootstrapInputConstructorParams",
                origin_name: self.origin.name(),
                statement_form: self.compatibility_statement.form_descriptor(),
                release_form: self.admitted_release_set.form_descriptor(),
                deployment_id_form: self.deployment_id_allocation.form_descriptor(),
                iv_form: self.payload_cipher_iv.form_descriptor(),
                geometry_form: self.piece_geometry.form(),
                group_count: self.group_indices.len(),
                key_forms: &key_forms,
                entropy_form: self.entropy_draw.form_descriptor(),
                cipher_state_form: self.cipher_state.form_descriptor(),
                trapdoor_form: self
                    .trapdoor_intermediate
                    .as_ref()
                    .map(SecretWrapper::form_descriptor),
                closure_count: self.dependency_closure_asset_roots.len(),
            },
        )
    }
}

impl Display for DeploymentBootstrapInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DeploymentBootstrapInputConstructorParams(origin={}, statement={:?}, keys={}, closure={})",
            self.origin.name(),
            self.compatibility_statement.form_descriptor(),
            self.piece_group_keys.len(),
            self.dependency_closure_asset_roots.len(),
        )
    }
}

impl Debug for DeploymentBootstrapInputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let key_forms: Vec<_> = self
            .piece_group_keys
            .as_slice()
            .iter()
            .map(SingleUsePieceGroupKeyProduct::form_descriptor)
            .collect();
        fmt_deployment_bootstrap_summary(
            f,
            &DeploymentBootstrapDebugFields {
                type_name: "DeploymentBootstrapInputParts",
                origin_name: self.origin.name(),
                statement_form: self.compatibility_statement.form_descriptor(),
                release_form: self.admitted_release_set.form_descriptor(),
                deployment_id_form: self.deployment_id_allocation.form_descriptor(),
                iv_form: self.payload_cipher_iv.form_descriptor(),
                geometry_form: self.piece_geometry.form(),
                group_count: self.group_indices.len(),
                key_forms: &key_forms,
                entropy_form: self.entropy_draw.form_descriptor(),
                cipher_state_form: self.cipher_state.form_descriptor(),
                trapdoor_form: self
                    .trapdoor_intermediate
                    .as_ref()
                    .map(SecretWrapper::form_descriptor),
                closure_count: self.dependency_closure_asset_roots.len(),
            },
        )
    }
}

impl Display for DeploymentBootstrapInputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DeploymentBootstrapInputParts(origin={}, statement={:?}, keys={}, closure={})",
            self.origin.name(),
            self.compatibility_statement.form_descriptor(),
            self.piece_group_keys.len(),
            self.dependency_closure_asset_roots.len(),
        )
    }
}

impl Debug for DeploymentBootstrapInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeploymentBootstrapInput")
            .field("form_descriptor", &self.form_descriptor)
            .field("group_index_count", &self.group_indices.len())
            .field("piece_group_key_count", &self.piece_group_keys.len())
            .field(
                "dependency_closure_count",
                &self.dependency_closure_asset_roots.len(),
            )
            .finish()
    }
}

impl Display for DeploymentBootstrapInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DeploymentBootstrapInput(origin={}, statement={:?}, keys={}, closure={})",
            self.origin.name(),
            self.form_descriptor.compatibility_statement_form(),
            self.piece_group_keys.len(),
            self.dependency_closure_asset_roots.len(),
        )
    }
}

impl Debug for EscrowKemAndDeliveryInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let enc_key_forms: Vec<_> = self
            .encapsulated_keys
            .iter()
            .map(SingleUseEncapsulatedKeyProduct::form_descriptor)
            .collect();
        f.debug_struct("EscrowKemAndDeliveryInputConstructorParams")
            .field("parameter_set_form", &self.parameter_set.form_descriptor())
            .field(
                "issuance_secret_form",
                &self.issuance_secret.form_descriptor(),
            )
            .field(
                "self_grant_credential_form",
                &self.self_grant_credential.form_descriptor(),
            )
            .field(
                "mint_reissue_witness_form",
                &self.mint_reissue_witness.form_descriptor(),
            )
            .field("capsule_count", &self.capsules.len())
            .field("encapsulated_key_forms", &enc_key_forms)
            .field(
                "wrapped_piece_group_key_count",
                &self.wrapped_piece_group_keys.len(),
            )
            .field("sidecar_entry_count", &self.sidecar_entries.len())
            .field(
                "self_grant_envelope_form",
                &self.self_grant_envelope.form_descriptor(),
            )
            .field(
                "self_grant_wrap_coins_form",
                &self.self_grant_wrap_coins.form_descriptor(),
            )
            .field(
                "self_grant_statement_form",
                &self.self_grant_statement.form_descriptor(),
            )
            .field(
                "self_grant_proof_form",
                &self.self_grant_proof.form_descriptor(),
            )
            .field(
                "self_grant_interval_form",
                &self.self_grant_interval.form_descriptor(),
            )
            .finish()
    }
}

impl Display for EscrowKemAndDeliveryInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EscrowKemAndDeliveryInputConstructorParams(parameter_set={:?}, sidecars={}, statement={:?})",
            self.parameter_set.form_descriptor(),
            self.sidecar_entries.len(),
            self.self_grant_statement.form_descriptor(),
        )
    }
}

impl Debug for EscrowKemAndDeliveryInputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let enc_key_forms: Vec<_> = self
            .encapsulated_keys
            .as_slice()
            .iter()
            .map(SingleUseEncapsulatedKeyProduct::form_descriptor)
            .collect();
        f.debug_struct("EscrowKemAndDeliveryInputParts")
            .field("parameter_set_form", &self.parameter_set.form_descriptor())
            .field(
                "issuance_secret_form",
                &self.issuance_secret.form_descriptor(),
            )
            .field(
                "mint_reissue_witness_form",
                &self.mint_reissue_witness.form_descriptor(),
            )
            .field("capsule_count", &self.capsules.len())
            .field("encapsulated_key_forms", &enc_key_forms)
            .field("sidecar_entry_count", &self.sidecar_entries.len())
            .field(
                "self_grant_wrap_coins_form",
                &self.self_grant_wrap_coins.form_descriptor(),
            )
            .field(
                "self_grant_statement_form",
                &self.self_grant_statement.form_descriptor(),
            )
            .finish()
    }
}

impl Display for EscrowKemAndDeliveryInputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EscrowKemAndDeliveryInputParts(parameter_set={:?}, sidecars={}, statement={:?})",
            self.parameter_set.form_descriptor(),
            self.sidecar_entries.len(),
            self.self_grant_statement.form_descriptor(),
        )
    }
}

impl Debug for EscrowKemAndDeliveryInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("EscrowKemAndDeliveryInput")
            .field("form_descriptor", &self.form_descriptor)
            .field("sidecar_entry_count", &self.sidecar_entries.len())
            .finish()
    }
}

impl Display for EscrowKemAndDeliveryInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EscrowKemAndDeliveryInput(parameter_set={:?}, sidecars={}, statement={:?})",
            self.form_descriptor.parameter_set_form(),
            self.sidecar_entries.len(),
            self.form_descriptor.self_grant_statement_form(),
        )
    }
}

impl Debug for RegistrationAndSeedingInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let intent_forms: Vec<_> = self
            .signed_intents
            .iter()
            .map(SignedIntentProduct::form_descriptor)
            .collect();
        f.debug_struct("RegistrationAndSeedingInputConstructorParams")
            .field("hash_card_form", &self.hash_card.form_descriptor())
            .field("caip2_namespace", &self.caip2_chain_id.namespace().name())
            .field("signed_intent_forms", &intent_forms)
            .field("ciphertext_locator_count", &self.ciphertext_locators.len())
            .field("sidecar_locator_count", &self.sidecar_locators.len())
            .field(
                "initial_candidate_peer_count",
                &self.initial_candidate_peers.len(),
            )
            .field("idempotency_scope", &self.idempotency_scope.name())
            .finish()
    }
}

impl Display for RegistrationAndSeedingInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RegistrationAndSeedingInputConstructorParams(hash_card={:?}, intents={}, locators=({}, {}))",
            self.hash_card.form_descriptor(),
            self.signed_intents.len(),
            self.ciphertext_locators.len(),
            self.sidecar_locators.len(),
        )
    }
}

impl Debug for RegistrationAndSeedingInputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let intent_forms: Vec<_> = self
            .signed_intents
            .as_slice()
            .iter()
            .map(SignedIntentProduct::form_descriptor)
            .collect();
        f.debug_struct("RegistrationAndSeedingInputParts")
            .field("hash_card_form", &self.hash_card.form_descriptor())
            .field("caip2_namespace", &self.caip2_chain_id.namespace().name())
            .field("signed_intent_forms", &intent_forms)
            .field("ciphertext_locator_count", &self.ciphertext_locators.len())
            .field("sidecar_locator_count", &self.sidecar_locators.len())
            .field(
                "initial_candidate_peer_count",
                &self.initial_candidate_peers.len(),
            )
            .field("idempotency_scope", &self.idempotency_scope.name())
            .finish()
    }
}

impl Display for RegistrationAndSeedingInputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RegistrationAndSeedingInputParts(hash_card={:?}, intents={}, locators=({}, {}))",
            self.hash_card.form_descriptor(),
            self.signed_intents.len(),
            self.ciphertext_locators.len(),
            self.sidecar_locators.len(),
        )
    }
}

impl Debug for RegistrationAndSeedingInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationAndSeedingInput")
            .field("form_descriptor", &self.form_descriptor)
            .field("signed_intent_count", &self.signed_intents.len())
            .field("ciphertext_locator_count", &self.ciphertext_locators.len())
            .field("sidecar_locator_count", &self.sidecar_locators.len())
            .field(
                "initial_candidate_peer_count",
                &self.initial_candidate_peers.len(),
            )
            .finish()
    }
}

impl Display for RegistrationAndSeedingInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RegistrationAndSeedingInput(hash_card={:?}, intents={}, locators=({}, {}))",
            self.form_descriptor.hash_card_form(),
            self.signed_intents.len(),
            self.ciphertext_locators.len(),
            self.sidecar_locators.len(),
        )
    }
}

impl Debug for FirstFinderDurableBootstrapInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderDurableBootstrapInputConstructorParams")
            .field(
                "foreground_plaintext_root_form",
                &self.foreground_ingest.plaintext_root_form(),
            )
            .field("deployment_bootstrap", &self.deployment_bootstrap)
            .field("escrow_kem_and_delivery", &self.escrow_kem_and_delivery)
            .field("registration_and_seeding", &self.registration_and_seeding)
            .finish()
    }
}

impl Display for FirstFinderDurableBootstrapInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FirstFinderDurableBootstrapInputConstructorParams(origin={}, groups={}, intents={})",
            self.deployment_bootstrap.origin().name(),
            self.deployment_bootstrap.piece_group_keys().len(),
            self.registration_and_seeding.signed_intents().len(),
        )
    }
}

impl Debug for FirstFinderDurableBootstrapInputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderDurableBootstrapInputParts")
            .field(
                "foreground_plaintext_root_form",
                &self.foreground_ingest.plaintext_root_form(),
            )
            .field("deployment_bootstrap", &self.deployment_bootstrap)
            .field("escrow_kem_and_delivery", &self.escrow_kem_and_delivery)
            .field("registration_and_seeding", &self.registration_and_seeding)
            .finish()
    }
}

impl Display for FirstFinderDurableBootstrapInputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FirstFinderDurableBootstrapInputParts(origin={}, groups={}, intents={})",
            self.deployment_bootstrap.origin().name(),
            self.deployment_bootstrap.piece_group_keys().len(),
            self.registration_and_seeding.signed_intents().len(),
        )
    }
}

impl Debug for FirstFinderDurableBootstrapInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderDurableBootstrapInput")
            .field(
                "foreground_plaintext_root_form",
                &self.foreground_ingest.plaintext_root_form(),
            )
            .field("deployment_bootstrap", &self.deployment_bootstrap)
            .field("escrow_kem_and_delivery", &self.escrow_kem_and_delivery)
            .field("registration_and_seeding", &self.registration_and_seeding)
            .finish()
    }
}

impl Display for FirstFinderDurableBootstrapInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FirstFinderDurableBootstrapInput(origin={}, groups={}, intents={})",
            self.deployment_bootstrap.origin().name(),
            self.deployment_bootstrap.piece_group_keys().len(),
            self.registration_and_seeding.signed_intents().len(),
        )
    }
}

impl Debug for FirstFinderStageFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForegroundIngest(ingest) => f
                .debug_tuple("ForegroundIngest")
                .field(&ingest.plaintext_root_form())
                .finish(),
            Self::DurableBootstrap(durable) => {
                f.debug_tuple("DurableBootstrap").field(durable).finish()
            }
        }
    }
}

impl Display for FirstFinderStageFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForegroundIngest(ingest) => write!(
                f,
                "FirstFinderStageFreshInput::ForegroundIngest(root_form={:?})",
                ingest.plaintext_root_form()
            ),
            Self::DurableBootstrap(durable) => {
                write!(f, "FirstFinderStageFreshInput::DurableBootstrap({durable})")
            }
        }
    }
}

impl Debug for FirstFinderStageInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fresh(fresh) => f.debug_tuple("Fresh").field(fresh).finish(),
            Self::ResumeByKey(resume) => f.debug_tuple("ResumeByKey").field(resume).finish(),
        }
    }
}

impl Display for FirstFinderStageInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fresh(fresh) => write!(f, "FirstFinderStageInvocationEnvelope::Fresh({fresh})"),
            Self::ResumeByKey(resume) => write!(
                f,
                "FirstFinderStageInvocationEnvelope::ResumeByKey(fencing_token={:?}, checkpoint={:?})",
                resume.fencing_token(),
                resume.last_observed_checkpoint(),
            ),
        }
    }
}

impl Debug for FirstFinderStagePortPayloadParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStagePortPayloadParams")
            .field("scope", &self.idempotency_key.execution_scope_kind().name())
            .field("invocation_kind", &self.envelope.kind().name())
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for FirstFinderStagePortPayloadParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FirstFinderStagePortPayloadParams(scope={}, kind={})",
            self.idempotency_key.execution_scope_kind().name(),
            self.envelope.kind().name(),
        )
    }
}

impl Debug for FirstFinderStagePortPayloadParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStagePortPayloadParts")
            .field("scope", &self.idempotency_key.execution_scope_kind().name())
            .field("invocation_kind", &self.envelope.kind().name())
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for FirstFinderStagePortPayloadParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FirstFinderStagePortPayloadParts(scope={}, kind={})",
            self.idempotency_key.execution_scope_kind().name(),
            self.envelope.kind().name(),
        )
    }
}

impl Debug for FirstFinderStagePortPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStagePortPayload")
            .field("scope", &self.idempotency_key.execution_scope_kind().name())
            .field("invocation_kind", &self.envelope.kind().name())
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for FirstFinderStagePortPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FirstFinderStagePortPayload(scope={}, kind={})",
            self.idempotency_key.execution_scope_kind().name(),
            self.envelope.kind().name(),
        )
    }
}
