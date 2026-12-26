//! Deterministic `test-support` [`StageAcceptanceInput`] fixture helpers for families `Lifecycle` through `Wallet` for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use lifecycle_port::acceptance::build_lifecycle_acceptance_payload;
use lifecycle_port::declaration::build_lifecycle_stage_plan_params;
use operator_escalation_port::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    build_operator_escalation_acceptance_payload,
};
use operator_escalation_port::declaration::{
    OperatorEscalationFinalityMode, build_operator_escalation_plan_params,
};
use package_host_port::acceptance::build_package_host_acceptance_params;
use package_host_port::declaration::build_package_host_input_form_bundle;
use pairing_stage_port::acceptance::build_pairing_stage_acceptance_payload;
use pairing_stage_port::declaration::{PairingInnerCollaborator, build_pairing_stage_plan_params};
use payment_port::acceptance::{
    build_payment_acceptance_payload, build_payment_stage_finality_wiring,
};
use payment_port::declaration::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, build_payment_plan_params,
};
use platform_paths_port::acceptance::{
    PlatformPathsAcceptancePayloadOverrides, build_platform_paths_acceptance_payload,
};
use platform_paths_port::declaration::{
    HostTargetFormDescriptor, HostTargetSpec, PathSyntaxKind, PlatformPathsIdentifier,
    PlatformPathsInputFormsOverrides, PlatformPathsPlanParametersConstructorParamsOverrides,
    build_platform_paths_input_forms, build_platform_paths_plan_parameters,
};
use proof_port::acceptance::build_delivery_proof_acceptance_payload;
use proof_port::declaration::build_delivery_proof_stage_plan_params;
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use publish_stage_port::declaration::{
    build_publish_stage_input_forms, build_publish_stage_plan_params,
};
use publisher_proof_port::acceptance::build_publisher_proof_acceptance_payload;
use publisher_proof_port::declaration::build_publisher_proof_plan_params;
use redirect_port::declaration::{
    build_redirect_input_slot_forms, build_redirect_stage_plan_params,
};
use resolution_stage_port::acceptance::build_resolution_stage_acceptance_params;
use resolution_stage_port::declaration::build_resolution_stage_plan_parameters;
use seed_host_port::acceptance::build_seed_host_acceptance_payload;
use seed_host_port::declaration::build_seed_host_plan_params;
use sidecar_stage_port::acceptance::build_sidecar_stage_acceptance_params;
use sidecar_stage_port::declaration::{SidecarStageInputForm, build_sidecar_wrap_input_form};
use signature_port::acceptance::build_signature_acceptance_payload;
use signature_port::declaration::{SignatureCollaboratorSet, build_signature_stage_plan_params};
use storage_port::acceptance::{StorageInputForms, build_storage_transaction_input_forms};
use storage_port::declaration::build_storage_plan_params;
use submission_port::acceptance::build_submission_input_form_descriptors;
use submission_port::declaration::build_submission_plan_parameters;
use transport_port::acceptance::build_accept_transport_composition_payload;
use transport_port::declaration::build_transport_stage_plan_params;
use wallet_port::acceptance::build_accept_wallet_forms_payload;
use wallet_port::declaration::build_wallet_stage_plan_params;

use super::interface_stage_input::StageAcceptanceInput;

pub(super) fn build_lifecycle() -> StageAcceptanceInput {
    StageAcceptanceInput::Lifecycle {
        plan_params: Box::new(build_lifecycle_stage_plan_params(Default::default())),
        payload: Box::new(build_lifecycle_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_operator_escalation() -> StageAcceptanceInput {
    StageAcceptanceInput::OperatorEscalation {
        plan_params: build_operator_escalation_plan_params(Default::default()),
        stage_expected_finality: OperatorEscalationFinalityMode::Resumable,
        finality_order_context: EscalationFinalityOrderContext::StrictlyDownstream,
        repetition_policy: EscalationStageRepetitionPolicy::KeyDeduplicatedOnly,
        payload: Box::new(build_operator_escalation_acceptance_payload(
            Default::default(),
        )),
    }
}

pub(super) fn build_package_host() -> StageAcceptanceInput {
    StageAcceptanceInput::PackageHost {
        params: Box::new(build_package_host_acceptance_params(Default::default())),
        input_forms: Box::new(build_package_host_input_form_bundle(Default::default())),
        offered_single_use_forms: Box::new(BTreeMap::new()),
        stage_idempotency_key: None,
    }
}

pub(super) fn build_pairing_stage() -> StageAcceptanceInput {
    StageAcceptanceInput::PairingStage {
        plan_params: Box::new(build_pairing_stage_plan_params(Default::default())),
        release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        wired_collaborators: Box::new(BTreeSet::from(PairingInnerCollaborator::ALL)),
        device_signer_scheme: SignatureSchemeId::MlDsa87,
        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        session_kdf: SuiteKdfIdentifier::Kmac256,
        required_credential_forms: Box::new(BTreeSet::new()),
        payload: Box::new(build_pairing_stage_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_payment() -> StageAcceptanceInput {
    let min_payment_amount =
        CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams { minor_units: 100 })
            .expect("positive minor units construct valid CheckedPaymentAmount");
    let max_payment_amount = CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams {
        minor_units: 10_000,
    })
    .expect("positive minor units construct valid CheckedPaymentAmount");
    StageAcceptanceInput::Payment {
        plan_params: Box::new(build_payment_plan_params(Default::default())),
        min_payment_amount,
        max_payment_amount,
        finality_wiring: build_payment_stage_finality_wiring(Default::default()),
        payload: Box::new(build_payment_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_platform_paths(id: PlatformPathsIdentifier) -> StageAcceptanceInput {
    let target_path_syntax = match id {
        PlatformPathsIdentifier::Linux | PlatformPathsIdentifier::Macos => {
            PathSyntaxKind::PosixAbsolute
        }
        PlatformPathsIdentifier::Windows => PathSyntaxKind::WindowsAbsolute,
    };
    let plan_parameters = build_platform_paths_plan_parameters(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            target_path_syntax: Some(target_path_syntax),
            ..Default::default()
        },
    );
    let host_target = match target_path_syntax {
        PathSyntaxKind::PosixAbsolute => HostTargetFormDescriptor::PosixAbsolute(HostTargetSpec {
            architecture: plan_parameters.target_architecture(),
            permission_scope: plan_parameters.permission_scope(),
        }),
        PathSyntaxKind::WindowsAbsolute => {
            HostTargetFormDescriptor::WindowsAbsolute(HostTargetSpec {
                architecture: plan_parameters.target_architecture(),
                permission_scope: plan_parameters.permission_scope(),
            })
        }
    };
    let input_forms = build_platform_paths_input_forms(PlatformPathsInputFormsOverrides {
        host_target: Some(host_target),
        ..Default::default()
    });
    StageAcceptanceInput::PlatformPaths {
        plan_parameters: Box::new(plan_parameters),
        payload: Box::new(build_platform_paths_acceptance_payload(
            PlatformPathsAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                ..Default::default()
            },
        )),
    }
}

pub(super) fn build_proof() -> StageAcceptanceInput {
    StageAcceptanceInput::Proof {
        plan_params: Box::new(build_delivery_proof_stage_plan_params(Default::default())),
        payload: Box::new(build_delivery_proof_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_publish_stage() -> StageAcceptanceInput {
    StageAcceptanceInput::PublishStage {
        plan_params: Box::new(build_publish_stage_plan_params(Default::default())),
        input_forms: Box::new(build_publish_stage_input_forms(Default::default())),
    }
}

pub(super) fn build_publisher_proof() -> StageAcceptanceInput {
    StageAcceptanceInput::PublisherProof {
        plan_params: Box::new(build_publisher_proof_plan_params(Default::default())),
        payload: Box::new(build_publisher_proof_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_redirect() -> StageAcceptanceInput {
    StageAcceptanceInput::Redirect {
        plan_params: Box::new(build_redirect_stage_plan_params(Default::default())),
        execution_scope: None,
        input_forms: Box::new(build_redirect_input_slot_forms(Default::default())),
    }
}

pub(super) fn build_resolution_stage() -> StageAcceptanceInput {
    let decl = resolution_stage_port::declaration::build_resolution_stage_member_declaration(
        Default::default(),
    );
    let plan_parameters = build_resolution_stage_plan_parameters(Default::default());
    let input_form =
        build_resolution_stage_acceptance_params(&decl, &plan_parameters, Default::default())
            .input_form;
    StageAcceptanceInput::ResolutionStage {
        plan_parameters: Box::new(plan_parameters),
        input_form: Box::new(input_form),
    }
}

pub(super) fn build_seed_host() -> StageAcceptanceInput {
    StageAcceptanceInput::SeedHost {
        plan_params: Box::new(build_seed_host_plan_params(Default::default())),
        payload: Box::new(build_seed_host_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_sidecar_stage() -> StageAcceptanceInput {
    StageAcceptanceInput::SidecarStage {
        params: Box::new(build_sidecar_stage_acceptance_params(Default::default())),
        input_form: Box::new(SidecarStageInputForm::WrapPieceGroupKey(
            build_sidecar_wrap_input_form(Default::default()),
        )),
    }
}

pub(super) fn build_signature() -> StageAcceptanceInput {
    StageAcceptanceInput::Signature {
        plan_params: Box::new(build_signature_stage_plan_params(Default::default())),
        collaborator_set: SignatureCollaboratorSet::RandomSource,
        payload: Box::new(build_signature_acceptance_payload(Default::default())),
    }
}

pub(super) fn build_storage() -> StageAcceptanceInput {
    StageAcceptanceInput::Storage {
        params: Box::new(build_storage_plan_params(Default::default())),
        input_forms: Box::new(StorageInputForms::Transaction(
            build_storage_transaction_input_forms(Default::default()),
        )),
    }
}

pub(super) fn build_submission() -> StageAcceptanceInput {
    StageAcceptanceInput::Submission {
        plan_params: Box::new(build_submission_plan_parameters(Default::default())),
        input_forms: Box::new(build_submission_input_form_descriptors(Default::default())),
    }
}

pub(super) fn build_transport() -> StageAcceptanceInput {
    StageAcceptanceInput::Transport {
        holder_scope: None,
        stage_plan_params: Box::new(build_transport_stage_plan_params(
            transport_port::declaration::TransportStagePlanParamsOverrides {
                peer_dial_policy: Some(Some(
                    protocol_products::swarm_locators::CandidatePeerPolicy::LocalNetworkAdmitted,
                )),
                ..Default::default()
            },
        )),
        execution_scope: IdempotencyScopeKind::StageExecution,
        payload: Box::new(build_accept_transport_composition_payload(
            Default::default(),
        )),
    }
}

pub(super) fn build_wallet() -> StageAcceptanceInput {
    StageAcceptanceInput::Wallet {
        plan_params: Box::new(build_wallet_stage_plan_params(Default::default())),
        execution_scope: IdempotencyScopeKind::StageExecution,
        payload: Box::new(build_accept_wallet_forms_payload(Default::default())),
    }
}
