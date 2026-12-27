//! Deterministic pre-fold [`IdentityStageOutputFormBundle`] provenance projection for [`super`].

use std::collections::BTreeSet;

use identity_stage_port::declaration::{
    IdentityStageFieldInheritance, IdentityStageInputSlot, IdentityStageOperationKind,
    IdentityStageOutputField, IdentityStageOutputFormBundle,
    IdentityStageOutputFormBundleConstructorParams, IdentityStageOutputFormDescriptor,
    IdentityStagePlanParameters,
};

use super::interface::AccountLifecycleOutputFormBundleReturn;

fn provenance_set(
    links: &[(IdentityStageOutputField, IdentityStageInputSlot)],
) -> BTreeSet<IdentityStageFieldInheritance> {
    links
        .iter()
        .map(
            |&(output_field, inherited_from_slot)| IdentityStageFieldInheritance {
                output_field,
                inherited_from_slot,
            },
        )
        .collect()
}

/// Computes the deterministic [`IdentityStageOutputFormBundle`] strictly from validated [`IdentityStagePlanParameters`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IW-01, IW-03, BRANCH-OUTPUT-BUNDLE-BIND-IDENTITY
/// // Contract: account_lifecycle_output_form_bundle projects BoundIdentity, EvmBytes20, and four provenance links for an Evm BindIdentity plan.
/// // Arrange: validated Evm BindIdentity IdentityStagePlanParameters.
/// // Act: call account_lifecycle_output_form_bundle(&plan).
/// // Assert: output_form is BoundIdentity, principal_form is EvmBytes20, and inherited_fields has 4 links.
/// use std::collections::BTreeSet;
/// use concrete_identity_stage::declaration::account_lifecycle_output_form_bundle;
/// use identity_stage_port::declaration::{
///     BindIdentityPlanParams, IdentityCustodyCapability, IdentityDeviceRole,
///     IdentitySigningOrigin, IdentityStageOperationPlanParams, IdentityStageOutputFormDescriptor,
///     IdentityStagePlanParameters, IdentityStagePlanParametersConstructorParams,
///     IdentitySubmissionMode,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
/// };
///
/// // Arrange
/// let caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8453,
/// })?;
/// let plan = IdentityStagePlanParameters::try_new(IdentityStagePlanParametersConstructorParams {
///     chain_forms: SuiteChainFormsIdentifier::Evm,
///     caip2_chain_id: caip2,
///     signing_origin: IdentitySigningOrigin::LocalCustodyKey,
///     acting_device_role: IdentityDeviceRole::Root,
///     required_custody_capabilities: BTreeSet::from([IdentityCustodyCapability::Signing]),
///     admit_crash_repetition: false,
///     operation_params: IdentityStageOperationPlanParams::BindIdentity(BindIdentityPlanParams {
///         handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///         submission_mode: IdentitySubmissionMode::PaymasterSponsored,
///     }),
/// })?;
///
/// // Act
/// let bundle = account_lifecycle_output_form_bundle(&plan)?;
///
/// // Assert
/// assert_eq!(bundle.output_form(), IdentityStageOutputFormDescriptor::BoundIdentity);
/// assert_eq!(bundle.principal_form(), PrincipalIdFormDescriptor::EvmBytes20);
/// assert_eq!(bundle.inherited_fields().len(), 4);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn account_lifecycle_output_form_bundle(
    plan_params: &IdentityStagePlanParameters,
) -> AccountLifecycleOutputFormBundleReturn {
    let operation_kind = plan_params.operation_kind();
    let output_form = IdentityStageOutputFormDescriptor::from_operation_kind(operation_kind);
    let principal_form = plan_params.expected_principal_form();
    let inherited_fields = match operation_kind {
        IdentityStageOperationKind::BindIdentity => provenance_set(&[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::HandshakeKeyCommitmentForm,
                IdentityStageInputSlot::HandshakeKeyCommitment,
            ),
            (
                IdentityStageOutputField::PqKeyCommitmentForm,
                IdentityStageInputSlot::PqKeyCommitment,
            ),
            (
                IdentityStageOutputField::DidDocumentAnchorForm,
                IdentityStageInputSlot::DidDocumentAnchor,
            ),
        ]),
        IdentityStageOperationKind::RegisterEnvelopeKeys => provenance_set(&[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::EnvelopePublicKeyForm,
                IdentityStageInputSlot::EnvelopePublicKey,
            ),
        ]),
        IdentityStageOperationKind::RecoverIdentity => provenance_set(&[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::PqKeyCommitmentForm,
                IdentityStageInputSlot::PqKeyCommitment,
            ),
            (
                IdentityStageOutputField::EnvelopePublicKeyForm,
                IdentityStageInputSlot::EnvelopePublicKey,
            ),
        ]),
        IdentityStageOperationKind::RotatePqKeyCommitment => provenance_set(&[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::PqKeyCommitmentForm,
                IdentityStageInputSlot::PqKeyCommitment,
            ),
        ]),
        IdentityStageOperationKind::CoordinateQ17gPairing => provenance_set(&[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::PairwiseSyncEnvelopeForm,
                IdentityStageInputSlot::EnvelopePublicKey,
            ),
            (
                IdentityStageOutputField::PairwiseSyncEnvelopeForm,
                IdentityStageInputSlot::RecipientEnvelopeSecret,
            ),
            (
                IdentityStageOutputField::PairwiseSyncEnvelopeForm,
                IdentityStageInputSlot::PairwiseWrapCoins,
            ),
        ]),
        IdentityStageOperationKind::AdmitDevice
        | IdentityStageOperationKind::RescopeDevice
        | IdentityStageOperationKind::RevokeDevice => provenance_set(&[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::DeviceKeyCommitmentForm,
                IdentityStageInputSlot::DeviceKeyCommitment,
            ),
        ]),
        IdentityStageOperationKind::PurgeRevokedDeviceLocalState => provenance_set(&[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::DeviceKeyCommitmentForm,
                IdentityStageInputSlot::DeviceKeyCommitment,
            ),
            (
                IdentityStageOutputField::PurgedLocalStateForm,
                IdentityStageInputSlot::RevocationStateView,
            ),
        ]),
        IdentityStageOperationKind::UpgradeCustodyInPlace => provenance_set(&[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::CustodyUpgradeReceiptForm,
                IdentityStageInputSlot::CustodySecret,
            ),
        ]),
        IdentityStageOperationKind::RotateAuthority => provenance_set(&[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::SuccessorPrincipal,
            ),
            (
                IdentityStageOutputField::PqKeyCommitmentForm,
                IdentityStageInputSlot::PqKeyCommitment,
            ),
            (
                IdentityStageOutputField::PreservedParameterSetForm,
                IdentityStageInputSlot::PreservedParameterSet,
            ),
            (
                IdentityStageOutputField::PreservedSuiteForm,
                IdentityStageInputSlot::PreservedSuite,
            ),
            (
                IdentityStageOutputField::PreservedDeploymentForm,
                IdentityStageInputSlot::PreservedDeployment,
            ),
        ]),
    };
    IdentityStageOutputFormBundle::try_new(IdentityStageOutputFormBundleConstructorParams {
        operation_kind,
        output_form,
        principal_form,
        inherited_fields,
    })
}
