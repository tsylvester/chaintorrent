//! Slot-form descriptor projections, boundary product and invocation envelope projections, fingerprinting delegation, and pre-decode form verification for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{
    EscrowProvenanceFormDescriptor, IngestIdentifier, IngestInputSlot, IngestOperationKind,
    IngestOutputSlot, IngestProductFingerprintParams, IngestProductFingerprintReturn,
    ReleaseAttestationFormDescriptor, UpstreamTarballFormDescriptor,
};
use crate::error::IngestBoundarySlot;

use super::interface::{
    IngestInput, IngestInputFormDescriptor, IngestInputFormVerificationReturn,
    IngestInvocationEnvelope, IngestOutput, IngestOutputFormDescriptor,
    IngestOutputFormVerificationReturn, IngestPortParams, IngestPortValidationError,
};

impl IngestInputFormDescriptor {
    /// Projects this input form descriptor onto its closed [`IngestInputSlot`].
    #[must_use]
    pub const fn input_slot(self) -> IngestInputSlot {
        match self {
            Self::TarballFetch(_) => IngestInputSlot::TarballFetchRequest,
            Self::AttestationQuery(_) => IngestInputSlot::AttestationVerificationQuery,
            Self::EscrowBinding(_) => IngestInputSlot::EscrowProvenanceBindingInput,
        }
    }

    /// Projects this input form descriptor onto its closed [`IngestOperationKind`].
    #[must_use]
    pub const fn operation_kind(self) -> IngestOperationKind {
        match self {
            Self::TarballFetch(_) => IngestOperationKind::FetchUpstreamTarball,
            Self::AttestationQuery(_) => IngestOperationKind::VerifyReleaseAttestation,
            Self::EscrowBinding(_) => IngestOperationKind::BindEscrowProvenance,
        }
    }

    /// Delegates to the carried form descriptor's declared [`IngestIdentifier`].
    #[must_use]
    pub const fn source_id(self) -> IngestIdentifier {
        match self {
            Self::TarballFetch(descriptor) => descriptor.source_id(),
            Self::AttestationQuery(descriptor) => descriptor.source_id(),
            Self::EscrowBinding(descriptor) => descriptor.source_id(),
        }
    }

    /// Delegates to the carried form descriptor's [`SingleUseFormDescriptor`] projection (always `None`).
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::TarballFetch(descriptor) => descriptor.single_use_form_descriptor(),
            Self::AttestationQuery(descriptor) => descriptor.single_use_form_descriptor(),
            Self::EscrowBinding(descriptor) => descriptor.single_use_form_descriptor(),
        }
    }

    /// Returns `true` strictly for request-arm descriptors (`FetchRequest`, `VerificationQuery`, `BindingInput`).
    #[must_use]
    pub const fn is_request_form(self) -> bool {
        match self {
            Self::TarballFetch(UpstreamTarballFormDescriptor::FetchRequest { .. })
            | Self::AttestationQuery(ReleaseAttestationFormDescriptor::VerificationQuery {
                ..
            })
            | Self::EscrowBinding(EscrowProvenanceFormDescriptor::BindingInput { .. }) => true,
            Self::TarballFetch(UpstreamTarballFormDescriptor::VerifiedTarball { .. })
            | Self::AttestationQuery(ReleaseAttestationFormDescriptor::ValidatedAttestation {
                ..
            })
            | Self::EscrowBinding(EscrowProvenanceFormDescriptor::EscrowRecord { .. }) => false,
        }
    }
}

impl IngestOutputFormDescriptor {
    /// Projects this output form descriptor onto its closed [`IngestOutputSlot`].
    #[must_use]
    pub const fn output_slot(self) -> IngestOutputSlot {
        match self {
            Self::VerifiedTarball(_) => IngestOutputSlot::VerifiedUpstreamTarball,
            Self::ValidatedAttestation(_) => IngestOutputSlot::ValidatedReleaseAttestation,
            Self::EscrowRecord(_) => IngestOutputSlot::EscrowProvenanceRecord,
        }
    }

    /// Projects this output form descriptor onto its closed [`IngestOperationKind`].
    #[must_use]
    pub const fn operation_kind(self) -> IngestOperationKind {
        match self {
            Self::VerifiedTarball(_) => IngestOperationKind::FetchUpstreamTarball,
            Self::ValidatedAttestation(_) => IngestOperationKind::VerifyReleaseAttestation,
            Self::EscrowRecord(_) => IngestOperationKind::BindEscrowProvenance,
        }
    }

    /// Delegates to the carried form descriptor's declared [`IngestIdentifier`].
    #[must_use]
    pub const fn source_id(self) -> IngestIdentifier {
        match self {
            Self::VerifiedTarball(descriptor) => descriptor.source_id(),
            Self::ValidatedAttestation(descriptor) => descriptor.source_id(),
            Self::EscrowRecord(descriptor) => descriptor.source_id(),
        }
    }

    /// Delegates to the carried form descriptor's [`SingleUseFormDescriptor`] projection (always `None`).
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::VerifiedTarball(descriptor) => descriptor.single_use_form_descriptor(),
            Self::ValidatedAttestation(descriptor) => descriptor.single_use_form_descriptor(),
            Self::EscrowRecord(descriptor) => descriptor.single_use_form_descriptor(),
        }
    }

    /// Returns `true` strictly for output-arm descriptors (`VerifiedTarball`, `ValidatedAttestation`, `EscrowRecord`).
    #[must_use]
    pub const fn is_output_form(self) -> bool {
        match self {
            Self::VerifiedTarball(UpstreamTarballFormDescriptor::VerifiedTarball { .. })
            | Self::ValidatedAttestation(
                ReleaseAttestationFormDescriptor::ValidatedAttestation { .. },
            )
            | Self::EscrowRecord(EscrowProvenanceFormDescriptor::EscrowRecord { .. }) => true,
            Self::VerifiedTarball(UpstreamTarballFormDescriptor::FetchRequest { .. })
            | Self::ValidatedAttestation(ReleaseAttestationFormDescriptor::VerificationQuery {
                ..
            })
            | Self::EscrowRecord(EscrowProvenanceFormDescriptor::BindingInput { .. }) => false,
        }
    }
}

impl IngestInput {
    /// Projects this boundary input onto its closed [`IngestInputSlot`].
    #[must_use]
    pub const fn input_slot(&self) -> IngestInputSlot {
        match self {
            Self::TarballFetchRequest(_) => IngestInputSlot::TarballFetchRequest,
            Self::AttestationVerificationQuery(_) => IngestInputSlot::AttestationVerificationQuery,
            Self::EscrowProvenanceBindingInput(_) => IngestInputSlot::EscrowProvenanceBindingInput,
        }
    }

    /// Projects this boundary input onto its closed [`IngestOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> IngestOperationKind {
        match self {
            Self::TarballFetchRequest(_) => IngestOperationKind::FetchUpstreamTarball,
            Self::AttestationVerificationQuery(_) => IngestOperationKind::VerifyReleaseAttestation,
            Self::EscrowProvenanceBindingInput(_) => IngestOperationKind::BindEscrowProvenance,
        }
    }

    /// Reads the carried product wrapper's pre-decode [`IngestInputFormDescriptor`] without touching private canonical bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> IngestInputFormDescriptor {
        match self {
            Self::TarballFetchRequest(product) => {
                IngestInputFormDescriptor::TarballFetch(product.form_descriptor())
            }
            Self::AttestationVerificationQuery(product) => {
                IngestInputFormDescriptor::AttestationQuery(product.form_descriptor())
            }
            Self::EscrowProvenanceBindingInput(product) => {
                IngestInputFormDescriptor::EscrowBinding(product.form_descriptor())
            }
        }
    }

    /// Projects the carried product's declared [`IngestIdentifier`].
    #[must_use]
    pub const fn source_id(&self) -> IngestIdentifier {
        self.form_descriptor().source_id()
    }

    /// Always returns `None` because read-only upstream ingest inputs hold zero single-use secret slots.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor> {
        self.form_descriptor().single_use_form_descriptor()
    }

    /// Delegates to the carried product wrapper's secret-safe `KMAC256` fingerprinter.
    pub fn fingerprint(
        &self,
        params: IngestProductFingerprintParams<'_>,
    ) -> IngestProductFingerprintReturn {
        match self {
            Self::TarballFetchRequest(product) => product.fingerprint(params),
            Self::AttestationVerificationQuery(product) => product.fingerprint(params),
            Self::EscrowProvenanceBindingInput(product) => product.fingerprint(params),
        }
    }

    /// Enforces `port_params` protocol forms and verifies this input's pre-decode form descriptor equals `port_params.expected_input_form()`.
    pub fn verify_for_port_params(
        &self,
        port_params: IngestPortParams,
    ) -> IngestInputFormVerificationReturn {
        let _ = port_params.validate_protocol_forms()?;
        let actual = self.form_descriptor();
        if actual != port_params.expected_input_form() {
            return Err(IngestPortValidationError::ReceiptFormMismatch {
                slot: IngestBoundarySlot::Input(self.input_slot()),
            });
        }
        Ok(actual)
    }
}

impl IngestOutput {
    /// Projects this boundary output onto its closed [`IngestOutputSlot`].
    #[must_use]
    pub const fn output_slot(&self) -> IngestOutputSlot {
        match self {
            Self::VerifiedUpstreamTarball(_) => IngestOutputSlot::VerifiedUpstreamTarball,
            Self::ValidatedReleaseAttestation(_) => IngestOutputSlot::ValidatedReleaseAttestation,
            Self::EscrowProvenanceRecord(_) => IngestOutputSlot::EscrowProvenanceRecord,
        }
    }

    /// Projects this boundary output onto its closed [`IngestOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> IngestOperationKind {
        match self {
            Self::VerifiedUpstreamTarball(_) => IngestOperationKind::FetchUpstreamTarball,
            Self::ValidatedReleaseAttestation(_) => IngestOperationKind::VerifyReleaseAttestation,
            Self::EscrowProvenanceRecord(_) => IngestOperationKind::BindEscrowProvenance,
        }
    }

    /// Reads the carried product wrapper's pre-decode [`IngestOutputFormDescriptor`] without touching private canonical bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> IngestOutputFormDescriptor {
        match self {
            Self::VerifiedUpstreamTarball(product) => {
                IngestOutputFormDescriptor::VerifiedTarball(product.form_descriptor())
            }
            Self::ValidatedReleaseAttestation(product) => {
                IngestOutputFormDescriptor::ValidatedAttestation(product.form_descriptor())
            }
            Self::EscrowProvenanceRecord(product) => {
                IngestOutputFormDescriptor::EscrowRecord(product.form_descriptor())
            }
        }
    }

    /// Projects the carried product's declared [`IngestIdentifier`].
    #[must_use]
    pub const fn source_id(&self) -> IngestIdentifier {
        self.form_descriptor().source_id()
    }

    /// Always returns `None` because read-only upstream ingest outputs hold zero single-use secret slots.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor> {
        self.form_descriptor().single_use_form_descriptor()
    }

    /// Delegates to the carried product wrapper's secret-safe `KMAC256` fingerprinter.
    pub fn fingerprint(
        &self,
        params: IngestProductFingerprintParams<'_>,
    ) -> IngestProductFingerprintReturn {
        match self {
            Self::VerifiedUpstreamTarball(product) => product.fingerprint(params),
            Self::ValidatedReleaseAttestation(product) => product.fingerprint(params),
            Self::EscrowProvenanceRecord(product) => product.fingerprint(params),
        }
    }

    /// Enforces `port_params` protocol forms and verifies this output's pre-decode form descriptor equals `port_params.expected_output_form()`.
    pub fn verify_for_port_params(
        &self,
        port_params: IngestPortParams,
    ) -> IngestOutputFormVerificationReturn {
        let expected_output = port_params.validate_protocol_forms()?;
        let actual = self.form_descriptor();
        if actual != expected_output {
            return Err(IngestPortValidationError::ReceiptFormMismatch {
                slot: IngestBoundarySlot::Output(self.output_slot()),
            });
        }
        Ok(actual)
    }
}

impl IngestInvocationEnvelope {
    /// Borrows the carried [`IngestInput`] from [`IngestInvocationEnvelope::Fresh`].
    #[must_use]
    pub const fn input(&self) -> &IngestInput {
        match self {
            Self::Fresh(input) => input,
        }
    }

    /// Moves the carried [`IngestInput`] out of [`IngestInvocationEnvelope::Fresh`].
    #[must_use]
    pub fn into_input(self) -> IngestInput {
        match self {
            Self::Fresh(input) => input,
        }
    }

    /// Projects the carried input onto its closed [`IngestInputSlot`].
    #[must_use]
    pub const fn input_slot(&self) -> IngestInputSlot {
        self.input().input_slot()
    }

    /// Projects the carried input onto its closed [`IngestOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> IngestOperationKind {
        self.input().operation_kind()
    }

    /// Reads the carried input's pre-decode [`IngestInputFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> IngestInputFormDescriptor {
        self.input().form_descriptor()
    }

    /// Delegates to the carried input product's secret-safe `KMAC256` fingerprinter.
    pub fn fingerprint(
        &self,
        params: IngestProductFingerprintParams<'_>,
    ) -> IngestProductFingerprintReturn {
        self.input().fingerprint(params)
    }
}
