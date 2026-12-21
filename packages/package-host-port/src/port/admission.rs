//! Pre-dispatch fail-closed invocation admission for [`PackageHostPortPayload`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKeyNarrowing;

use crate::error::{
    PackageHostAuthorityViolation, PackageHostError, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams,
};

use super::interface::{
    AdmittedPackageHostInvocation, AdmittedPackageHostInvocationReturn, PackageHostPortParams,
    PackageHostPortPayload,
};

impl PackageHostPortPayload {
    /// Enforces read-only single-use refusal with move recovery, execution-scope idempotency narrowing, Option C1 posture, and inbound form-bundle projection ahead of member dispatch (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
    pub fn admit_for_invocation(
        self,
        params: PackageHostPortParams,
    ) -> AdmittedPackageHostInvocationReturn {
        if let Some((&slot, wrapper)) = self.single_use_inputs.iter().next() {
            let single_use_form = wrapper.form_descriptor();
            return Err(PackageHostError::from_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
                        scope: params.plan_params.authority_scope,
                        violation: PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
                            slot,
                            single_use_form,
                        },
                    },
                    unconsumed_single_use_inputs: self.single_use_inputs,
                },
            ));
        }

        let execution_key = match self.idempotency_key.into_narrowing() {
            StageIdempotencyKeyNarrowing::SagaRun(saga_key) => {
                return Err(PackageHostError::from_pre_effect_refusal(
                    PreEffectRefusalErrorParams {
                        detail: PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
                            scope: params.plan_params.authority_scope,
                            violation:
                                PackageHostAuthorityViolation::NonExecutionIdempotencyScope {
                                    scope_kind: saga_key.scope_kind(),
                                },
                        },
                        unconsumed_single_use_inputs: BTreeMap::new(),
                    },
                ));
            }
            StageIdempotencyKeyNarrowing::Execution(execution_key) => execution_key,
        };

        let _ = params.validate_commitment_and_deployment_posture()?;
        let input_forms = self.input.project_input_form_bundle(params)?;

        Ok(AdmittedPackageHostInvocation {
            execution_key,
            input_forms,
            expected_output_forms: params.expected_output_forms(),
            input: self.input,
        })
    }
}
