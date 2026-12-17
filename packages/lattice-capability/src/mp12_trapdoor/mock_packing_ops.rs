//! Test-support `Overrides` and `build_*` builders for `SecretWrapper` and `SingleUseWrapper` `T_0` packing and
//! unpacking operation types in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapper,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, build_discrete_gaussian_engine,
};
use crate::ntt_ring::{LatticeRingEngine, LatticeRingEngineConstructorParams};

use super::interface::{Mp12GadgetDescriptor, Mp12TrapdoorSecret};
use super::interface_ops::{
    IMp12TrapdoorCapability, InspectSingleUseTrapdoorSecretParams,
    InspectSingleUseTrapdoorSecretPayload, InspectSingleUseTrapdoorSecretSuccessReturn,
    PackSingleUseTrapdoorSecretParams, PackSingleUseTrapdoorSecretPayload,
    PackSingleUseTrapdoorSecretSuccessReturn, PackTrapdoorSecretParams, PackTrapdoorSecretPayload,
    PackTrapdoorSecretSuccessReturn, UnpackTrapdoorSecretParams, UnpackTrapdoorSecretPayload,
    UnpackTrapdoorSecretSuccessReturn,
};
use super::mock::{
    Mp12GadgetDescriptorConstructorParamsOverrides, Mp12TrapdoorEngineConstructorParamsOverrides,
    Mp12TrapdoorSecretConstructorParamsOverrides, build_mp12_gadget_descriptor,
    build_mp12_trapdoor_engine, build_mp12_trapdoor_secret,
};

/// Optional overrides for [`build_pack_trapdoor_secret_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackTrapdoorSecretParamsOverrides;

/// Builds [`PackTrapdoorSecretParams`].
pub fn build_pack_trapdoor_secret_params(
    _overrides: PackTrapdoorSecretParamsOverrides,
) -> PackTrapdoorSecretParams {
    PackTrapdoorSecretParams
}

/// Optional overrides for [`build_pack_trapdoor_secret_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackTrapdoorSecretPayloadOverrides;

/// Builds [`PackTrapdoorSecretPayload`], taking borrowed `trapdoor` ahead of `overrides`.
pub fn build_pack_trapdoor_secret_payload<'a>(
    trapdoor: &'a Mp12TrapdoorSecret,
    _overrides: PackTrapdoorSecretPayloadOverrides,
) -> PackTrapdoorSecretPayload<'a> {
    PackTrapdoorSecretPayload { trapdoor }
}

/// Optional overrides for [`build_pack_trapdoor_secret_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackTrapdoorSecretSuccessReturnOverrides {
    /// Optional replacement `secret_wrapper`.
    pub secret_wrapper: Option<SecretWrapper>,
}

/// Builds [`PackTrapdoorSecretSuccessReturn`].
pub fn build_pack_trapdoor_secret_success_return(
    overrides: PackTrapdoorSecretSuccessReturnOverrides,
) -> PackTrapdoorSecretSuccessReturn {
    let secret_wrapper = overrides.secret_wrapper.unwrap_or_else(|| {
        let engine = build_mp12_trapdoor_engine(
            LatticeRingEngine::new(LatticeRingEngineConstructorParams),
            build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
            Mp12TrapdoorEngineConstructorParamsOverrides::default(),
        );
        let trapdoor =
            build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides::default());
        engine
            .pack_trapdoor_secret(
                PackTrapdoorSecretParams,
                PackTrapdoorSecretPayload {
                    trapdoor: &trapdoor,
                },
            )
            .expect("default pack_trapdoor_secret succeeds")
            .secret_wrapper
    });
    PackTrapdoorSecretSuccessReturn { secret_wrapper }
}

/// Optional overrides for [`build_unpack_trapdoor_secret_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackTrapdoorSecretParamsOverrides {
    /// Optional replacement `expected_descriptor`.
    pub expected_descriptor: Option<Mp12GadgetDescriptor>,
}

/// Builds [`UnpackTrapdoorSecretParams`].
pub fn build_unpack_trapdoor_secret_params(
    overrides: UnpackTrapdoorSecretParamsOverrides,
) -> UnpackTrapdoorSecretParams {
    UnpackTrapdoorSecretParams {
        expected_descriptor: overrides.expected_descriptor.unwrap_or_else(|| {
            build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_unpack_trapdoor_secret_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnpackTrapdoorSecretPayloadOverrides;

/// Builds [`UnpackTrapdoorSecretPayload`], taking borrowed `secret_wrapper` ahead of `overrides`.
pub fn build_unpack_trapdoor_secret_payload<'a>(
    secret_wrapper: &'a SecretWrapper,
    _overrides: UnpackTrapdoorSecretPayloadOverrides,
) -> UnpackTrapdoorSecretPayload<'a> {
    UnpackTrapdoorSecretPayload { secret_wrapper }
}

/// Optional overrides for [`build_unpack_trapdoor_secret_success_return`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct UnpackTrapdoorSecretSuccessReturnOverrides {
    /// Optional replacement `trapdoor`.
    pub trapdoor: Option<Mp12TrapdoorSecret>,
}

/// Builds [`UnpackTrapdoorSecretSuccessReturn`].
pub fn build_unpack_trapdoor_secret_success_return(
    overrides: UnpackTrapdoorSecretSuccessReturnOverrides,
) -> UnpackTrapdoorSecretSuccessReturn {
    UnpackTrapdoorSecretSuccessReturn {
        trapdoor: overrides.trapdoor.unwrap_or_else(|| {
            build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_pack_single_use_trapdoor_secret_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackSingleUseTrapdoorSecretParamsOverrides {
    /// Optional replacement `scope` (`AssetScope` by default).
    pub scope: Option<SingleUseScope>,
}

/// Builds [`PackSingleUseTrapdoorSecretParams`].
pub fn build_pack_single_use_trapdoor_secret_params(
    overrides: PackSingleUseTrapdoorSecretParamsOverrides,
) -> PackSingleUseTrapdoorSecretParams {
    PackSingleUseTrapdoorSecretParams {
        scope: overrides.scope.unwrap_or(SingleUseScope::AssetScope),
    }
}

/// Optional overrides for [`build_pack_single_use_trapdoor_secret_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackSingleUseTrapdoorSecretPayloadOverrides;

/// Builds [`PackSingleUseTrapdoorSecretPayload`], taking borrowed `trapdoor` ahead of `overrides`.
pub fn build_pack_single_use_trapdoor_secret_payload<'a>(
    trapdoor: &'a Mp12TrapdoorSecret,
    _overrides: PackSingleUseTrapdoorSecretPayloadOverrides,
) -> PackSingleUseTrapdoorSecretPayload<'a> {
    PackSingleUseTrapdoorSecretPayload { trapdoor }
}

/// Optional overrides for [`build_pack_single_use_trapdoor_secret_success_return`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PackSingleUseTrapdoorSecretSuccessReturnOverrides {
    /// Optional replacement move-only `single_use_wrapper`.
    pub single_use_wrapper: Option<SingleUseWrapper>,
}

/// Builds [`PackSingleUseTrapdoorSecretSuccessReturn`].
pub fn build_pack_single_use_trapdoor_secret_success_return(
    overrides: PackSingleUseTrapdoorSecretSuccessReturnOverrides,
) -> PackSingleUseTrapdoorSecretSuccessReturn {
    let single_use_wrapper = overrides.single_use_wrapper.unwrap_or_else(|| {
        let engine = build_mp12_trapdoor_engine(
            LatticeRingEngine::new(LatticeRingEngineConstructorParams),
            build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
            Mp12TrapdoorEngineConstructorParamsOverrides::default(),
        );
        let trapdoor =
            build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides::default());
        engine
            .pack_single_use_trapdoor_secret(
                PackSingleUseTrapdoorSecretParams {
                    scope: SingleUseScope::AssetScope,
                },
                PackSingleUseTrapdoorSecretPayload {
                    trapdoor: &trapdoor,
                },
            )
            .expect("default pack_single_use_trapdoor_secret succeeds")
            .single_use_wrapper
    });
    PackSingleUseTrapdoorSecretSuccessReturn { single_use_wrapper }
}

/// Optional overrides for [`build_inspect_single_use_trapdoor_secret_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectSingleUseTrapdoorSecretParamsOverrides {
    /// Optional replacement `expected_descriptor`.
    pub expected_descriptor: Option<Mp12GadgetDescriptor>,
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<SingleUseFormDescriptor>,
}

/// Builds [`InspectSingleUseTrapdoorSecretParams`] aligned with [`build_pack_single_use_trapdoor_secret_success_return`].
pub fn build_inspect_single_use_trapdoor_secret_params(
    overrides: InspectSingleUseTrapdoorSecretParamsOverrides,
) -> InspectSingleUseTrapdoorSecretParams {
    let expected_descriptor = overrides.expected_descriptor.unwrap_or_else(|| {
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
    });
    let accepted_form = overrides.accepted_form.unwrap_or_else(|| {
        let packed = build_pack_single_use_trapdoor_secret_success_return(
            PackSingleUseTrapdoorSecretSuccessReturnOverrides::default(),
        );
        packed.single_use_wrapper.form_descriptor()
    });
    InspectSingleUseTrapdoorSecretParams {
        expected_descriptor,
        accepted_form,
    }
}

/// Optional overrides for [`build_inspect_single_use_trapdoor_secret_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InspectSingleUseTrapdoorSecretPayloadOverrides;

/// Builds [`InspectSingleUseTrapdoorSecretPayload`], taking borrowed `single_use_wrapper` ahead of `overrides`.
pub fn build_inspect_single_use_trapdoor_secret_payload<'a>(
    single_use_wrapper: &'a SingleUseWrapper,
    _overrides: InspectSingleUseTrapdoorSecretPayloadOverrides,
) -> InspectSingleUseTrapdoorSecretPayload<'a> {
    InspectSingleUseTrapdoorSecretPayload { single_use_wrapper }
}

/// Optional overrides for [`build_inspect_single_use_trapdoor_secret_success_return`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct InspectSingleUseTrapdoorSecretSuccessReturnOverrides {
    /// Optional replacement `trapdoor`.
    pub trapdoor: Option<Mp12TrapdoorSecret>,
}

/// Builds [`InspectSingleUseTrapdoorSecretSuccessReturn`].
pub fn build_inspect_single_use_trapdoor_secret_success_return(
    overrides: InspectSingleUseTrapdoorSecretSuccessReturnOverrides,
) -> InspectSingleUseTrapdoorSecretSuccessReturn {
    InspectSingleUseTrapdoorSecretSuccessReturn {
        trapdoor: overrides.trapdoor.unwrap_or_else(|| {
            build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides::default())
        }),
    }
}
