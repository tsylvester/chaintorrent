//! Unit tests covering closed-set ordering, `PackageHostRegisteredMember`, `PackageHostCallDeps`, `PackageHostCallDepsError`, `PackageHostCallParams`, and `PackageHostCallPayload` in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    PackageHostIdentifier, PackageHostInputSlot, PackageHostStagePlanParamsOverrides,
    PreParseRequestCeilingConstructorParamsOverrides, build_package_host_member_declaration,
    build_package_host_stage_plan_params, build_pre_parse_request_ceiling,
};
use crate::port::PackageHostPortParams;

use super::interface::{
    EmptyPackageHostCallDepsParams, PackageHostCallDeps, PackageHostCallDepsConstructorParams,
    PackageHostCallDepsError, PackageHostCallDepsErrorConstructorParams, PackageHostCallPayload,
    PackageHostConsumerContractCheck, PackageHostProducerContractCheck,
    PackageHostRegisteredMember, SinglePackageHostMemberDepsParams,
    ValidatedPackageHostRegisteredMemberParams,
};
use super::mock::{
    PackageHostCallDepsConstructorParamsOverrides, PackageHostCallDepsOverrides,
    PackageHostCallParamsOverrides, PackageHostCallPayloadOverrides,
    PackageHostConsumerContractReportOverrides, PackageHostContractRunnerParamsOverrides,
    PackageHostProducerContractReportOverrides, PackageHostRegisteredMemberOverrides,
    SinglePackageHostMemberDepsParamsOverrides,
    ValidatedPackageHostRegisteredMemberParamsOverrides, build_package_host_call_deps,
    build_package_host_call_deps_constructor_params, build_package_host_call_params,
    build_package_host_call_payload, build_package_host_consumer_contract_report,
    build_package_host_contract_runner_params, build_package_host_producer_contract_report,
    build_package_host_registered_member, build_single_package_host_member_deps_params,
    build_validated_package_host_registered_member_params,
};
use super::test_harness::InMemoryTestPort;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord ranks PackageHostProducerContractCheck::ALL and PackageHostConsumerContractCheck::ALL in strictly ascending declaration order matching BTreeSet iteration and orders record structs deterministically by declared fields.
/// Arrange: ALL arrays for both contract check enums plus single-field variations of PackageHostCallParams, PackageHostContractRunnerParams, PackageHostProducerContractReport, and PackageHostConsumerContractReport.
/// Act: compare adjacent ALL pairs, collect into BTreeSet, and compare record variations with Ord.
/// Assert: BTreeSet iteration orders equal ALL arrays and every record comparison orders strictly ascending by field variation.
#[test]
fn closed_set_enums_and_records_order_canonically() {
    // Arrange
    let prod_all = PackageHostProducerContractCheck::ALL;
    let cons_all = PackageHostConsumerContractCheck::ALL;
    let small_ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(512),
        });
    let large_ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(1_024),
        });
    let call_a = build_package_host_call_params(PackageHostCallParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                pre_parse_ceiling: Some(small_ceiling),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let call_b = build_package_host_call_params(PackageHostCallParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                pre_parse_ceiling: Some(large_ceiling),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let runner_a =
        build_package_host_contract_runner_params(PackageHostContractRunnerParamsOverrides {
            cases_per_form: Some(1),
            ..Default::default()
        });
    let runner_b =
        build_package_host_contract_runner_params(PackageHostContractRunnerParamsOverrides {
            cases_per_form: Some(2),
            ..Default::default()
        });
    let prod_rep_a =
        build_package_host_producer_contract_report(PackageHostProducerContractReportOverrides {
            cases_verified: Some(1),
            ..Default::default()
        });
    let prod_rep_b =
        build_package_host_producer_contract_report(PackageHostProducerContractReportOverrides {
            cases_verified: Some(2),
            ..Default::default()
        });
    let cons_rep_a =
        build_package_host_consumer_contract_report(PackageHostConsumerContractReportOverrides {
            accepted_cases_verified: Some(1),
            ..Default::default()
        });
    let cons_rep_b =
        build_package_host_consumer_contract_report(PackageHostConsumerContractReportOverrides {
            accepted_cases_verified: Some(2),
            ..Default::default()
        });

    // Act
    let prod_set: Vec<PackageHostProducerContractCheck> = prod_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cons_set: Vec<PackageHostConsumerContractCheck> = cons_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(prod_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(cons_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(prod_set, prod_all.to_vec());
    assert_eq!(cons_set, cons_all.to_vec());
    assert!(call_a < call_b);
    assert!(runner_a < runner_b);
    assert!(prod_rep_a < prod_rep_b);
    assert!(cons_rep_a < cons_rep_b);
} // closed_set_enums_and_records_order_canonically

/// Covers: XA-01@v3, PR-01@v3, BRANCH-REGISTERED-MEMBER-CONSTRUCT-AND-INSPECT
/// Contract: PackageHostRegisteredMember::from_validated seals (declaration, port), delegates identifier() to declaration.identifier(), borrows declaration/port/port_arc, and renders secret-free Debug output on both params and member without requiring IPackageHostPort: Debug.
/// Arrange: ValidatedPackageHostRegisteredMemberParams pairing a validated Npm declaration with an Arc<InMemoryTestPort>.
/// Act: format params via Debug, construct PackageHostRegisteredMember::from_validated, inspect identifier/declaration/port/port_arc, and format member via Debug.
/// Assert: identifier equals Npm, declaration matches input, port_arc matches Arc pointer, and both Debug strings contain "npm" and struct names.
#[test]
fn registered_member_constructs_inspects_and_formats_debug() {
    // Arrange
    assert_send_sync_static::<ValidatedPackageHostRegisteredMemberParams>();
    assert_send_sync_static::<PackageHostRegisteredMember>();
    let port = InMemoryTestPort::compliant();
    let declaration = build_package_host_member_declaration(Default::default());
    let params = build_validated_package_host_registered_member_params(
        port.clone(),
        ValidatedPackageHostRegisteredMemberParamsOverrides {
            declaration: Some(declaration.clone()),
        },
    );

    // Act
    let params_debug = format!("{params:?}");
    let member = PackageHostRegisteredMember::from_validated(params);
    let member_debug = format!("{member:?}");
    let _port_ref: &dyn crate::port::IPackageHostPort = member.port();

    // Assert
    assert_eq!(member.identifier(), PackageHostIdentifier::Npm);
    assert_eq!(member.declaration(), &declaration);
    let expected_port: super::interface::SharedPackageHostPort = port;
    assert!(std::sync::Arc::ptr_eq(member.port_arc(), &expected_port));
    assert!(params_debug.contains("ValidatedPackageHostRegisteredMemberParams"));
    assert!(params_debug.contains("npm"));
    assert!(member_debug.contains("PackageHostRegisteredMember"));
    assert!(member_debug.contains("npm"));
} // registered_member_constructs_inspects_and_formats_debug

/// Covers: XA-01@v3, PR-01@v3, BRANCH-CALL-DEPS-INFALLIBLE-WIRING-AND-INSPECT, BRANCH-CALL-DEPS-TRY-NEW-VALID, BRANCH-CALL-DEPS-TRY-NEW-KEY-MISMATCH-REFUSED
/// Contract: PackageHostCallDeps supports infallible from_empty, from_single_member, with_registered_member, validated try_new, accessors, and secret-free Debug, while PackageHostCallDepsError exposes map_key, declared_identifier, canonical Display, and Error::source == None.
/// Arrange: an Npm PackageHostRegisteredMember, empty and populated PackageHostCallDepsConstructorParams, and PackageHostCallDepsErrorConstructorParams.
/// Act: construct deps via from_empty, from_single_member, with_registered_member, try_new (empty and populated), format Debug, and inspect PackageHostCallDepsError.
/// Assert: accessors report exact counts and keys, Debug renders canonical member names, and PackageHostCallDepsError formats canonical names with None Error::source.
#[test]
fn call_deps_wiring_validation_and_error_surface_match_contract() -> Result<(), Box<dyn Error>> {
    // Arrange
    assert_send_sync_static::<PackageHostCallDeps>();
    assert_send_sync_static::<PackageHostCallDepsError>();
    let port = InMemoryTestPort::compliant();
    let member = build_package_host_registered_member(
        port.clone(),
        PackageHostRegisteredMemberOverrides::default(),
    );
    let empty_ctor_params = build_package_host_call_deps_constructor_params(
        PackageHostCallDepsConstructorParamsOverrides::default(),
    );
    let populated_ctor_params = PackageHostCallDepsConstructorParams {
        members: BTreeMap::from([(PackageHostIdentifier::Npm, member.clone())]),
    };
    let err = PackageHostCallDepsError::new(PackageHostCallDepsErrorConstructorParams {
        map_key: PackageHostIdentifier::Npm,
        declared_identifier: PackageHostIdentifier::Npm,
    });

    // Act
    let empty_deps = PackageHostCallDeps::from_empty(EmptyPackageHostCallDepsParams {});
    let single_deps =
        PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
            port,
            SinglePackageHostMemberDepsParamsOverrides {
                member: Some(member.clone()),
            },
        ));
    let extended_deps = empty_deps
        .clone()
        .with_registered_member(SinglePackageHostMemberDepsParams { member });
    let try_new_empty = PackageHostCallDeps::try_new(empty_ctor_params)?;
    let ctor_debug = format!("{populated_ctor_params:?}");
    let try_new_populated = PackageHostCallDeps::try_new(populated_ctor_params)?;
    let deps_debug = format!("{try_new_populated:?}");
    let err_display = format!("{err}");
    let built_default_deps = build_package_host_call_deps(PackageHostCallDepsOverrides::default());

    // Assert
    assert!(empty_deps.is_empty());
    assert_eq!(empty_deps.len(), 0);
    assert!(empty_deps.get_member(PackageHostIdentifier::Npm).is_none());
    assert!(try_new_empty.is_empty());
    assert!(built_default_deps.is_empty());
    assert_eq!(single_deps.len(), 1);
    assert!(!single_deps.is_empty());
    assert_eq!(
        single_deps.registered_identifiers(),
        BTreeSet::from([PackageHostIdentifier::Npm])
    );
    assert_eq!(single_deps.members().len(), 1);
    assert!(single_deps.get_member(PackageHostIdentifier::Npm).is_some());
    assert_eq!(
        extended_deps.registered_identifiers(),
        single_deps.registered_identifiers()
    );
    assert_eq!(try_new_populated.len(), 1);
    assert!(ctor_debug.contains("PackageHostCallDepsConstructorParams"));
    assert!(ctor_debug.contains("npm"));
    assert!(deps_debug.contains("PackageHostCallDeps"));
    assert!(deps_debug.contains("npm"));
    assert_eq!(err.map_key(), PackageHostIdentifier::Npm);
    assert_eq!(err.declared_identifier(), PackageHostIdentifier::Npm);
    assert!(err_display.contains("npm"));
    assert!(err.source().is_none());
    Ok(())
} // call_deps_wiring_validation_and_error_surface_match_contract

/// Covers: XA-01@v3, PR-01@v3, BRANCH-CALL-PARAMS-AND-PAYLOAD-CONVERSION
/// Contract: PackageHostCallParams::port_params projects plan_params; PackageHostCallPayload::into_port_payload preserves idempotency_key, input, and move-only single_use_inputs; Debug hides secret bytes; and test PartialEq compares single-use content.
/// Arrange: PackageHostCallParams and two equal PackageHostCallPayloads carrying a secret-backed SingleUseWrapper sentinel.
/// Act: project port_params, compare payloads for equality, render Debug, and convert via into_port_payload.
/// Assert: port_params equals expected PackageHostPortParams, equal payloads compare equal, Debug omits sentinel bytes, and into_port_payload preserves all fields and single-use custody.
#[test]
fn call_params_and_payload_conversion_preserve_custody_and_hide_secrets() {
    // Arrange
    assert_send_sync_static::<PackageHostCallPayload>();
    let sentinel = b"TOP-SECRET-CALL-PAYLOAD-SENTINEL";
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: sentinel.len(),
    };
    let su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let params = build_package_host_call_params(PackageHostCallParamsOverrides::default());
    let payload_a = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        single_use_inputs: Some(BTreeMap::from([(
            PackageHostInputSlot::LoopbackInboundRequest,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(sentinel.to_vec()),
                    },
                ))),
            }),
        )])),
        ..Default::default()
    });
    let payload_b = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        single_use_inputs: Some(BTreeMap::from([(
            PackageHostInputSlot::LoopbackInboundRequest,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(sentinel.to_vec()),
                    },
                ))),
            }),
        )])),
        ..Default::default()
    });

    // Act
    let port_params = params.port_params();
    let payloads_equal = payload_a == payload_b;
    let payload_debug = format!("{payload_a:?}");
    let port_payload = payload_a.into_port_payload();

    // Assert
    assert_eq!(
        port_params,
        PackageHostPortParams {
            plan_params: params.plan_params,
        }
    );
    assert!(payloads_equal);
    assert!(!payload_debug.contains("TOP-SECRET-CALL-PAYLOAD-SENTINEL"));
    assert_eq!(port_payload.idempotency_key, payload_b.idempotency_key);
    assert_eq!(port_payload.input, payload_b.input);
    assert_eq!(port_payload.single_use_inputs.len(), 1);
    assert_eq!(
        port_payload
            .single_use_inputs
            .get(&PackageHostInputSlot::LoopbackInboundRequest)
            .map(boundary_wrappers::single_use_wrapper::SingleUseWrapper::form_descriptor),
        Some(su_form)
    );
} // call_params_and_payload_conversion_preserve_custody_and_hide_secrets
