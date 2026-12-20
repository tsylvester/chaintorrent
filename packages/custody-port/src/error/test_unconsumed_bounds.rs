//! Unit tests for [`CustodyUnconsumedInputs`] infallible slot-set construction, `try_new` ceiling enforcement, accessors, and `into_parts` decomposition.

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    IssuanceSecretProductConstructorParamsOverrides, build_issuance_secret_product,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyProductConstructorParamsOverrides, build_envelope_secret_key_product,
};

use super::interface::{
    CustodyErrorConstructionError, CustodyUnconsumedInputs, CustodyUnconsumedSlotSet,
    MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS, MAX_UNCONSUMED_SECRET_WRAPPERS,
    MAX_UNCONSUMED_SINGLE_USE_WRAPPERS,
};
use super::mock::{
    CustodyUnconsumedInputPartsOverrides, CustodyUnconsumedInputsConstructorParamsOverrides,
    CustodyUnconsumedInputsInfallibleParamsOverrides, build_custody_unconsumed_input_parts,
    build_custody_unconsumed_inputs_constructor_params,
    build_custody_unconsumed_inputs_infallible_params,
};

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-UNCONSUMED-INPUTS-NEW-INFALLIBLE, BRANCH-UNCONSUMED-INPUTS-INSPECT-AND-INTO-PARTS
/// Contract: CustodyUnconsumedInputs::new collects every present wrapper across all five CustodyUnconsumedSlotSet arms without copying, exposes accurate is_empty/has_single_use_material/slice accessors, and moves all fields out via into_parts.
/// Arrange: all five CustodyUnconsumedSlotSet variants populated with typed wrappers.
/// Act: construct via CustodyUnconsumedInputs::new, inspect flags and borrows, and consume via into_parts.
/// Assert: each arm yields the exact expected wrapper counts, flags, and intact moved parts.
#[test]
fn unconsumed_inputs_infallible_new_and_into_parts_cover_all_slot_sets() {
    // Arrange
    let empty_params = build_custody_unconsumed_inputs_infallible_params(
        CustodyUnconsumedInputsInfallibleParamsOverrides::default(),
    );
    let holder_params = build_custody_unconsumed_inputs_infallible_params(
        CustodyUnconsumedInputsInfallibleParamsOverrides {
            slots: Some(CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                holder_seed: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x11; 32]),
                        ..Default::default()
                    },
                )),
                signing_secret: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x22; 32]),
                        ..Default::default()
                    },
                )),
                pq_anchor_secret: None,
                publisher_seed: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x33; 32]),
                        ..Default::default()
                    },
                )),
            }),
        },
    );
    let device_params = build_custody_unconsumed_inputs_infallible_params(
        CustodyUnconsumedInputsInfallibleParamsOverrides {
            slots: Some(CustodyUnconsumedSlotSet::DeviceAndEnvelopeSecrets {
                device_signing_secret: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x44; 32]),
                        ..Default::default()
                    },
                )),
                primary_envelope_secret: build_envelope_secret_key_product(
                    EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
                ),
                additional_envelope_secrets: [
                    Some(build_envelope_secret_key_product(
                        EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
                    )),
                    None,
                    None,
                    None,
                ],
            }),
        },
    );
    let issuance_params = build_custody_unconsumed_inputs_infallible_params(
        CustodyUnconsumedInputsInfallibleParamsOverrides {
            slots: Some(CustodyUnconsumedSlotSet::ErasedRzIssuance {
                issuance_secret: build_issuance_secret_product(
                    IssuanceSecretProductConstructorParamsOverrides::default(),
                ),
                accompanying_single_use: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )),
            }),
        },
    );
    let single_use_params = build_custody_unconsumed_inputs_infallible_params(
        CustodyUnconsumedInputsInfallibleParamsOverrides {
            slots: Some(CustodyUnconsumedSlotSet::SingleUseOnly {
                primary_single_use: build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                ),
                accompanying_single_use: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )),
            }),
        },
    );
    let expected_holder_parts =
        build_custody_unconsumed_input_parts(CustodyUnconsumedInputPartsOverrides {
            secrets: Some(vec![
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(vec![0x11; 32]),
                    ..Default::default()
                }),
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(vec![0x22; 32]),
                    ..Default::default()
                }),
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(vec![0x33; 32]),
                    ..Default::default()
                }),
            ]),
            ..Default::default()
        });
    let expected_device_parts =
        build_custody_unconsumed_input_parts(CustodyUnconsumedInputPartsOverrides {
            secrets: Some(vec![build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(vec![0x44; 32]),
                    ..Default::default()
                },
            )]),
            recipient_envelope_secrets: Some(vec![
                build_envelope_secret_key_product(
                    EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
                ),
                build_envelope_secret_key_product(
                    EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
                ),
            ]),
            ..Default::default()
        });
    let expected_issuance_parts =
        build_custody_unconsumed_input_parts(CustodyUnconsumedInputPartsOverrides {
            erased_rz_issuance_secret: Some(Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides::default(),
            ))),
            single_use_wrappers: Some(vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides::default(),
            )]),
            ..Default::default()
        });
    let expected_single_use_parts =
        build_custody_unconsumed_input_parts(CustodyUnconsumedInputPartsOverrides {
            single_use_wrappers: Some(vec![
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            ]),
            ..Default::default()
        });

    // Act
    let empty = CustodyUnconsumedInputs::new(empty_params);
    let holder = CustodyUnconsumedInputs::new(holder_params);
    let device = CustodyUnconsumedInputs::new(device_params);
    let issuance = CustodyUnconsumedInputs::new(issuance_params);
    let single_use = CustodyUnconsumedInputs::new(single_use_params);

    // Assert
    assert!(empty.is_empty());
    assert!(!empty.has_single_use_material());
    assert_eq!(
        empty.into_parts(),
        build_custody_unconsumed_input_parts(CustodyUnconsumedInputPartsOverrides::default())
    );

    assert!(!holder.is_empty());
    assert!(!holder.has_single_use_material());
    assert_eq!(holder.secrets().len(), 3);
    assert_eq!(holder.into_parts(), expected_holder_parts);

    assert!(!device.is_empty());
    assert!(!device.has_single_use_material());
    assert_eq!(device.secrets().len(), 1);
    assert_eq!(device.recipient_envelope_secrets().len(), 2);
    assert_eq!(device.into_parts(), expected_device_parts);

    assert!(!issuance.is_empty());
    assert!(issuance.has_single_use_material());
    assert!(issuance.erased_rz_issuance_secret().is_some());
    assert_eq!(issuance.single_use_wrappers().len(), 1);
    assert_eq!(issuance.into_parts(), expected_issuance_parts);

    assert!(!single_use.is_empty());
    assert!(single_use.has_single_use_material());
    assert_eq!(single_use.single_use_wrappers().len(), 2);
    assert_eq!(single_use.into_parts(), expected_single_use_parts);
} // unconsumed_inputs_infallible_new_and_into_parts_cover_all_slot_sets

/// Covers: CR-07, BRANCH-UNCONSUMED-INPUTS-TRY-NEW-SECRETS-EXCEED-MAX, BRANCH-UNCONSUMED-INPUTS-TRY-NEW-ENVELOPE-SECRETS-EXCEED-MAX, BRANCH-UNCONSUMED-INPUTS-TRY-NEW-SINGLE-USE-EXCEED-MAX, BRANCH-UNCONSUMED-INPUTS-TRY-NEW-ADMITTED
/// Contract: CustodyUnconsumedInputs::try_new enforces MAX_UNCONSUMED_SECRET_WRAPPERS (16), MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS (7), and MAX_UNCONSUMED_SINGLE_USE_WRAPPERS (16) in order and admits vectors at exact ceiling counts.
/// Arrange: four CustodyUnconsumedInputsConstructorParams inputs testing each overflow ceiling plus one at exact maximum bounds.
/// Act: invoke CustodyUnconsumedInputs::try_new on all four inputs.
/// Assert: each oversized vector returns its exact TooManyUnconsumed* error and the at-ceiling input returns Ok holding all wrappers.
#[test]
fn unconsumed_inputs_try_new_enforces_exact_slot_ceilings() {
    // Arrange
    let too_many_secrets = build_custody_unconsumed_inputs_constructor_params(
        CustodyUnconsumedInputsConstructorParamsOverrides {
            secrets: Some(
                (0..=MAX_UNCONSUMED_SECRET_WRAPPERS)
                    .map(|_| {
                        build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default())
                    })
                    .collect(),
            ),
            ..Default::default()
        },
    );
    let too_many_envelopes = build_custody_unconsumed_inputs_constructor_params(
        CustodyUnconsumedInputsConstructorParamsOverrides {
            recipient_envelope_secrets: Some(
                (0..=MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS)
                    .map(|_| {
                        build_envelope_secret_key_product(
                            EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
            ..Default::default()
        },
    );
    let too_many_single_use = build_custody_unconsumed_inputs_constructor_params(
        CustodyUnconsumedInputsConstructorParamsOverrides {
            single_use_wrappers: Some(
                (0..=MAX_UNCONSUMED_SINGLE_USE_WRAPPERS)
                    .map(|_| {
                        build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
            ..Default::default()
        },
    );
    let at_ceiling = build_custody_unconsumed_inputs_constructor_params(
        CustodyUnconsumedInputsConstructorParamsOverrides {
            secrets: Some(
                (0..MAX_UNCONSUMED_SECRET_WRAPPERS)
                    .map(|_| {
                        build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default())
                    })
                    .collect(),
            ),
            recipient_envelope_secrets: Some(
                (0..MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS)
                    .map(|_| {
                        build_envelope_secret_key_product(
                            EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
            erased_rz_issuance_secret: Some(Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides::default(),
            ))),
            single_use_wrappers: Some(
                (0..MAX_UNCONSUMED_SINGLE_USE_WRAPPERS)
                    .map(|_| {
                        build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
        },
    );

    // Act
    let secrets_err = CustodyUnconsumedInputs::try_new(too_many_secrets);
    let envelopes_err = CustodyUnconsumedInputs::try_new(too_many_envelopes);
    let single_use_err = CustodyUnconsumedInputs::try_new(too_many_single_use);
    let admitted = CustodyUnconsumedInputs::try_new(at_ceiling);

    // Assert
    assert_eq!(
        secrets_err,
        Err(CustodyErrorConstructionError::TooManyUnconsumedSecrets {
            actual_count: 17,
            max_count: MAX_UNCONSUMED_SECRET_WRAPPERS,
        })
    );
    assert_eq!(
        envelopes_err,
        Err(
            CustodyErrorConstructionError::TooManyUnconsumedEnvelopeSecrets {
                actual_count: 8,
                max_count: MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS,
            }
        )
    );
    assert_eq!(
        single_use_err,
        Err(
            CustodyErrorConstructionError::TooManyUnconsumedSingleUseWrappers {
                actual_count: 17,
                max_count: MAX_UNCONSUMED_SINGLE_USE_WRAPPERS,
            }
        )
    );
    let ok_unconsumed = admitted.expect("exact ceiling counts must be admitted");
    assert_eq!(
        ok_unconsumed.secrets().len(),
        MAX_UNCONSUMED_SECRET_WRAPPERS
    );
    assert_eq!(
        ok_unconsumed.recipient_envelope_secrets().len(),
        MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS
    );
    assert!(ok_unconsumed.erased_rz_issuance_secret().is_some());
    assert_eq!(
        ok_unconsumed.single_use_wrappers().len(),
        MAX_UNCONSUMED_SINGLE_USE_WRAPPERS
    );
} // unconsumed_inputs_try_new_enforces_exact_slot_ceilings
