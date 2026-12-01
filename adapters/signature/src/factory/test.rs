use core::cell::Cell;

use super::create_signature;
use super::provides::{
    ConsumeSignatureParams, ConsumeSignaturePayload, CreateSignatureDepsOverrides,
    CreateSignatureErrorReturn, CreateSignatureSuccessReturn, ISignatureAdapter,
    ISignatureConsumer, SIGNATURE_INTERFACE_VERSION, SignatureConcrete, SignatureDeclaration,
    SignatureLayer, SignatureSchemeIdentifier, build_create_signature_deps,
    build_create_signature_params, build_create_signature_payload,
};
use crate::admit_signature_composition::provides::{
    AdmitSignatureCompositionDeps, AdmitSignatureCompositionErrorReturn,
    AdmitSignatureCompositionFn, AdmitSignatureCompositionParams, AdmitSignatureCompositionPayload,
    AdmitSignatureCompositionReturn, SignatureCompositionDisagreement,
};

/// Contract: `create_signature`, admitted — the composition admission
///   returns `Ok` of the mock selection and its declaration → the mock arm
///   constructs the family's mock concrete and calls the consumer once →
///   `Ok(CreateSignatureSuccessReturn { output })` carrying the admitted
///   declaration.
/// Collaborators: the family's mock concrete, reached through
///   `create_signature` by the builder's defaults and running for real,
///   since the factory constructs it itself; the block-local `Consumer`
///   placed in `deps`; the deps' default `admit_signature_composition`,
///   `mock_admit_signature_composition`, which admits the default params;
///   fixtures `build_create_signature_params`,
///   `build_create_signature_deps`, and `build_create_signature_payload`.
/// Arrange: `build_create_signature_params` with no override, selecting
///   `SignatureConcrete::Mock` under the requirements the default mock
///   declaration declares; `Consumer`, a block-local struct implementing
///   `ISignatureConsumer` with `type Output = (SignatureDeclaration, usize,
///   usize)` and `consume_signature` returning `(payload.declaration,
///   size_of::<S::PublicKey>(), size_of::<S::Signature>())`, placed in the
///   deps by `build_create_signature_deps(Consumer, Default::default())`;
///   the payload with no override.
/// Act:     `create_signature(&deps, params, payload)`.
/// Assert:  the whole result equals `Ok(CreateSignatureSuccessReturn`
///   holding the admitted declaration and both associated-type sizes as
///   independent literals.
#[test]
fn create_signature_admits_the_mock_selection_and_delivers_its_declaration() {
    // Arrange
    struct Consumer;

    impl ISignatureConsumer for Consumer {
        type Output = (SignatureDeclaration, usize, usize);

        fn consume_signature<S: ISignatureAdapter>(
            &self,
            _params: ConsumeSignatureParams,
            payload: ConsumeSignaturePayload<S>,
        ) -> Self::Output {
            (
                payload.declaration,
                size_of::<S::PublicKey>(),
                size_of::<S::Signature>(),
            )
        }
    }

    let params = build_create_signature_params(Default::default());
    let deps = build_create_signature_deps(Consumer, Default::default());
    let payload = build_create_signature_payload(Default::default());

    // Act
    let result = create_signature(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(CreateSignatureSuccessReturn {
            output: (
                SignatureDeclaration {
                    concrete: SignatureConcrete::Mock,
                    scheme: SignatureSchemeIdentifier::Ed25519,
                    public_key_length: 32,
                    signature_length: 32,
                    recovery_supported: false,
                    layers: &[SignatureLayer::Handshake],
                    adapter_version: 1,
                    interface_version: SIGNATURE_INTERFACE_VERSION,
                },
                32,
                32,
            ),
        }),
    );
}
// create_signature_admits_the_mock_selection_and_delivers_its_declaration

/// Contract: `create_signature`, composition refused — the deps'
///   `admit_signature_composition` returns `Err` →
///   `Err(CreateSignatureErrorReturn::Composition(error))` with `error` the
///   refusal the handle returned unchanged, no concrete constructed, and
///   the consumer not called.
/// Collaborators: the block-local `refuse` standing in for the deps'
///   admission handle; the block-local `Consumer` reporting through a
///   `Cell` whether it was called; fixtures `build_create_signature_deps`,
///   `build_create_signature_params`, and
///   `build_create_signature_payload`.
/// Arrange: `refuse`, a block-local `fn` of the production type
///   `AdmitSignatureCompositionFn` returning `Err` of `Incompatible`
///   carrying every disagreement flavor; `called`, a block-held
///   `Cell<bool>` initialised `false`; `Consumer`, a block-local struct
///   holding `&Cell<bool>` and implementing `ISignatureConsumer` with
///   `type Output = ()` and `consume_signature` setting the cell `true`;
///   deps by `build_create_signature_deps` with the `Consumer` and the
///   `admit_signature_composition` override `Some(refuse)`; params and
///   payload with no override.
/// Act:     `create_signature(&deps, params, payload)`.
/// Assert:  the whole result equals `Err(CreateSignatureErrorReturn::
///   Composition(..))` wrapping the complete `Incompatible` exactly as the
///   handle returned it, and `called.get()` is `false`.
#[test]
fn create_signature_carries_the_composition_refusal_as_composition_without_calling_the_consumer() {
    // Arrange
    fn refuse(
        _deps: &AdmitSignatureCompositionDeps,
        _params: AdmitSignatureCompositionParams,
        _payload: AdmitSignatureCompositionPayload,
    ) -> AdmitSignatureCompositionReturn {
        Err(AdmitSignatureCompositionErrorReturn::Incompatible {
            concrete: SignatureConcrete::Mock,
            disagreements: vec![
                SignatureCompositionDisagreement::Scheme {
                    required: SignatureSchemeIdentifier::Secp256k1,
                    declared: SignatureSchemeIdentifier::Ed25519,
                },
                SignatureCompositionDisagreement::Layers {
                    required: SignatureLayer::Chain,
                    declared: &[SignatureLayer::Handshake],
                },
                SignatureCompositionDisagreement::PublicKeyLength {
                    required: 33,
                    declared: 32,
                },
                SignatureCompositionDisagreement::SignatureLength {
                    required: 65,
                    declared: 32,
                },
                SignatureCompositionDisagreement::RecoverySupport {
                    required: true,
                    declared: false,
                },
            ],
        })
    }
    let _: AdmitSignatureCompositionFn = refuse;

    let called = Cell::new(false);
    struct Consumer<'a> {
        called: &'a Cell<bool>,
    }

    impl ISignatureConsumer for Consumer<'_> {
        type Output = ();

        fn consume_signature<S: ISignatureAdapter>(
            &self,
            _params: ConsumeSignatureParams,
            _payload: ConsumeSignaturePayload<S>,
        ) -> Self::Output {
            self.called.set(true);
        }
    }

    let deps = build_create_signature_deps(
        Consumer { called: &called },
        CreateSignatureDepsOverrides {
            admit_signature_composition: Some(refuse),
            ..Default::default()
        },
    );
    let params = build_create_signature_params(Default::default());
    let payload = build_create_signature_payload(Default::default());

    // Act
    let result = create_signature(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CreateSignatureErrorReturn::Composition(
            AdmitSignatureCompositionErrorReturn::Incompatible {
                concrete: SignatureConcrete::Mock,
                disagreements: vec![
                    SignatureCompositionDisagreement::Scheme {
                        required: SignatureSchemeIdentifier::Secp256k1,
                        declared: SignatureSchemeIdentifier::Ed25519,
                    },
                    SignatureCompositionDisagreement::Layers {
                        required: SignatureLayer::Chain,
                        declared: &[SignatureLayer::Handshake],
                    },
                    SignatureCompositionDisagreement::PublicKeyLength {
                        required: 33,
                        declared: 32,
                    },
                    SignatureCompositionDisagreement::SignatureLength {
                        required: 65,
                        declared: 32,
                    },
                    SignatureCompositionDisagreement::RecoverySupport {
                        required: true,
                        declared: false,
                    },
                ],
            },
        )),
    );
    assert!(!called.get());
}
// create_signature_carries_the_composition_refusal_as_composition_without_calling_the_consumer
