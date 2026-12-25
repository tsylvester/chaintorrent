# Families

A family is a bounded product transform behind a dynamically dispatchable port package, implemented by separate concrete and adapter packages, admitted before execution by a DAG fold over declarations and forms, and invoked only through its family call. This topic owns families, algebraic capabilities, product forms and wrappers, ports, configuration intake, declarations, acceptance, the fold, inner calls, and irreversible side effects across Rust and TypeScript.

Cited by: planning view (`refine`, `frame`, `plan`, `generate`, `validate`, `correction`) and implementation view (every family, shared-product, algebraic-capability, concrete, adapter, and composition-root package). Governed by all Process topics.

Every example in this topic uses placeholder names (`MyFamily`, `IMyFamilyPort`, `MyConcrete`, `MyAdapter`, `MyProduct`, `MyForm`, `MyCapability`) and no domain, vendor, or project term.

## Members

- [Family vs algebraic capability](families/family-and-capability.md)
- [Configuration intake](families/configuration-intake.md)
- [Boundary products](families/boundary-products.md)
- [Secret and single-use products](families/secret-and-single-use-products.md)
- [Versioned encodings](families/versioned-encodings.md)
- [Concretes, adapters, and ports](families/ports.md)
- [Repo-owned traits are cohesive](families/cohesive-traits.md)
- [Third-party capabilities](families/third-party-capabilities.md)
- [Bounded process-boundary calls](families/bounded-calls.md)
- [Concurrent calls](families/concurrent-calls.md)
- [A further member is one package and its place](families/further-member.md)
- [A further family is one package and its wiring](families/further-family.md)
- [Family call and driving side](families/construction-and-wiring.md)
- [Declarations and forms](families/declarations-and-forms.md)
- [Acceptance and the fold](families/acceptance-and-fold.md)
- [Inner calls and value refusals](families/inner-calls.md)
- [Irreversible side effects and saga orchestration](families/irreversible-effects.md)
- [Canary and halt triggers](families/canary-and-halts.md)

## Precedence

This topic outranks the statement of work. Any plan or implementation that: {
- models an algebraic capability as a family 
- returns a concrete or callback from a family entry
- places concretes inside the family package
- reads payload values into form descriptors
- constructs non-service-reading members before the fold
- omits single-use pre-effect recovery or store custody
- violates finality ordering
- lets a further member change anything beyond its package and its place, or a further family anything beyond its package and its wiring
- shapes a port after a vendor's operations
- declares a failure or a wait that cannot happen
- leaves a process-boundary call that can make its caller wait without a deadline or an outside-fed buffer without a bound
- holds a lock guard across an await point
- redefines an existing encoding version
- admits a third-party package outside its admission terms
}
is defective — comply with this topic and report the discrepancy.
