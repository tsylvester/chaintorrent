# Declarations and forms

Part of [Families](../families.md).

- **Member and adapter declarations.** A member declares:
  - the forms it accepts for each named input slot;
  - any plan parameters governing acceptance or emission;
  - any relation required across slots;
  - its fixed inner family selection(s), if any (or expected service-varying inner forms);
  - whether it performs an irreversible side effect, together with its finality mode (`compensable`, `resumable`, or `terminal`) and crash-repetition behavior;
  - whether it can raise a runtime refusal or failure after plan admission; and
  - where it both performs an irreversible side effect and can raise a refusal, whether that refusal can follow its own effect.
  An adapter's declaration states the forms the outside service accepts and emits (read from the service before the fold where service-varying); a refusal raised by the service after plan admission is a **value refusal**.
- **What a form describes and inheritance.** A form fully describes the properties fixed by the selection, the input forms, and the plan parameters. A property that varies with payload values is stated as a relation to an input or as a plan parameter fixed before the run — **never** a value read from the payload. Every form is therefore computable from the plan and declarations alone (including pre-fold service declarations). Each output product's form declares which fields it inherits from which named input slot for every input property that output still depends on.
