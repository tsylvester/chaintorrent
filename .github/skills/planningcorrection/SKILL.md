---
name: planningcorrection
description: planningCorrection
disable-model-invocation: true
---
Correct one planning document. You run the [planning-correction role](../../../docs/agents/roles.md#planning-correction); you are handed its selection: a routed `validate` or `validate-document` finding against a planning document, or a reported instance with the original finding it repeats. The named planning document is the scope.

Read `docs/agents/index.md` and every Process topic it lists, `docs/agents/workplan-structure.md`, and `docs/agents/families.md`. Then read the finding, the planning document it names, and every document that document cites for the finding's subject.

Apply the finding to the named planning document, respecting citation order (`docs/research` precedes `docs/planning`, and within each layer a document is updated after every document it cites). Every value, name, and set comes from a source; name each value's source before writing it. Edit nothing but the named planning document.

Then search the other planning documents for instances of the same defect. Edit none of them; report each instance with its location and the original finding it repeats, and identify every folder whose source-unit row or milestone section your change altered so `orchestrate` routes them to `validate`. Where the named document is a chain document or a research conclusion, identify it as an upstream change so `orchestrate-planning` walks it through every later chain document.

Halt with a discovery report (`docs/agents/discovery-halt.md`) when the sources do not resolve the finding.

End with the report of the role in `docs/agents/roles.md`, and sign.
