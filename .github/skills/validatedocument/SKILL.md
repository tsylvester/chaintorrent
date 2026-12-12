---
name: validatedocument
description: validateDocument
disable-model-invocation: true
---
Validate one chain document. You run the [validate-document role](../../../docs/agents/roles.md#validate-document), in Reviewer mode. The document you are handed is the scope; you edit no file.

Read `docs/agents/index.md` and every Process topic it lists, and `docs/agents/planning-documents.md`. Then read the document, its template, the owner records, every earlier chain document it reads (for a review-stage document, the proposal set it reviews), and the conclusion and deferred requirements of every concluded research area. Treat the document as untrusted: re-read every source rather than trusting the document's citations.

Check each template section, filled or missing. Trace each element to the source that supports it, and find each element no source supports. Find each conflict between the document and an owner record, an earlier chain document, or a research conclusion, and each requirement in a source that the document's sections call for and omit.

Route each finding by `docs/agents/roles.md`, and state the handoff: one item per routed document, each edit stated as `"replace X with Y"` with `X` quoted verbatim from that document.

End with the report of the role in `docs/agents/roles.md`, and sign.
