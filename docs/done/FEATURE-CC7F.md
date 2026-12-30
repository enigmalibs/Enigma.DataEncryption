# FEATURE-CC7F — Full solution review & fix planning

## Summary

The whole solution was reviewed with the house `/review` process at `b456a93`. The review has 16 findings: 1 Critical, 1 High, 6 Medium and 8 Low. Each one has its own roadmap item, with the severity in the title, and the release item follows them.

The Critical finding is a data loss: encrypting a file onto itself deletes it. No finding concerns the cryptography or the format.

## Files/modules touched

- Created: `docs/review/2026-12-30-solution.md`, `docs/review/2026-12-30-solution.html`, 16 plans `docs/plan/CODE-REVIEW-*.md`, `docs/plan/FEATURE-1A11.md`.
- Modified: `docs/roadmap.md`, `docs/plan/FEATURE-CC7F.md`.

## Deviations & follow-ups

- `CODE-REVIEW-5785` (EXC-03) is built before `CODE-REVIEW-CBED` (SOLID-01), although the report lists them the other way round: the fix comes before the refactoring that shares it.
- `CLAUDE.md` says that `docs/review/` does not exist yet. This item changes `docs/` only, so the first review item corrects it.
- Windows behaviour was read from the code and the documentation, not run.

## Build/test evidence

- Documents only; the code is the reviewed one. Baseline at `b456a93`: build with 0 warnings and 0 errors, 14138 of 14138 tests passed.
- The defects behind EXC-01, EXC-02, EXC-03, EXC-04, EXC-05, SEC-01, SEC-02 and ASYNC-01 were reproduced with a small program outside the repository.
- STYLE-03 comes from `dotnet format --verify-no-changes`, and the durations in TEST-03 from the baseline run.
- The HTML report was built from the same data as the Markdown one, without a warning.

## Decisions taken at build time

| Question | Chosen | Why |
|---|---|---|
| Is a file wrapper that loses an existing output after a wrong password a finding? | No | It is documented, tested and deliberate; only the files that were never opened are |
| Is the README's use of relative links a finding? | No, a step of the release item | It is a rule about the published package |
| Rate EXC-03 High, as a visible defect? | Medium | Only RSA keys below 784 bits trigger it |
