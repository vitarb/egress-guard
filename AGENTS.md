# Repository Guidelines

## Egress enforcement policy

Read `README.md#threat-model` before changing enforcement behavior.

Preserve the documented low-friction boundary. Do not reintroduce environment-dump blocks, environment-variable allowlists, inline environment-access detection, or broad configuration-directory confirmation rules.

New blocking rules require a concrete disclosure fixture and representative benign regression fixtures. Preserve the distinction between detected sensitive content and incomplete inspection.

Only clean, general root-cause fixes are accepted for false positives and audit findings. Reject band-aid workarounds, one-off substring/allowlist churn, speculative config knobs, or overfitting to a single alert or test fixture.
