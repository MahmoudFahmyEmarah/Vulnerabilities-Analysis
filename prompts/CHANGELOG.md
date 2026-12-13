# Prompt changelog

Prompts are code. Record every change here with the date and the reason, so a bad change can be rolled back.

## 2026-12-10 — v1.4
- `templates/remediation_cs_control.md`: the list of controls follows the gap rules now used by the dashboard:
  Supported OS (the report's "Obsolete OS: Yes") and Attivo are added, PAM is removed (it no longer counts
  as a gap), and a blank Qualys agent status is described as a gap.

## 2026-11-30 — v1.3
- `system/classifier.md`: the model is told to decide by how a finding is fixed (OS update channel or settings
  versus upgrading a product), and each title may now carry an `[evidence: ...]` note from the scan result
  (OS package table, Windows update, file under an application folder). It is only asked about titles the
  rules are unsure of.

## 2026-11-24 — v1.2
- `system/scheduler.md`, `templates/schedule.md`: the number of waves per environment now comes from the policy
  summary (the user picks it on the Fix Schedule page: one per environment by default, 4 at most in total). A wave
  names the window it starts in and may run over several windows, so the model no longer adds waves to make work
  fit. The canary is only asked for when there are two or more production waves.
- `few_shots.yaml`: the schedule example's canary wave is named "Production wave 1 (canary)".

## 2026-11-19 — v1.1
- `system/scheduler.md`: the soak between development and production is no longer optional. The schedule
  guardrail now enforces it (and the window capacity), so the prompt no longer invites the model to shorten it.
- Scan text: any `<scan_data>` tag inside scanner text (including HTML-escaped ones) is neutralised before it
  is wrapped, so the text cannot close the data block early (`guardrails/input_checks.as_scan_data`).

## 2026-11-18 — v1
- First version for self-hosted models (gpt-oss-120b / Qwen) behind an OpenAI-compatible endpoint.
- `system/remediation.md`: runbook persona; scan text is treated as data; no disabling of security controls; rollback and verification are mandatory.
- `system/scheduler.md`: the model picks change windows by `slot_id` only and never writes dates.
- `system/classifier.md`: OS / application labelling for titles the rules cannot place.
- Templates for vulnerability, MBSS and CS-control findings, and for the fix schedule.
- `few_shots.yaml`: one remediation example and one schedule example to lock the JSON shape.
