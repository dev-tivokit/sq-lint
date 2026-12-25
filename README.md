# sq-lint

Lint vendor security questionnaire answers **before** you send them to the customer.

An enterprise security reviewer bounces an answer for the same handful of reasons every time: it is a bare "Yes", it says "we take security seriously", it names no evidence artifact, or it claims SOC 2 with no report date. `sq-lint` checks a question/answer sheet for those patterns in one pass, offline, with no dependencies and no data leaving your machine.

Zero dependencies. Node 20+. MIT licensed.

## Run it

```bash
node sq-lint.mjs examples/answers-weak.csv
node sq-lint.mjs examples/answers-good.csv
node sq-lint.mjs answers.csv --json > findings.json
node sq-lint.mjs answers.csv --min-words 25
```

Input is either a CSV with a header row containing `question` and `answer` (an `id` column is optional), or JSON:

```json
[{ "id": "Q1", "question": "Do you encrypt data at rest?", "answer": "..." }]
```

Exit codes: `0` no errors, `1` at least one error, `2` usage or parse problem — so it drops straight into a CI step or a pre-send hook on the export your questionnaire tool produces.

## What it checks

| Rule | Severity | Meaning |
|---|---|---|
| R001 TOO_SHORT | error | The answer is a stub (default minimum 18 words) |
| R002 VAGUE_CLAIM | error | Marketing language: "take security seriously", "industry best practices", "bank-level security" |
| R003 NO_EVIDENCE | error | No artifact named: config export, policy section, screenshot, log, ticket |
| R004 BOOLEAN_ONLY | error | "Yes." / "No." with nothing behind it |
| R005 NA_UNJUSTIFIED | warn | N/A without a reason and an owner |
| R006 ABSOLUTE_CLAIM | warn | "100%", "never", "always" — invites you to prove a negative |
| R007 CERT_CLAIM_NO_DATE | warn | SOC 2 / ISO 27001 / HIPAA claim with no date or audit window |
| R008 ENCRYPTION_UNSPECIFIED | warn | Mentions encryption without a cipher, protocol, or key custodian |
| R009 GAP_UNDATED | warn | "Not yet / in progress / planned" with no owner or date |
| R010 DUPLICATE_ANSWER | warn | Identical answer text across different questions |
| R011 NO_NUMBER | warn | Long answer with no frequency, retention, or duration figure |

Each finding prints the rule, what tripped it, and a one-line fix.

## The format it is checking for

Every non-trivial answer should carry four parts — objective, current state, evidence, gap/plan:

> **Q:** Do you enforce MFA for administrative access to production?
>
> **A:** **Objective:** prevent credential-only access to production. **Current state:** production SSH goes through a bastion requiring an SSH key plus a FIDO2 hardware key; cloud console access is federated to Okta with WebAuthn enforced for the `prod` role. **Evidence:** Okta sign-on policy export, bastion `sshd_config`, last access review (2026-11-30). No exceptions granted in the last 12 months.

`examples/answers-weak.csv` and `examples/answers-good.csv` show the same eight questions answered badly and well; lint them and diff the output.

## Limits

It is a linter, not a security review. It cannot tell whether the control you describe is real, whether your evidence artifact exists, or whether your answers contradict each other across sections (it only catches verbatim duplicates). Read the findings, then edit for truth.

## Related

- **[80-Answer Vendor Security Questionnaire CSV Library ($1 Early-Adopter Pack · reg. $19)](https://www.tivokit.com/packs/vendor-security-answer-library)** — 80 pre-linted, audit-grade answers mapped to SIG Lite, CAIQ v4, SOC 2 & ISO 27001:2022 + Playbook + Subprocessor Template (instant `.zip`, 14-day refund guarantee)
- **[Free Live Domain Security & AI-Readiness Audit](https://www.tivokit.com/audit)** — verify your public HSTS/CSP, `security.txt`, `/security` trust page & `llms.txt` in 5 seconds
- [Security Questionnaire Responder](https://www.tivokit.com/tools/security-questionnaire-responder) — paste a 200-question sheet and get four-part answers back, grouped by domain
- [Security questionnaire template — 45 questions with sample answers](https://www.tivokit.com/sites/security-questionnaire-template) — free, browsable, CSV export
- [How to answer a vendor security questionnaire](https://www.tivokit.com/guides/how-to-answer-a-vendor-security-questionnaire)
- [SOC 2 questionnaire answers mapped to the Trust Services Criteria](https://www.tivokit.com/guides/soc-2-questionnaire-answers)
- [Subprocessor list for security questionnaires](https://www.tivokit.com/guides/security-questionnaire-subprocessor-list)

Those are ours. The rules above are what reviewers actually flag, whichever tool you draft in.