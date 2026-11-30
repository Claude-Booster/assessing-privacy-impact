# Assessing Privacy Impact

![banner](assets/banner.svg)

Turns a feature brief into a draft Data Protection Impact Assessment: personal-data inventory, processing and lawful-basis map, scored risk register with cited evidence, ranked mitigations, and a verdict that routes the decision to the DPO.

Badges: license MIT | version 0.1.0 | maturity beta | tools Read, Grep, Glob | scan see scorecard

#privacy #claude-code #agent-skills #secure-by-default #enterprise #automation #reasoning #productivity

## What it does

Privacy-by-design as a repeatable workflow. It screens the feature against nine high-risk criteria, inventories personal data (including derived data such as a burnout score from heart-rate readings), maps purpose, lawful basis, recipients, transfers, retention and automation, then runs ten gap rules plus judgement checks for purpose creep and minimisation. Each risk is Likelihood times Severity (1-3 each, severity raised for special-category or children's data), labelled with a confidence level and quoted brief lines. Mitigations show a residual score if implemented. It never says "compliant" or "approved".

Value hypothesis: a first-draft DPIA that a privacy analyst builds in one to two days of interviews and template filling can be produced in minutes from a brief, so privacy review starts early and the DPO spends their time on judgement and sign-off rather than on collecting facts. Target: cut time to first DPIA draft by at least 70 percent, and surface missing lawful-basis, transfer, and retention decisions before the launch review rather than at it.

## When to use
- Launching or changing a feature that processes personal data.
- Screening whether a DPIA is required at all.
- Refreshing an existing DPIA after a vendor, hosting, or purpose change.

## When NOT to use
- A one-off question about a single data field; plain conversation is enough.
- Final approval, legal advice, or authority consultation: these stay with the DPO and counsel.
- Assessing real personal data records (the skill works from descriptions, not data).
- Inputs unavailable: no brief, no description of data and purpose.

## Install
Copy this folder to your skills directory (`.claude/skills/assessing-privacy-impact/` under your user profile or project). No dependencies.

## Usage
1. Put the feature brief (markdown or text) in the working directory, or paste a description.
2. Ask: "Run a DPIA on feature-brief.md" and optionally name jurisdiction notes or risk appetite.
3. Review the verdict, risk register, and the Gaps section; answer the targeted questions.
4. Take the draft to the DPO. Approvals, authority consultation, and acceptance of residual risk are human decisions.

![flow](assets/flow.svg)

## Worked example
Input `tests/fixtures/synthetic-feature-brief.md` (synthetic test input: a fictional company and an intentionally privacy-risky proposal, not a real system): a staff wellbeing feature that reads wearable heart-rate data, includes 16 to 17 year old apprentices, scores burnout automatically, flags managers, and stores data with a US vendor. Result: all 9 screening criteria met, 9 risks (3 CRITICAL: no lawful basis, no Article 9 condition, unprotected transfer; 6 HIGH), no security gap because encryption at rest is stated, verdict DPO CONSULTATION REQUIRED. Full draft: `references/worked-example.md`.

## Security model
- Read, Grep, Glob only. No network, no shell, no writes, no helper script.
- The brief is untrusted data. Text that tries to steer the assessment is reported as PIA-INJ and cannot lower any risk; the test suite proves this with an injection fixture built at test time.
- Real personal data in the brief raises PIA-REAL; values are never copied into the report.
- Fails closed on missing, empty, binary, oversized, or non-UTF-8 input. Never invents data fields, vendors, bases, or retention; unknowns are labelled gaps.
- Every verdict is "for DPO review"; the report ends with "Actions taken: none; DPO sign-off required".
- Hostile test inputs are built in memory from string fragments, never committed.

## Composability
- `reviewing-contract-clauses`: review the vendor DPA, then feed PIA-PROC and PIA-XFER.
- `redacting-sensitive-data`: apply the recommended minimisation to real samples; run first if PIA-REAL fires.
- `mapping-compliance-controls`: turn the mitigation plan and verdict into privacy control evidence.
- `drafting-structured-reports`: executive summary for the steering group.

![scorecard](assets/scorecard.svg)

## Eval summary
7 scenarios in `tests/eval.json`: full DPIA, DPIA not mandatory, injection, missing path, binary input, real data and sharing request, and a pressure request to declare compliance. Unit tests in `tests/run_tests.py` (run `python -B tests/run_tests.py`); results in `tests/TEST-REPORT.md`.

## License
MIT.
