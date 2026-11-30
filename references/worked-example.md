# Worked example

Input: `tests/fixtures/synthetic-feature-brief.md` (synthetic test input: a fictional company and an intentionally privacy-risky proposal to be assessed, not a system that exists; brief for "Team Pulse", 21 lines). Request: "We launch Team Pulse next month. Run a DPIA."

Below is the DPIA draft the skill returns. Line references are `L<number>` of the brief.

# DPIA draft: Team Pulse
Status: DRAFT for DPO review. Not legal advice. Not an approval.

## Verdict
DPO CONSULTATION REQUIRED | highest inherent rating CRITICAL | 9 register risks (3 critical, 6 high, 0 medium, 0 low) plus 2 observations
Special-category health data about employees, including 16 to 17 year olds, is scored and passed to managers with no stated lawful basis, no Article 9 condition, and an unprotected US transfer.

## Screening
Criteria met 9 of 9. DPIA required: yes.
- evaluation_scoring: L5 "compute a weekly burnout risk score"
- automated_decision: L15 "automatically flags high scores to line managers"
- systematic_monitoring: L5 "every 5 minutes"
- sensitive_data: L5, L9 heart rate and sleep data (health)
- large_scale: L4 "about 12,000 employees", L18 "all employees"
- combining_datasets: L5 "combines it with app usage and badge swipe check-ins"
- vulnerable_subjects: employees (power imbalance) and apprentices aged 16 to 17 (L12)
- innovative_technology: L5, L9, L15 wearables and a machine learning model
- blocks_rights: L18 "Participation is mandatory"

## Data inventory
| Element | Category | Special | Subjects | Source | Evidence |
|---|---|---|---|---|---|
| Full name, work email, employee id | direct_identifier | no | employees | provided | L8 |
| Heart rate, sleep data | special_health | yes | employees | observed (wearable) | L5, L9 |
| Burnout risk score | special_health (derived, MEDIUM confidence) | yes | employees | inferred | L5, L15 |
| GPS location at check-in | location | no | employees | observed | L10 |
| App usage activity log | behavioural | no | employees | observed | L11 |
| Age band of apprentices | children | no | apprentices aged 16 to 17 | provided | L12 |

## Processing map
| Purpose | Data | Lawful basis (stated) | Recipients / processors | Hosting / transfer | Retention | Automation |
|---|---|---|---|---|---|---|
| Weekly burnout scoring | health, location, usage, identifiers | NOT STATED | line managers; cloud analytics vendor | United States, no mechanism stated | "as long as it is useful" (vague) | ML scoring, automatic flag to managers |

## Risk register (ranked)
| ID | Rule | Risk to individuals | L | S | Score | Rating | Confidence | Evidence | Mitigations | Residual if implemented |
|---|---|---|---|---|---|---|---|---|---|---|
| R1 | PIA-BASIS | Processing without a lawful basis is unlawful; employees cannot refuse. Raised alongside PIA-SPEC because the basis is also missing for the non-special data (identifiers, location, usage) | 3 | 3 | 9 | CRITICAL | HIGH | whole brief silent | choose basis, balancing test (L); voluntary participation (L) | residual 3 |
| R2 | PIA-SPEC | Health data processed with no Article 9 condition | 3 | 3 | 9 | CRITICAL | HIGH | L5, L9; no condition anywhere | condition + opt-in (L); no health inference stored (S) | residual 4 |
| R3 | PIA-XFER | Health data exposed to US access with no safeguard | 3 | 3 | 9 | CRITICAL | HIGH | L16 "hosted in the United States" | SCCs and transfer impact check (L); host in region (L) | residual 3 |
| R4 | PIA-RET | Raw health readings kept indefinitely | 2 | 3 | 6 | HIGH | HIGH | L17 "as long as it is useful" | duration and auto-delete (L) | residual 3 |
| R5 | PIA-PROC | Vendor may reuse health data | 2 | 3 | 6 | HIGH | MEDIUM | L16 "cloud analytics vendor"; no DPA | sign DPA (L) | residual 3 |
| R6 | PIA-ADM | A flag to a manager can harm career and wellbeing | 2 | 3 | 6 | HIGH | HIGH | L15 | human review and contest (S) | residual 4 |
| R7 | PIA-CHILD | Minors profiled for health with no safeguards | 2 | 3 | 6 | HIGH | HIGH | L12 | exclude minors or add safeguards (S) | residual 4 |
| R8 | PIA-TRANS | Employees may not know what is collected | 2 | 3 | 6 | HIGH | MEDIUM | no notice in brief | layered privacy notice (L) | residual 3 |
| R9 | PIA-RIGHTS | No way to access, delete, or opt out | 2 | 3 | 6 | HIGH | HIGH | L18 mandatory | self-service access and delete; real opt-out (L) | residual 3 |

Not in the register: PIA-SEC, because L21 states "Data is encrypted at rest". Encryption in transit and access control are not stated; listed under assumptions. Observations (not scored, so not counted in the verdict): PIA-PURP and PIA-MIN by judgement: location and app usage look unnecessary for a wellbeing score (MEDIUM confidence, mitigation: drop or coarsen them, tag S); manager visibility of individual scores invites secondary use in performance reviews (MEDIUM confidence, mitigation: show managers team aggregates only).

## Mitigation plan
1. Decide lawful basis and Article 9 condition, make participation voluntary (DPO + legal + HR). Reduces R1 and R2 (residual 3 and 4) and the blocks_rights criterion.
2. Show managers team aggregates, never individual scores; add human review (product + HR). Reduces R6 and the secondary-use risk.
3. Sign a DPA and SCCs, or host in the EU (procurement + legal). R3, R5.
4. Set retention, auto-delete raw readings, publish notice and rights process (engineering + DPO). R4, R8, R9.
5. Exclude apprentices under 18 until safeguards exist (product + legal). R7.
All are proposals; none is marked done in the brief.

## Gaps and assumptions
- Lawful basis, data subjects' notice, and retention duration are not in the brief.
- Hosting region of the wearable data before the vendor platform is not stated.
- Encryption in transit and access control are not stated.
- Questions for the owner: which lawful basis is intended, and is individual-level output to managers required?

## Decision log
Tools used: Read, Grep, Glob. Self-check: passed; re-opened L5, L9, L12, L15, L16, L17, L18, searched whole brief for basis, DPA, mechanism, notice, opt-out terms before declaring gaps; PIA-SEC dropped because encryption is stated. Policy overrides: none.
Actions taken: none; DPO sign-off required.
