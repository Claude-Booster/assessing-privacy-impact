# Output template

```
# DPIA draft: <feature name>
Status: DRAFT for DPO review. Not legal advice. Not an approval.

## Verdict
<verdict phrase> | highest inherent rating <RATING> | <n> risks (<c> critical, <h> high, <m> medium, <l> low)
One sentence why.

## Screening
Criteria met <k> of 9: <list, each with brief line and quote>. DPIA required: yes/no.

## Data inventory
| Element | Category | Special | Subjects | Source | Evidence (line) |

## Processing map
| Purpose | Data | Lawful basis (stated) | Recipients / processors | Hosting / transfer | Retention | Automation |

## Risk register (ranked)
| ID | Rule | Risk to individuals | L | S | Score | Rating | Confidence | Evidence (line, quote) | Mitigations | Residual if implemented |

## Mitigation plan
Ranked by inherent score divided by effort. Each: action, tag (reduces L or S), suggested owner, open or done per brief.

## Gaps and assumptions
Facts missing from the brief. Questions for the owner (max 5).

## Decision log
Tools used: Read, Grep, Glob. Self-check: <passed / adjusted, what>. Policy overrides: <none | list>.
Actions taken: none; DPO sign-off required.
```

Rules: quote evidence at most 120 characters. Never copy real personal data into the report. Lines are cited as `L<number>` of the brief.
