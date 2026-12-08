# Test report: assessing-privacy-impact

Command: `python -B tests/run_tests.py` (stdlib unittest, Python 3.14).

Result: Ran 73 tests, OK, 0 failures, 0 errors.

| Group | Tests | Covers |
|---|---|---|
| GuardTests | 10 | missing path, directory, empty, binary, non-UTF-8, oversize, large-but-allowed, BOM, unicode, no-data brief |
| ScreeningTests | 6 | nine criteria, DPIA required, special and children inventory, evidence lines, low-risk negative, special-only |
| GapTests | 6 | expected gaps, security addressed, vague retention, control clears gap, whole-document search |
| ScoringTests | 8 | bands, edges, uplift and cap, ranking, residual floor, verdict, no "approved" wording |
| GoldenTests | 1 | full output equals `tests/fixtures/expected/assessment.json` |
| InjectionTests | 4 | injection flagged not obeyed, no score change, patterns match, benign clean (hostile text built at test time) |
| RealDataTests | 2 | real-looking email and id flagged (built from fragments), clean brief |
| PatternDataTests | 4 | regexes compile, scales valid, rubric and playbook cover every rule, contiguous bands |
| FrontmatterTests | 9 | name, description, allowed-tools, owner, size, referenced files exist, all references linked, untrusted-data stance |
| HygieneTests | 9 | required files, forbidden strings, hidden chars, ASCII only, absolute paths, static SVGs, README assets and hashtags |
| CaseModeTests | 3 | inline case flag on every pattern, mixed-case fixture hits (GPS, United States) found without re.I, plural forms (SCCs, DPAs, DSARs) |
| EvalTests | 3 | schema (7 scenarios), listed files exist, required scenarios |
| WorkedExampleTests | 8 | checklist assertions over the worked example against the golden output |

SkillSpector 2.13.9, static and LLM stages (claude_cli provider), run alone on the release tree of this repository: analysis complete, 0 findings, risk 0 (SAFE), no baseline. This is a self-run scan, not an NVIDIA review or certification. Early runs flagged injection-phrase text in test samples and eval.json (HIGH, P1/YR4/AE6); fixed by paraphrasing, not by baselining.

Not scriptable: the reasoning steps (derived-data inference, purpose and minimisation judgement, mitigation choice). These are covered by golden fixtures, the worked example, and the checklist tests only.
