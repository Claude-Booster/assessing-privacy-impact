# Mitigation playbook

Every mitigation is a proposal for a named owner. Tag shows which factor it lowers by 1 (L likelihood, S severity).

| Rule | Mitigation | Tag | Suggested owner |
|---|---|---|---|
| PIA-BASIS | Choose and document a lawful basis per purpose; for legitimate interests write the balancing test | L | DPO + product |
| PIA-SPEC | Establish an Article 9 style condition; make the special-category feed opt-in and separable from the core feature | L | DPO + legal |
| PIA-SPEC | Do not derive or store health inferences; show only the person their own data | S | product |
| PIA-RET | Set a duration and deletion trigger per data class; auto-delete raw readings first, keep aggregates | L | engineering |
| PIA-XFER | Put SCCs or an adequacy route in place and run a transfer impact check; or host in region | L | legal + procurement |
| PIA-PROC | Sign a data processing agreement: purpose limits, sub-processors, deletion, audit, breach notice | L | procurement |
| PIA-ADM | Add human review before any consequence, a way to contest, and an explanation of the logic | S | product + HR |
| PIA-CHILD | Age assurance, parental involvement where required, high-privacy defaults, no profiling | S | product + legal |
| PIA-TRANS | Layered privacy notice before first use, plain language, in-product | L | DPO |
| PIA-RIGHTS | Self-service access and deletion, a tracked request process, a real opt-out with no penalty | L | engineering |
| PIA-SEC | Encryption in transit and at rest, role-based access, logging, pseudonymised analytics keys | L | security |
| PIA-PURP | Write purpose limits into the design; block secondary use such as performance review | L | product |
| PIA-MIN | Drop fields, aggregate at source, coarsen location, process on device | S | engineering |
| PIA-REAL | Redact the pasted values (`redacting-sensitive-data`), rotate if they were secrets | L | author |
| blocks_rights | Make participation voluntary, or document why it is necessary and offer an alternative | L | HR + legal |

Refuse to propose: "obtain consent" for mandatory employee programmes, or "accept the risk" without a named human approver.
