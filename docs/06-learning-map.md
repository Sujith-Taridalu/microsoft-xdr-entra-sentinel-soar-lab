# Learning map: what and why

Study in the same order as the project so each topic answers a real design
question.

| Topic | Why it matters here | Practical question |
|---|---|---|
| Entra users, roles, MFA, security defaults | Establish identity controls and a safe lab boundary | Which action created this audit event, and who initiated it? |
| Sign-in and audit-log schemas | Detection quality depends on correct fields and result codes | Is this a bad-password cluster, an expected typo, or another failure type? |
| KQL (`where`, `extend`, `summarize`, `join`, `project`) | Turns telemetry into testable detections and timelines | Which fields are stable enough for a rule? |
| Defender for Endpoint/XDR | Adds EDR telemetry, device timeline, and response | What endpoint evidence supports isolation? |
| Sentinel analytics and incidents | Groups signals into analyst work | Why did these alerts become one incident? |
| Automation rules vs Logic Apps | Separates incident routing from multi-step orchestration | What can be automated safely without changing asset state? |
| Managed identity, RBAC, connectors | SOAR is only safe when permissions are constrained | What is the minimum permission needed for this action? |
| Evidence and metrics | Makes portfolio claims reproducible | What raw timestamps and counts support the bullet? |

Recommended official learning:

- [SC-200 study guide](https://learn.microsoft.com/en-us/credentials/certifications/resources/study-guides/sc-200)
- [Investigate Microsoft Entra sign-in logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins)
- [Advanced hunting overview](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- [Sentinel automation rules and playbooks module](https://learn.microsoft.com/en-us/training/modules/implement-automation-rules-playbooks-sentinel/)
- [Sentinel Logic Apps playbooks](https://learn.microsoft.com/en-us/azure/sentinel/automation/logic-apps-playbooks)

