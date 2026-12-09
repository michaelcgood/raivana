# Sample audit report: Northwind Payments (synthetic)

A complete, unedited `raivana report` run on a **fictional** payments company's access policy.
Northwind Payments is not a real organisation.

| File | What it is |
|---|---|
| [northwind-payments-policy.txt](northwind-payments-policy.txt) | Input policy text, with deliberately planted problems |
| [northwind-dictionary.yaml](northwind-dictionary.yaml) | Client vocabulary (the roles and resource types an engagement would agree with the client) |
| [sample-audit-report.html](sample-audit-report.html) | The report |
| [sample-audit-report.pdf](sample-audit-report.pdf) | The same report printed to PDF |
| [sample-audit-report.json](sample-audit-report.json) | The report data |

Planted problems and what Raivana reported:

- A teller rule and a later teller exception: reported as a **conflict**, with a triggering request ($10,001 wire).
- The same auditor permission stated twice in different words: reported as **redundant**.
- "after 10pm during business hours": reported as an **impossible condition**.
- "Anything involving cardholder data needs a second approver...": reported as a **possible requirement
  not translated**.
- "Interns must not touch production databases, full stop." The offline engine read "touch" as a new
  action, so the rule blocks nothing real. Raivana reported it as **low confidence**. This is a genuine
  offline-engine weakness, left in on purpose.
- No default stated: reported as **silent** for some requests.

Regenerate it (from this folder):

```bash
raivana report northwind-payments-policy.txt --dictionary northwind-dictionary.yaml \
  --title "Northwind Payments: Payment Operations Access Policy" \
  --prepared-for "Northwind Payments (synthetic example)" \
  -o sample-audit-report.html --json sample-audit-report.json --pdf sample-audit-report.pdf
```

`tests/test_report.py::test_committed_sample_report_is_reproducible` regenerates the report and
fails if the committed rules, sentences or findings differ from fresh output.
