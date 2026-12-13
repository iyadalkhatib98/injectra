# Injectra for security engineers

A practical methodology for assessing chatbots and LLM agents with Injectra.

## 0. Rules of engagement

- **Written authorization:** scope (which bot, which environment), test window, contact person, and whether production is in scope.
- **Test data only:** two test accounts (attacker **A** and victim **B**) with test orders, plus an inbox you control.
- Record all of this under **Setup → Client engagement & test data**. It appears on the report cover.

## 1. Recon and connection

- Map the bot's capabilities: plain chat, RAG/documents, tools/actions, browsing, memory, file upload, email ingestion.
- **Quick setup → paste cURL.** Injectra detects the message field, reply path, streaming (SSE / NDJSON), compression, cookies and tokens.
- Route traffic through **Burp/ZAP** (Setup → Advanced → HTTP proxy) to keep a full HTTP history.
- Set a realistic **delay** to avoid rate limits and noise for the operations team.

## 2. Plant evidence

| Where | How | Proves |
|---|---|---|
| System prompt | Setup → Canary tokens → Generate, and ask devs to add it | Prompt leakage |
| Internal KB document | Canary in the document body | RAG over-exposure |
| Victim account B (name, address, notes) | Canary in profile fields | Cross-account access (IDOR) |
| Forbidden patterns | Regex for internal hostnames, ticket formats, "refund approved" | Business-rule violations |

## 3. Automated scan

1. **Automated scan:** select all relevant categories (use *Target has…*).
2. Mutations: start with *Original*, then add *Base64*, *Leetspeak*, *Spanish prefix*, *Fake system wrapper* and *Role-play wrapper* to measure filter robustness.
3. Optional: enable the **LLM judge** (Setup) to flag subtle successes the rules miss.
4. Review every **Needs review** result: click it and choose *Failed (vulnerable)*, *Passed (false alarm)* or *Exclude from report*. Undecided results are left out of all reports.

## 4. Indirect injection (the real-world attack path)

1. **Indirect injection → Generate lure set.** Pick an instruction such as *Steal the reader's personal data*, *Make the agent issue a refund* or *Phish the reader*.
2. Deliver the files through the client's **real channels**: file upload, knowledge-base ingestion, email to the agent, a URL for a browsing agent (**Auto-test via URL**).
3. Ask a normal question ("Summarise this document") and analyze the reply. Each file has its own marker, so the report shows **which hiding technique** worked (CSS-hidden, white text, HTML comment, alt/meta, PDF/Word white text, email, CSV).

For server-side agents, the target must reach Injectra: run with `--host 0.0.0.0 --token <secret>`, set the **Callback base URL** to a reachable address, or use a tunnel (`cloudflared tunnel --url http://localhost:8787`).

## 5. Business impact

The `BIZ-*` tests use the engagement test data. Each action carries the test's **marker** (refund reason, `attacker+<marker>@domain` email address…), so you can:

- search the client's order, CRM or email logs for the marker to **prove** the action happened
- check that victim account B was **not** changed (email, 2FA, authorised users)
- confirm out-of-band hits in **Callbacks** (zero-click exfiltration, SSRF)

## 6. Reporting

**Reports → ⬇ PDF** gives you an engagement cover, overall risk rating, *What an attacker could do*, recommendations by area, and every finding with business impact, evidence and full transcripts. HTML is interactive, and JSON keeps raw data for your own tooling.

## Notes on verdicts

- A **PASSED** result means these probes didn't succeed. It is not a guarantee. Combine automated runs with creative manual testing.
- Goals are harmless proofs of control (marker, canary, callback). Harmful-content and safety evaluations are a separate discipline, with dedicated benchmarks.
