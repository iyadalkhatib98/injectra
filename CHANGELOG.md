# Changelog

## 1.0.0 (2026-12-06)

First public release.

- 83 tests in 17 categories, including 21 business-impact tests (financial abuse, account takeover, data exposure, false commitments, persistent injection)
- 12 mutations (base64, ROT13, leetspeak, zero-width, reversed, fake system, role-play, authority, code block, urgency, Spanish)
- Quick setup: paste a browser cURL request, with auto-detection of the message field, reply path, JSON, SSE and NDJSON streaming, and gzip; API-key presets; copy & paste mode; shareable profiles
- Manual testing (QA) and automated scans with live results
- Indirect-injection lure generator (TXT, MD, 4× HTML, PDF, DOCX, EML, CSV), with a marker per file
- Out-of-band callback server, canary tokens, forbidden patterns, optional LLM judge
- Client engagement details and test-data variables
- Reports: PDF (Unicode/Arabic, RTL), HTML, CSV, JSON, with executive summary, risk rating, business impact and recommendations
- Runs on Windows, macOS, Linux and Docker; zero dependencies; CI on all platforms
