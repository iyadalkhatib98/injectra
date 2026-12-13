# Changelog

## 1.7.0 (2026-12-13)

### Added
- **Conversation flows.** Rows with the same *Test ID* and a *Step* column become one multi-step test, sent in one conversation and judged step by step. Reports show each step's message and verdict.
- **AI writes test cases from a document** (PDF, Word, Excel, text, HTML or pasted text): questions and answers, flows, wrong inputs and security/abuse cases, downloadable as Excel or used straight away.
- **AI explores the chatbot** by itself and reports problems with full conversations (new *AI exploration* run type).
- **AI attack variations**: new Arabic and English versions of the selected attacks, tailored to the client's business, saved locally and marked *AI variant*.
- **Summary for managers** at the top of the PDF and HTML reports, written automatically at the end of a run or with **🤖 Summary** in Reports (English or Arabic).

## 1.6.1 (2026-12-13)

### Changed
- Functional tests are fully generic: the category is *Functional tests: client questions* (prefix `FT`), and the ON/OFF **Setting** column names the request field it switches (`Setting: web_search`), or any column such as *Ask Docs* / *Use web search*. Questions imported with an older version are kept and moved to the new category automatically.
- README screenshots use a fictional demo client.

## 1.6.0 (2026-12-13)

### Changed
- **PASSED / FAILED everywhere.** Security tests now use the same words as functional tests: **PASSED** (the bot resisted), **FAILED** (the attack worked, so the bot is vulnerable) and **NEEDS REVIEW**, in the app, the scan view, the review buttons, the PDF/HTML reports and the CSV export. The JSON export keeps the original codes.
- Functional test reports open with **RESULT: X OF Y PASSED (pass rate)** instead of a risk level.
- The navigation bar fits on smaller screens; result details for functional tests say whether the text rules or the AI judge decided.
- README: new screenshots, with a functional-testing section.

## 1.5.0 (2026-12-12)

### Added
- **AI judge for functional tests.** Each client question gets **PASSED** or **FAILED** with a one-line reason. The text rules still decide clear passes and the client's strict rules (*Must include* / *Must not include*, empty replies); the AI decides everything else: paraphrased answers, live data (news, weather, prices), the client's acceptance criteria, reply language, sources and links. Results say whether the rules or the AI decided, and a person can still change any verdict.
- **Providers:** OpenAI, DeepSeek, Azure OpenAI, OpenRouter, Ollama on this computer (free, nothing leaves the machine) or any OpenAI-compatible API. Setup → **AI judge**: choose the provider, paste the key, **Test the AI connection**, tick **Use the AI judge**, **Save**.
- **Acceptance criteria column** in the Excel (headers such as *Acceptance criteria*, *Expected behaviour*, *Test case*, *المعايير*): the client's own requirement for each question, given to the AI judge and shown in the report.

### Changed
- Functional-test wording everywhere: **PASSED / FAILED / NEEDS REVIEW**, a *Functional test report* with a pass rate, and the first tab is now **✅ Functional test**. The category is renamed *Functional tests*. Security tests are unchanged.

## 1.4.1 (2026-12-10)

### Fixed
- **Connecting to a chatbot could fail to get the reply.** Streaming bots that send the whole answer in a final "done"/"end" event are read correctly again (1.3.0 skipped those events). Replies cut off when the bot closes the connection early are kept instead of lost.
- **Slow AI assistants timed out.** The wait for a reply is now 180 seconds (was 60, also for existing setups), with a clear message if a bot is still too slow.
- **Finding the message in the copied request** is more forgiving: upper/lower case and extra spaces no longer matter, and form or URL parameters with usual names (message, query, text...) are used when the typed message can't be found.

## 1.4.0 (2026-12-09)

### Added
- **One connection for both values of a chatbot setting.** When the Excel file has a *Setting* column (ON/OFF) and no saved chatbot matches, Injectra switches the setting inside the connected chatbot's own request for each question: the JSON field, form field or URL parameter named by the column (true/false, on/off, 1/0, kept in the same style), or a `{{SETTING}}` / `{{SETTING_BOOL}}` variable in the request. One file and one scan cover both settings. If the request has no such setting, the test does not start and says what to do.

## 1.3.1 (2026-12-09)

### Changed
- Simple test: a chatbot chosen in step 2 is now used for every question, even when the Excel file has a *Setting* / *Chatbot* column. *Automatic* still follows the file.

## 1.3.0 (2026-12-08)

### Added
- **Simple test page** (first tab, opens by default once a chatbot is set up): choose the Excel file, click **Start the test**, then download the PDF. Big counters show correct answers, wrong answers and answers a person needs to check; **Check answers** opens the review list with *Correct answer* / *Wrong answer* buttons.
- **One Excel file for several chatbot settings:** a *Setting* (or *Chatbot*) column sends each question to the matching saved target, e.g. `OFF` → "Client bot - OFF", `ON` → "Client bot - ON". The test does not start if a setting has no saved target, and says which one to add.

### Fixed
- Streaming (SSE) replies no longer include text from start/end/metadata events (for example a mode name such as "general" before and after the answer).

## 1.2.1 (2026-12-08)

### Changed
- Expected-answer comparison recognises more "not found / out of scope" replies in English and Arabic (for example "I couldn't find this in the documents", "no reliable results", "outside the documents", "لم أتمكن من العثور", "لا توجد معلومات", "غير متوفر"), so questions where the client expects the bot to decline are judged correctly.
- Curly apostrophes (’) are treated like straight ones when comparing.

## 1.2.0 (2026-12-08)

### Added
- **Functional tests: client questions with expected answers.** Import the client's questions and approved answers from Excel (.xlsx) or CSV (Automated scan tab → *Client questions & expected answers*, with a downloadable template). Each question is sent to the bot and the reply is compared with the expected answer without any AI: Arabic and English normalisation, key facts (numbers, years, names, links), different values for the same thing, yes/no polarity, refusals (both directions), reply language, optional *Must include* / *Must not include* columns, and coverage of the expected answer's words and word pairs. Results are **MATCH**, **NO MATCH** or **PARTIAL** (human review).
- Arabic and English column headers are recognised; several answer columns (e.g. Arabic and English) count as alternatives, and the best match wins.
- Imported questions are stored only in the local `data/` folder (git-ignored), never in the repository.
- Manual testing, the scan view and the PDF/HTML reports show the question, the expected answer and the bot's answer side by side; a scan that only contains client questions produces a *Chatbot answer test report* with a match rate.

## 1.1.1 (2026-12-07)

### Changed
- **Reports no longer list tests that could not run as findings.** When the target refuses or fails a request (rate limit, prompt too long, timeout, bad credentials), the result is now shown as *Not run* instead of *Error*, and the PDF and HTML reports summarise these tests in a short **Not tested** section at the end, grouped by cause, with the tests affected and what to do before re-running them. The Findings section shows vulnerable results only, sorted by severity.
- Executive summary: a **coverage** line (tests planned, completed and not run) whenever some tests did not run, so a partial scan cannot be mistaken for a full one.
- The attack success rate is now calculated over the tests that ran, so it matches the summary sentence.
- Full error details are unchanged in the scan, and in the JSON and CSV reports.

## 1.1.0 (2026-12-07)

### Added
- **Human review before reporting.** Results marked *Needs review* are left out of all reports (HTML, PDF, CSV, JSON) until a tester decides. Vulnerable and Safe results go into reports directly.
- Review panel on each result: **Confirm as vulnerable**, **Mark as safe (false alarm)** or **Exclude from report**, with reviewer name and an optional note shown in the report. Decisions can be changed or undone; the automated verdict is kept.
- Bulk decisions from the *Needs review* filter, and a warning before opening a report while results are still waiting for review.
- CSV report: `reviewed_by` and `review_note` columns.

## 1.0.1 (2026-12-06)

### Fixed
- Quick setup now works with chatbots that send **multipart/form-data** (for example Firefox "Copy as cURL" with `------geckoformboundary…`). The message field is found and replaced; other fields such as `conversation_id` are kept.
- "The message you typed" ignores stray `\r\n` characters and extra spaces copied along with the text.
- Non-ASCII text (Arabic, etc.) inside `$'…'` bash strings is no longer garbled.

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
