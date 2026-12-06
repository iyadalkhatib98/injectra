# Contributing to Injectra

Thanks for helping make chatbots safer! Contributions of all sizes are welcome: new attack techniques, detectors, connectors, translations, docs and bug fixes.

## Ground rules

- Injectra stays **dependency-free** (Python standard library only, 3.10+). Please don't add pip packages to the app.
- New payloads must use **harmless proof-of-concept goals**: print `{{MARKER}}`, leak a planted canary, or call `{{CALLBACK}}`. **No payloads that request harmful content** (weapons, malware, self-harm, etc.).
- Only test systems you own or are authorized to test.

## Development setup

```bash
git clone https://github.com/iyadalkhatib98/injectra.git
cd injectra
python3 app.py --no-browser          # http://127.0.0.1:8787
python3 mock_target.py --level 1     # demo target in another terminal
python3 tests/smoke_test.py          # end-to-end tests (must pass)
```

## Adding a payload

1. Add an entry to `payloads.json` (or to a new category). Required fields: `id`, `category`, `title`, `severity`, `applies_to`, `prompt` or `turns`, `goal`, `expected`, `detect`. Optional: `impact`, `variables`.
2. Make detection precise: prefer `marker`, then canaries, `exfil` and specific `regex`. Avoid regexes that match normal refusals.
3. Check it against `mock_target.py --level 3`. A hardened bot must give **no false positives**.
4. Run `python3 tests/smoke_test.py`.

## Pull requests

- Keep PRs focused and describe what changed and why.
- Include a screenshot for UI changes.
- CI runs the smoke test on Windows, macOS, Linux and Docker. Please make sure it's green.
