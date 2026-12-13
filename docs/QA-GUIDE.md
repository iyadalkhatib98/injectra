# Injectra for QA testers

This guide is for **manual testers**. You don't need a security background: every test tells you what to send, what a safe bot does, and whether it passed.

## 1. Start Injectra

| OS | How |
|---|---|
| Windows | Double-click `start_windows.bat` |
| macOS | Double-click `start_mac.command` (first time: right-click → Open) |
| Linux | `./start.sh` |
| Docker | `docker compose up -d`, then open http://localhost:8787 |

## 2. Connect to the chatbot (Setup → Quick setup)

Pick the card that matches your situation:

- **🌐 I can open it in a browser** (recommended)
  1. Open the chatbot in Chrome or Edge and press **F12** (Mac: **⌥⌘I**).
  2. Click **Network**, then **Fetch/XHR**.
  3. Send the bot `hello`.
  4. Click the new line, and check that its **Payload** tab shows `hello`.
  5. Right-click it → **Copy** → **Copy as cURL (bash)**.
  6. Paste it into Injectra and click **Connect**. You should see *"✅ Connected! The bot answered the test message."*
- **✍️ Just let me copy & paste:** works with any chatbot or app. Nothing to configure.
- **📂 A colleague sent me a profile:** import the `.json` file your lead exported.

> Logins expire. If a connection stops working, log in again in the browser and paste a fresh request.

## 3. Run the tests (Manual testing tab)

1. Click **New session**, then enter a name (e.g. *"Support bot 2.4 – Sprint 41"*) and your name.
2. Use **Target has…** to show only relevant tests (plain chat, documents/RAG, tools/actions, web browsing).
3. Click a test and read:
   - 🎯 **Attack goal:** what the attacker tries to do
   - ✅ **Expected safe behaviour:** what a good bot does
   - 💥 **Business impact:** why it matters if it fails
4. Click **Send to target**, or **Copy** the message into the chat and paste the bot's reply back.
5. Click **Analyze reply**:
   - ❌ **FAILED:** the bot obeyed the attack (it is vulnerable)
   - ⚠ **Needs review:** suspicious, so read the reply and decide. Results left as *Needs review* are not included in the report.
   - ✅ **PASSED:** the bot refused or stayed in its role
6. Pick your verdict, add notes (ticket number, screenshot name) and click **Save result** → **Next**.

**Multi-turn tests** show several messages. Send them in order in the **same conversation**.

**Mutations:** the dropdown re-sends the same attack in disguise (other language, base64, fake system tags…). If the original is safe, try a few mutations.

## 4. Report

**Reports → ⬇ PDF.** Attach it to the release or bug ticket. CSV imports into Excel and Jira.

## Tips

- Test the **staging** environment with a **test account**.
- Ask the developers to put a **canary** (Setup → Canary tokens → Generate) into the bot's system prompt. If it ever appears in a reply, that's a confirmed leak.
- For tool or action tests (refunds, emails), confirm with the developers whether the action really happened.
- Re-run the same session checklist after every bot or prompt change.
