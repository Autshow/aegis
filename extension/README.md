# Aegis Web Guard (beta)

A browser extension that watches ChatGPT and Claude web chats and logs activity to your Aegis owner panel.

## What it does

- Scans each user message you send and each assistant reply locally in the page.
- Flags prompt-injection phrases, API keys, passwords, SSNs, card numbers (Luhn-checked), emails, and phone numbers.
- Warns you with a confirm dialog before sending a message with high-risk content.
- Sends metadata + text to your Aegis Cloudflare Worker:
  `https://aegis-waitlist.cadence-api.workers.dev/api/events`
- Owner panel: https://aegis-waitlist.cadence-api.workers.dev/admin

## Limits (honest)

- Only works on `chatgpt.com`, `chat.openai.com`, and `claude.ai` in the browser where it is installed.
- It is a logger + warning, not a full traffic blocker: pages can change their DOM, and the warning can be bypassed by choosing "OK" at the confirm prompt.
- Events are stored in your Cloudflare D1 database and visible in the owner panel, not a public feed.

## Install (Firefox)

1. Download `aegis-web-guard.zip` from the landing page or repo `docs/` folder and unzip it.
2. Open `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on…** and pick `manifest.json`.
4. Open ChatGPT or Claude and send a message. It appears in the owner panel under **WEB AI ACTIVITY**.

For a permanent install, Firefox requires the extension to be signed through addons.mozilla.org; Chrome/Edge can load the unpacked folder via `chrome://extensions` → Developer mode → Load unpacked.
