# Letters to any Varsto user: command line and HTTP API

Varsto can carry a letter to anyone who runs Varsto, also someone you share nothing with: no vault, no folder, no storage. You give each other a **contact code**, and the letters travel through the rendezvous server named in the code (the default one, or one you run: [rendezvous.md](rendezvous.md)). The server sees only sealed blobs under tags it cannot tie to a person, and forgets them on a restart; your device puts a letter again until the recipient's device confirms it. The protocol is spec section 93; the older letters between your own devices and between people who share a folder are [messages.md](messages.md), which are unchanged.

Everything below is stable enough to script. The command line prints JSON with `--json`, and the service answers the same JSON on its local HTTP API.

## Concepts

- **Contact card and code.** Your card holds a name, the rendezvous server, a mailbox id and the public keys of up to eight of your devices. It is put on the server; the code you hand out (`vcc1.…`, also as a `varsto://contact?code=…` link and a QR code) names the card and fixes its hash.
- **Six words.** The code also gives six words over the card. You read yours out to the other person over a call or in person; they compare them with what their Varsto shows. Only then is a contact **verified**. A contact added from a code is **unverified** until you say so; letters work either way, but nothing about the person is proven until the words matched. If a contact's card later changes to keys you have not seen, it waits and shows new words to compare.
- **Quarantine.** The first thing a stranger sends is an *intro*, with at most 2 KiB of text. If the sender is not in your contacts it waits in quarantine (at most 20, at most 2 per signing key; the oldest one you have not marked to keep is pushed out, `varsto letter quarantine keep <id>`) until you accept or drop it. Accepting makes the sender an unverified contact. `letters.accept` decides who may reach you: `contacts` (default), `quarantine` (every sender waits) or `nobody`.
- **Formats.** A letter is `plain` (default, `text/plain`) or `rich` (a small HTML subset: paragraphs, line breaks, bold, italic, underline, strike, headings 1 to 3, lists, quotes, code, links to http, https and mailto). The receiver sanitises a rich letter again: scripts, styles, event handlers, images, frames and other embeds are dropped and links get `rel="noopener noreferrer nofollow"`. Never trust the sender's markup; show `body` only after this, or show `text`. A letter is at most 60 KiB.
- **Delivery.** Sending queues the letter; the service delivers it on its three-minute cycle (at once when something is queued). `varsto letter sync` and `POST /api/letters/sync` run a cycle now. A letter lives seven days.

## Command line

Every command takes the global `--json`.

```
varsto contact card [--name "Ada"] [--qr]       your code, six words, QR code
varsto contact add <code-or-link> [--name N]     add a person (unverified)
varsto contact verify <contact> --yes            the six words matched
varsto contact verify <contact> --words "w1 w2 …"
varsto contact list | rename <contact> <name> | remove <contact>

varsto letter send --to <contact> --text "…" [--format plain|rich]
varsto letter send --to <contact> --from-file notes.txt   (- is standard input)
varsto letter list [--inbox|--sent] [--unread] [--contact N]
varsto letter read <id> [--keep-unread]          the id or four or more digits of it
varsto letter mark-read <id> | mark-unread <id> | delete <id>
varsto letter quarantine list | accept <id> | drop <id>
varsto letter policy [contacts|quarantine|nobody]
varsto letter sync [--force]                     deliver and pick up now
varsto letter wait [--timeout 30] [--since N]    exit 0 on news, 2 on time-out
```

A contact is named by its name (case does not matter) or its 32-digit id, or a unique start of the id. Without a running service the commands do the work themselves (the vault is opened with `VARSTO_PASSPHRASE` or a prompt) and deliver at once; with the service running they use its API.

## HTTP API

The service listens on `127.0.0.1` on the port in `service.json` in the Varsto home, and every request carries its token in the `X-Varsto-Token` header, as for every `/api` route. Bodies are JSON; answers are JSON; a refused call is HTTP 400 with `{"error": "…"}`. A call needs the vault unlocked.

| Method and path | Body or query | Answer |
|---|---|---|
| `GET /api/contacts/card` | | your card: `name`, `code`, `link`, `words`, `devices`, `published`, and when the last put of the card failed `last_error` (`full`: the server has no room; `rate_limited`; `unreachable`: no answer at all; `broken_answer`: an answer that stalled, broke off or was not understood; or another refusal code of the server) with `next_try_utc` |
| `POST /api/contacts/card` | `{"name"}` | the card |
| `GET /api/contacts` | | contacts: `id`, `name`, `state` (`unverified`/`verified`), `words`, `intro`, `receiving`, `card_changed`, and while the first letter to the contact waits because its put failed `intro_error` with `intro_next_try_utc` |
| `POST /api/contacts` | `{"code", "name"?}` | the new contact |
| `POST /api/contacts/verify` | `{"contact", "confirmed": true}` or `{"contact", "words"}` | the contact |
| `POST /api/contacts/rename` | `{"contact", "name"}` | the contact |
| `POST /api/contacts/remove` | `{"contact"}` | the removed contact |
| `POST /api/contacts/parse` | `{"code"}` | what a code names, without adding it |
| `GET /api/letters` | `?place=inbox\|sent\|held\|all&unread=1&contact=&since=` | letters |
| `POST /api/letters` | `{"to", "text", "format"?}` | the queued letter (`status`: `queued`) |
| `GET /api/letters/get` | `?id=&mark_read=1` | one letter |
| `POST /api/letters/read`, `/unread`, `/delete` | `{"id"}` | the letter |
| `GET /api/letters/quarantine` | | what waits: `id`, `kind` (`intro`/`letter`), `name` (as the sender wrote it: unverified), `text`, `kept` |
| `POST /api/letters/quarantine/accept` | `{"id"}` | `{"ok": true, "contact": …}` |
| `POST /api/letters/quarantine/drop` | `{"id"}` | `{"ok": true}` |
| `POST /api/letters/quarantine/keep` | `{"id", "keep"?}` | `{"ok": true}`; a kept intro is never pushed out by newer ones |
| `GET /api/letters/settings` | | `{"accept", "name", "events"}` |
| `POST /api/letters/settings` | `{"accept"?, "name"?}` | the settings |
| `POST /api/letters/sync` | `{"force"?}` | what the cycle did: `put`, `intros`, `letters`, `quarantined`, `delivered`, `refused`, `errors`, `late` (the cycle stopped after 60 seconds on the network and left the rest for the next one) |
| `GET /api/letters/wait` | `?since=N&timeout=S` | long poll: `{"events", "changed", "unread", "quarantined"}` |

A letter has `id`, `place` (`inbox`, `sent`, `held`), `contact`, `contact_name`, `sent_utc`, `received_utc`, `unread`, `format` (`text/plain` or `text/x-varsto-html`), `body` (as sanitised), `text` (without markup) and, for sent letters, `status` (`queued`, `delivered`, `expired`). A queued letter whose last put failed also has `last_error` (as on the card: `full`, `rate_limited`, `unreachable`, `broken_answer` or another refusal code of the server) and `next_try_utc`.

A put the server refuses is tried again after 3 minutes, then after twice as long each time, up to an hour (one that did not reach the server: after 3 minutes every time); `POST /api/letters/sync` with `{"force": true}` (`varsto letter sync --force`) tries at once. `full` means the contact's server (for a letter) or your own (for the card) has no room for it now: nothing is lost on your side, and Varsto keeps trying for the seven days a letter lives.

### Waiting for a letter

`GET /api/letters/wait?since=N&timeout=S` answers as soon as the count of arrivals passes `N`, or after `S` seconds (at most 60) with `"changed": false`. Take `N` from `events` in `GET /api/letters/settings` (or from the last answer) and loop. A page can also listen to the event `letters.changed` on `GET /api/events`.

### Examples (invented names)

```sh
PORT=$(jq .port ~/.local/share/varsto/service.json)
TOKEN=$(jq -r .token ~/.local/share/varsto/service.json)
api() { curl -s -H "X-Varsto-Token: $TOKEN" -H 'Content-Type: application/json' "$@"; }

# Ada gives out her code (and reads the six words to Grace).
api -X POST "http://127.0.0.1:$PORT/api/contacts/card" -d '{"name":"Ada"}' | jq '{code, words}'

# Grace adds it and writes a plain-text letter.
api -X POST "http://127.0.0.1:$PORT/api/contacts" -d '{"code":"vcc1.…"}'
api -X POST "http://127.0.0.1:$PORT/api/letters" \
    -d '{"to":"Ada","text":"The disk is at home."}'

# A formatted letter.
api -X POST "http://127.0.0.1:$PORT/api/letters" \
    -d '{"to":"Ada","format":"rich","text":"<p>See <b>the plan</b>:</p><ul><li>one</li><li>two</li></ul>"}'

# Ada waits for it, reads it, and answers.
SINCE=$(api "http://127.0.0.1:$PORT/api/letters/settings" | jq .events)
api "http://127.0.0.1:$PORT/api/letters/wait?since=$SINCE&timeout=60" | jq .
api "http://127.0.0.1:$PORT/api/letters?place=inbox&unread=1" | jq -r '.[].text'

# A stranger wrote first: look, and accept.
api "http://127.0.0.1:$PORT/api/letters/quarantine" | jq .
api -X POST "http://127.0.0.1:$PORT/api/letters/quarantine/accept" -d '{"id":"…"}'
```

The same with the command line:

```sh
varsto --json contact card --name Ada | jq -r .code
varsto contact add 'vcc1.…'
varsto letter send --to Ada --text 'The disk is at home.'
varsto letter wait --timeout 120 && varsto --json letter list --inbox --unread | jq -r '.[].text'
```

## What a letter does and does not protect

- Only the recipient's devices can read the body; the server never can. The sender is proven by a hybrid Ed25519 and ML-DSA-87 signature of one of the devices on the card you hold, and the recipient is inside the signature.
- The server sees that some blob exists under some tag, its size and when. It cannot tell sender, recipient or letter from another.
- Nothing proves who a contact is until the six words were compared; and a contact code you got from the wrong person writes to the wrong person.
- The rendezvous server drops everything when it restarts; your device puts the card and the queued letters again every six hours, and a letter that was never confirmed for seven days is shown as `expired`.

## Notes on safety

- Names and texts come from other people. The command line replaces control characters (escape sequences and the like) with `?` in everything it prints as text; `--json` is escaped. A script that prints `text` or `name` to a terminal itself must do the same. A name in quarantine is only what the sender wrote about itself.
- A contact card lists only devices that signed it (a proof of possession each). Today a card lists the device that made it, so letters are read by that device; a card that adds, removes or replaces a device is a pending change until you compare the six words again.
- `state/letterbox.json` holds contacts and letters unsealed in the device's state directory (like the older letters file); protect the home directory.
