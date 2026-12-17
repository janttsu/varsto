# Plan: giving a storage to another device of the vault

Status: **built as described in the decisions below** (phases 0 to 2; phase 3 only where noted). The owner has decided the open questions of section 17; the decisions override the text of the sections that follow wherever they differ, and section 17 now records what was decided. Statements about the code were read from the tree at the time of writing and carry a file reference; statements marked **unsure** were not verified.

## 0. Decisions of the owner (2026-12-03)

These replace the recommendations in sections 5, 7, 16 and 17.

1. **Both directions ship in the first version.** The device that has the storage (the *source*) can start the share with an **invite** (`varsto storage share <name> --to <device>`, "Send to another device..."). The invite carries nothing secret. When the other device accepts it (`varsto storage accept`, "Accept") the accepting device makes an ordinary request, and the flow is the same request and approval as when the target starts (`varsto storage request`, "Get from another device..."). So there is exactly one approval and one place where credentials are sealed. The invite lives in the same `storage-request` record as requests (section 6.1 `invites`); it is part of phase 1, not phase 3.
2. **Approval is typing the six words.** The person at the source reads the six words on the other device's screen and types them (a dialog in the interface, "Type the six words the asking device shows" at `varsto storage approve <id>`, or `--words`). No passphrase. The source never shows or serves the expected words, so a page or script cannot echo them: the engine compares the typed words (`pair::v3::words_match`) with the words it derives from the request as it is at that moment, so a wrong word or a request that changed since is refused. There is no `--yes`. This is the rule of pairing (`/api/pair/answer`).
3. **A request lives 30 minutes by default and at most 24 hours** (`--valid 2h`).
4. **No automatic distribution** of credentials to all devices (option B0 stays rejected). Every share is an explicit human approval at the source.
5. **S3 storages only.** Never a directory, a pool, a transferrer, a replica or a member device; `allow_insecure_http` is not inherited; a loopback endpoint is not sent. rclone (open question 7) is left out.
6. **Organizations** follow the plan: `members_may_add_storages` is reused (no new flag), an administrator's grant counts as the administrator's decision, a member may give only to devices of the same person, and a recipient must be in the roster. The `storage_sent` log event is not built (phase 3).
7. **Declining is silent** (open question 8): nothing is published, the request runs out on the other device.
8. **A secret that exists only in `VARSTO_S3_SECRET_<NAME>` on the source is sent**, as pairing does (open question 6).
9. **The removal warning (phase 0)**: every remaining device marks its S3 storages when it first sees a removal; directories, pools and rclone remotes are not marked (open question 9, first two parts). A narrower mark is not built.
10. **Refresh** (a request for the current secret of a storage already set up, after a rotation) is built because it is a few lines on top: `varsto storage request <name> --refresh`; the credential warning of the storage is cleared when the secret differs and the sender has no warning of its own. There is no button for it in the interface yet.

Where the built code differs from the text below:

- Kinds 31 (`storage-request`) and 32 (`storage-grant`) are as in section 6; `Request` carries one more field, `invite` (the invite it answers).
- A grant for a storage that cannot be reached from the target at that moment is kept, and applied at a later sync while the request lasts, instead of adding a "waiting to be checked" storage (section 6.5 step 6). The target never adds a storage whose bucket it has not read: `vault/meta.json` must be this vault and `vault/storage-id.json` must be the requested identity.
- The local API is under `/api/storage/share/...` (see the spec section), not `/api/storage/request...`; a request answer carries the words the page showed, not typed words.
- Notifications: the service's `Requests` notification category and the `storage.request`, `storage.granted`, `storage.request.ended` and `storage.sent` events. No new native Android code: the Android app shows the same page and the service's notifications.
- Not built: the organization log event, the lab scenario, the website pages, `varsto storage requests --all` reasons for hidden requests beyond `can_send` and its reason.


Examples use invented names: the devices `home-server`, `laptop` and `phone`, the storage `box`, the bucket `example-bucket`.

## 1. The problem

A person adds an S3 bucket on `home-server`. The `phone` learns the storage's name and identity from the `storage-names` record (spec section 20, "The storages of the vault, on every device") and lists it as "not set up here", with an "Add credentials…" button that only fills the name into the Add storage form (`crates/varsto-cli/ui/app.js`, `loadKnownStorages`). The endpoint, region, bucket, prefix, access key id and the 40-character secret key must then be typed on the phone. That is slow, error-prone and the reason people skip the second storage on a phone.

Wanted: a safe way to say "this device should have that storage too", without typing a secret and without showing it on any screen.

## 2. What the code does today

These facts shape the design.

1. **Credentials already travel between devices, once.** Pairing and an organization's approval send every S3 secret of the offering device to the new device: `pair::Bundle.storages: Vec<BundleStorage { spec: StorageSpec, secret: Option<String> }>` (`crates/varsto-core/src/pair.rs`), filled by `Engine::pairing_bundle` (the secret from `secrets.enc`, else from `VARSTO_S3_SECRET_<NAME>`; disk pools are skipped), sent only after the person approved the joiner's six-word fingerprint. "Credentials are per device and never shared" is therefore true only for storages added *after* a device joined. The gap is narrow: there is no way to repeat for one storage what pairing did for all of them.
2. **Where secrets rest.** `secrets.enc` in the device directory: a map from secret reference to secret, XChaCha20-Poly1305 under `derive(master, "storage-secrets")` with the vault and device ids as associated data (`vault.rs`, `SecretStore`). `config.json` holds the rest of a `StorageSpec` in clear, the access key id included. Nothing uses an OS keystore for them.
3. **Storage kinds.** `StorageSpec` has four variants (`storage.rs`): `LocalDir` (with `carrier` for a transferrer), `S3`, `Rclone` and `Pool`. Only S3 has a secret that Varsto holds. An rclone storage is a pointer `remote:path` into the user's own rclone configuration, which Varsto never reads. A phone may add only S3 and rclone storages (`storage_kind_allowed` in `desktop.rs`).
4. **A sealed device-to-device record exists.** Letters (record kind 29, `messages.rs`, `engine/messages.rs`, `docs/messages.md`): `vault/letters/<recipient>/<sender>/<seq>`, the body sealed to the recipient's K8 through the record envelope's `kem:<recipient>` key id (hybrid X25519 + ML-KEM-1024, then XChaCha20-Poly1305), signed by the sender's K6 (Ed25519 + ML-DSA-87), read at every sync from the metadata storages the two devices share. Remote-run imports (kind 30, section 86) show the other pattern: a newest-wins record per device that lists open requests under the registry key.
5. **The six-word fingerprint** (`fingerprint.rs`: 66 bits of a BLAKE3 `derive_key` output as six BIP-39 words) is what a person compares in pairing, sharing and organization approval. No shorter code and no "type your passphrase again" step exists anywhere.
6. **After a removal** only the device that removed another marks storages for credential replacement, and it marks all of its own (`Engine::note_credential_rotation`, called from `revoke_device`); the mark is cleared with `varsto storage mark-rotated <name>`. `varsto status` and `varsto device list` print the warning. The interface neither shows nor clears it: there is no API route for it.
7. **Draft-only keys.** `docs/spec/key-hierarchy.md` describes K20 (credentials synced to every device under `KDF(K3, "storage-credentials")`) and says Strongroom storage credentials are wrapped under K12. Neither exists in the code: no credential is synced, and a Strongroom wraps only its folder key.
8. **Section 51 of the spec is stale in one point:** it lists `varsto://share/token?t=…`, but `qr.rs` accepts only `share/request` and `pair` links since format 3 (a share needs no token any more). No link kind carries a secret today.

## 3. Goals and non-goals

Goals:

- One storage reaches one chosen device with a few taps and no secret typed or displayed.
- A person confirms on **both** devices; nothing is released before the confirmation.
- Works when the two devices are not online at the same time, and without any new server.
- Only the chosen device can open what is sent: not the storage that carries it, not another device of the vault, not a holder of the vault key, not someone who later steals that device's long-term key.
- An organization's roster and policy decide who may send and receive.
- No secret in a log, a support bundle, a notification, an API answer or a state file in clear.

Non-goals:

- Rotating credentials at the provider. Varsto still cannot do that.
- Giving a storage to another person (a member of a shared folder) or to a replica.
- Moving rclone credentials. Varsto does not hold them.
- Syncing every credential to every device automatically (see option B0).

## 4. Options

| | Option | For | Against |
|---|---|---|---|
| A | **QR or `varsto://` link** shown on the source and scanned by the target, carrying the credentials sealed to the target's public key | Works with no common storage and no network; familiar from pairing | A sealed payload is about 1,120 bytes of KEM ciphertext plus the specification: a version-27 to 29 code or 4 to 5 animated parts, which a laptop camera reads poorly from a phone and a headless `home-server` cannot show at all except as terminal blocks. The devices must be side by side. Sealing to the long-term K8 of a device picked by name skips the human check (section 5), and a link in text form is a token that ends up in clipboards and chats. |
| B | **Through the vault**: a signed request from the target, a person's approval on the source, a sealed grant back, as records on a storage both already use | Reuses the record envelope, K8 directory, trust rules, organization checks and sync of today; asynchronous; nothing to scan; works for a headless source through the command line; no textual token exists at any point | Needs one metadata storage both devices reach (true for every device that joined through a storage); latency is two syncs; two new record kinds |
| B0 | **Sync all credentials to all devices** (the K20 draft: sealed under a key derived from K3) | Zero taps | Every holder of the vault key gets every credential, including a device enrolled from a leaked recovery kit and any device until the moment it is removed; a phone gets delete rights on archive buckets it never needed; an organization could not restrict it. Rejected. |
| C | **Scoped or temporary credentials from the provider** (STS session tokens, presigned URLs, per-device keys made through the provider's API) | The right answer to revocation: each device has its own key | The S3 client is hand-written SigV4 with no session-token header (`s3.rs`); STS and key-management APIs differ per provider, and several S3-compatible services offer none (**unsure** how many of the providers Varsto documents do; not surveyed); temporary credentials expire, which a permanent sync storage cannot live with; a presigned URL authorizes one fixed request, so it cannot stand in for a credential that lists, reads and writes arbitrary objects. Large, provider-specific, and it does not remove the need to carry *some* credential to the phone. Not now; see section 10, item 3, for the part worth keeping. |
| D | **Only improve typing**: import the fields from a file or the clipboard, paste a provider's key file | Small | The secret still has to reach the phone by some side channel the person invents (a chat, a note), which is worse than anything above. Useful only as a detail of the Add storage form. |

## 5. Recommendation

**Option B, started by either device, with the six-word comparison before anything secret is sealed.** (The text below describes the request started by the target; the source-started invite of decision 1 ends in the same request.) Option A is kept as a possible later transport for the same request and grant (phase 4), option C as documentation advice, option D not pursued.

Reasons:

1. **The human check has to come before the seal.** In a vault without an organization any holder of the vault key can enrol a device and call it `phone`. If the source sealed to the long-term key of a device chosen by name and the code were compared afterwards, the wrong device could already open the record. So the target first publishes a request with a fresh key, both screens show six words derived from that request, and the source seals only after its person confirmed them. This is the order pairing uses (`Approve`), and it is the reason the flow is a request and not a push.
2. **Same trust basis as pairing, not a new one.** The payload is the `BundleStorage` pairing already sends, to a device the vault already trusts, after the same six-word check. No new class of secret leaves a device.
3. **Everything it needs exists**: signed records with `kem:` bodies, the device directory with every K8, record acceptance with revocation and roster checks, the Requests notification category, the watcher pattern used for folder requests.
4. **It works for the motivating case.** `home-server` has no screen: its person approves from a terminal (`varsto storage requests`), or from the server's interface opened elsewhere. A QR code would need the server to display something.
5. **No token.** Nothing in this flow can be copied into a chat or a shell history.
6. **A stolen unlocked phone gains nothing new**: it can ask, but a person at another device must see the phone's six words and approve.

What the six words protect, and what they do not: they bind the approval on the source to the one-time key the target is showing at that moment, so a request from another device (rogue, or merely another device with a similar name) is not answered by mistake. They are not a secret, and they do not protect against a person who approves without looking, or against malware on either device.

## 6. Protocol and data format

Two new record kinds in the format-3 envelope (`record::SignedRecord`, spec 77.5). The numbers are the next free ones when the work starts (30 is the highest on main at the time of writing; check open branches before taking 31 and 32).

### 6.1 `storage-request` (from the device that wants a storage)

- Name: `vault/storage-requests/<device>/<seq 16 digits>-<part 4 digits>.rec`, vault-wide scope, key id `registry@<e>` (newest vault epoch), one part, **newest seq of a device wins**, not announced in the ledger. Pattern of kind 30.
- Writers: full devices of the vault only. Not members of shared folders, not replicas (authorization matrix 77.11: add the kind to the two full-device vault rows only).
- Body (postcard): `{ device, seq, updated_utc, requests: [Request], invites: [Invite] }`, at most 8 requests and 16 invites; a reader refuses a body that decompresses to more than 64 KiB.

```text
Request {
  id: [16]               random
  storage_identity       the value of vault/storage-id.json of the wanted storage, as published in storage-names
  name                   the name the requester knows the storage by (display only)
  from: Id16             the device asked; exactly one, never "anyone"
  eph_kem_pub: [1600]    one-time X25519 + ML-KEM-1024 encapsulation key, made for this request
  created_utc, expires_utc
  refresh: bool          the requester has the storage and wants its current secret (after a rotation)
}
Invite {                 phase 3: "home-server offers box to phone"; carries nothing secret
  id: [16], storage_identity, name, kind (s3 | rclone), to: Id16, created_utc, expires_utc
}
```

- The one-time private key stays on the requester in `state/storage-requests.enc` (XChaCha20-Poly1305 under `derive(master, "storage-requests")`, associated data vault and device, mode 0600), with the request's id, storage, asked device and expiry. It is erased when the grant is used, the request is cancelled or it expires.
- Cancelling or finishing a request is publishing the record again without it.
- Expiry: default 30 minutes, at most 24 hours (`--valid`). Open question 3.

### 6.2 The six words

`fingerprint::words(derive_key("varsto storage-request fingerprint v1", len-prefixed [vault id, requester device id, request id, eph_kem_pub, storage_identity, from]))`: six BIP-39 words, 66 bits, the function every other comparison uses. Both devices compute them from the public request. Six digits were considered and rejected: the request is readable by every holder of the vault key, so a rogue device could search for a one-time key whose 20-bit code equals the phone's in a second and present a look-alike request; 66 bits puts that out of reach. The context string lives outside `e2ee-sync-format/0`, like the other fingerprint contexts.

### 6.3 `storage-grant` (the answer)

- Name: `vault/storage-grants/<recipient>/<sender>/<seq 16 digits>-0000.rec`, vault-wide scope, key id `kem:<recipient>`, always one part, **each seq is one grant**, a seq is never reused, not announced. Pattern of kind 29.
- Two layers of sealing:
  1. The record body is sealed by the envelope to the recipient's long-term K8 from its accepted device record, and signed by the sender's K6. This binds the grant to the device identity the vault knows.
  2. Inside, the payload is sealed to the request's one-time key: `kem_ct = encapsulate(eph_kem_pub)`, key from the existing combiner (`derive_key("e2ee-sync-format/0/hybrid-kem/x25519+ml-kem-1024", …)`), XChaCha20-Poly1305 with associated data `aad("storage-grant", [algorithm byte, vault id, request id, sender, recipient, storage_identity, BLAKE3(eph_kem_pub), expires_utc])`. This gives one-time use and forward secrecy: after the requester erased the one-time key, a copy of the record and a later theft of K8 open nothing.
- Body: `{ request: [16], sender, recipient, kem_ct: [1120], sealed: bytes, sent_utc }`. Sealed payload (postcard): `{ storage: BundleStorage { spec, secret }, storage_identity, secret_changed_utc, rotation_pending }` (`rotation_pending`: the sender still has the storage marked for credential replacement). Limits: the payload at most 16 KiB, the object read up to 128 KiB.
- `spec` is the sender's `StorageSpec` with `secret_ref` emptied and `allow_insecure_http` cleared (section 8).
- The sender keeps **no copy** of the payload. It keeps `state/storage-grants.json` (request id, recipient, storage name, time; nothing secret) so it never answers an id twice and can show "sent to phone".

### 6.4 What the source checks before it shows a request

The record is accepted by the ordinary rule (signer is a trusted full device: known, not revoked, in the roster and allowed by the platform policy when the vault has an organization); `from` is this device; the request is not expired (5 minutes of clock tolerance) and its id was not answered before; this device has a storage with that identity, of a sendable kind (section 8), and can resolve its secret; the organization allows it (section 9). Requests that fail are not shown; `varsto storage requests --all` lists them with the reason.

### 6.5 What the target checks before it adds the storage

In this order, stopping at the first failure:

1. The grant record is accepted by the ordinary rule; `sender` is the writer, `recipient` is this device.
2. `request` names an open request of this device that is not expired and not used, and the writer is the device that request asked.
3. The one-time key opens the payload (the associated data repeats the request's fields, so a payload moved to another request does not open).
4. The secret is registered with the log scrubber (`logging::register_secret`) before anything else touches the payload.
5. `storage_identity` in the payload is the one requested; the kind is allowed on this platform.
6. The storage is opened with the received specification and secret: `vault/meta.json` must be this vault and `vault/storage-id.json` must be the requested identity. When the storage does not answer (no network), the specification and secret are kept and the check runs at the next sync, as `join_deferred` does for pairing; until then the storage shows as "waiting to be checked" and takes no writes.
7. The storage is added through `add_storage_with_secret` with its checks (organization policy, the same-storage check of section 20), not through `add_storage_internal`. For `refresh` only the secret is replaced.
8. The one-time key is erased, the request is marked used and leaves the published record, and the grant object is deleted from every storage that lists it. The existing publication of storage names then tells the source that the phone has the storage.

Replay: a grant shown again finds its request used and is deleted unread; a rolled-back request record shows the source an id it already answered, or an expired one; an old secret cannot overwrite a newer one because a grant only answers an open request.

Older versions do not know the kinds: they leave the objects in place and ignore them (as for kinds 29 and 30). A request to such a device stays unanswered and the interface says "update Varsto on home-server".

## 7. User flows

### 7.1 Command line

On the device that wants the storage:

```text
$ varsto storage request box --from home-server
Asked home-server for the credentials of box (valid 30 minutes).
Approve it on home-server, where its person must type these six words (shown only here):
  maple orbit cedar tunnel velvet harbor
```

`varsto storage request` without arguments lists open requests; `--cancel <storage|id>` withdraws one; `--valid 2h` sets the lifetime; `--wait` blocks until the storage was added or the request ended (exit code 1).

On the source:

```text
$ varsto storage requests
phone asks for the credentials of box (S3, bucket example-bucket)   17 minutes left
  words: maple orbit cedar tunnel velvet harbor
$ varsto storage send box --to phone
phone asks for the credentials of box. Its screen must show:
  maple orbit cedar tunnel velvet harbor
phone will be able to read, write and delete on box until you replace the credentials at the provider.
Send? [y/N]
```

The approval asks you to type the six words the other device shows, or takes `--words` (decision 2); there is no `--yes`, and `varsto storage requests` does not print the expected words of an incoming request. `varsto storage approve <id>` with no open request writes an invite (phase 3) and says what to do on the phone. `varsto storage deny <id|device>` removes a request from the list.

Local API: `GET /api/storage/requests` (incoming without words, own with their words, never a secret), `POST /api/storage/request {storage, from, valid_minutes}`, `POST /api/storage/request/cancel {id}`, `POST /api/storage/share/answer {id, approve, words}` (`words` typed by the person; required when approving; the incoming list carries none). Events: `storage.request` on the source (id, device, storage, can_send, expiry; never the words), `storage.granted` and `storage.request.ended` on the target. Notification category: Requests. None of these routes is offered to MCP keys or tools, should the MCP server be part of the program at that time (the spec index says it was removed; restoring it is under discussion).

### 7.2 Desktop interface

Target, Storages page: the row of a storage that is "not set up here" gets a first button **Get from another device…** next to "Add credentials…". The dialog lists the devices that have the storage (from `GET /api/storage/known`; one is preselected when there is only one), then shows the waiting state: the storage and device names, the six words in large type, "Open Varsto on home-server and approve the request there: the person there must type these six words.", the time left and Cancel request. The row shows a "waiting for home-server" pill while a request is open. When the grant arrives the dialog closes with "box was added from home-server." and the row becomes an ordinary storage.

Source: a notification and a card at the top of the Storages page, "phone asks for the credentials of box", with the sentence "Approve only if you can read six words on the screen of phone right now; you will type them.", the warning of section 10, and the buttons **Type the words and send…** (a dialog with one field, "Six words on the asking device") and **Do not send**. The card shows no words. Every configured S3 storage row also gets **Send to another device…** (phase 3), which picks a device and writes an invite.

### 7.3 Android

The Android app is the same page in a WebView over the same service (the app ships the command-line binary; `varsto-ffi` is used by iOS only), so the flow is the page's:

1. Storages (under More on a phone): the card for `box` reads "box · not set up here · On home-server", with a full-width button "Get from another device…" above "Add credentials…".
2. Tapping it opens a sheet: "Ask home-server for box?", one line of explanation, Ask.
3. The waiting screen fills the view: the storage name, "Waiting for approval", the six words in two rows of three, large enough to read from arm's length, the instruction sentence, the time left, Cancel request. Keeping the screen on while it is open would help; nothing in the page or the bridge does that today (**unsure** whether the WebView grants the Screen Wake Lock API; otherwise one bridge method).
4. On approval: a check mark, "box was added from home-server.", Done. If the app was in the background, a system notification ("box was added from home-server", and on a source phone "laptop asks for the credentials of box"); it never contains the words or any field of the storage. **Unsure:** the Android service today keeps one persistent notification whose text it changes (`VarstoService.kt`); whether the service's `notification` events reach Android as separate notifications was not verified, so this may need a small native addition.
5. When the phone is the source, the approval card is the same as on desktop, stacked: sentence, warning, two buttons, with "Do not send" as the default.

Native work is at most the notification and the screen-on point above, with their strings in all six `res/values*/strings.xml`. No camera, no new permission.

### 7.4 Strings

Interface languages are English (source), Finnish, Swedish, Danish, German, Spanish and Russian (`crates/varsto-cli/ui/i18n/*.json`; the gate test `interface_translations_cover_the_page` requires all five dictionaries, and messages built from parts need a pattern and an entry in `COMPOSED`). French exists only on the website: the French column below is for the user guide page there, not for the app. Translations are drafts for review by a speaker.

| English | Finnish | Swedish | German | French | Spanish | Russian |
|---|---|---|---|---|---|---|
| Get from another device… | Hae toiselta laitteelta… | Hämta från en annan enhet… | Von einem anderen Gerät holen… | Obtenir depuis un autre appareil… | Obtener de otro dispositivo… | Получить с другого устройства… |
| Ask {device} for {storage}? | Pyydetäänkö {storage} laitteelta {device}? | Be {device} om {storage}? | {device} um {storage} bitten? | Demander {storage} à {device} ? | ¿Pedir {storage} a {device}? | Запросить {storage} у {device}? |
| Waiting for approval | Odotetaan hyväksyntää | Väntar på godkännande | Warten auf Bestätigung | En attente d'approbation | Esperando la aprobación | Ожидание подтверждения |
| Open Varsto on {device} and approve the request there: the person there must type these six words. | Avaa Varsto laitteella {device} ja hyväksy pyyntö siellä: siellä oleva henkilö kirjoittaa nämä kuusi sanaa. | Öppna Varsto på {device} och godkänn begäran där: personen där skriver in de här sex orden. | Öffne Varsto auf {device} und bestätige die Anfrage dort: die Person dort muss diese sechs Wörter eintippen. | Ouvrez Varsto sur {device} et approuvez-y la demande : la personne sur place doit saisir ces six mots. | Abre Varsto en {device} y aprueba allí la solicitud: la persona de allí debe escribir estas seis palabras. | Откройте Varsto на {device} и подтвердите запрос там: человек там должен ввести эти шесть слов. |
| Cancel request | Peru pyyntö | Avbryt begäran | Anfrage abbrechen | Annuler la demande | Cancelar la solicitud | Отменить запрос |
| {device} asks for the credentials of {storage} | {device} pyytää tallennuspaikan {storage} tunnuksia | {device} ber om inloggningsuppgifterna för {storage} | {device} bittet um die Zugangsdaten für {storage} | {device} demande les identifiants de {storage} | {device} pide las credenciales de {storage} | {device} запрашивает учётные данные {storage} |
| Approve only if the same six words are on the screen of {device} right now. | Hyväksy vain, jos samat kuusi sanaa näkyvät juuri nyt laitteen {device} näytöllä. | Godkänn bara om samma sex ord visas på skärmen på {device} just nu. | Bestätige nur, wenn genau diese sechs Wörter jetzt auf dem Bildschirm von {device} stehen. | N'approuvez que si les six mêmes mots sont affichés en ce moment sur l'écran de {device}. | Aprueba solo si las mismas seis palabras están ahora en la pantalla de {device}. | Подтверждайте, только если те же шесть слов сейчас показаны на экране {device}. |
| {device} will be able to read, write and delete on {storage} until you replace the credentials at the storage provider. | {device} voi lukea, kirjoittaa ja poistaa tallennuspaikassa {storage}, kunnes vaihdat tunnukset palveluntarjoajalla. | {device} kan läsa, skriva och radera på {storage} tills du byter inloggningsuppgifterna hos lagringsleverantören. | {device} kann auf {storage} lesen, schreiben und löschen, bis du die Zugangsdaten beim Speicheranbieter ersetzt. | {device} pourra lire, écrire et supprimer sur {storage} jusqu'à ce que vous remplaciez les identifiants chez le fournisseur de stockage. | {device} podrá leer, escribir y borrar en {storage} hasta que cambies las credenciales en el proveedor de almacenamiento. | {device} сможет читать, записывать и удалять в {storage}, пока вы не замените учётные данные у провайдера хранилища. |
| The words match: send | Sanat täsmäävät: lähetä | Orden stämmer: skicka | Die Wörter stimmen: senden | Les mots correspondent : envoyer | Las palabras coinciden: enviar | Слова совпадают: отправить |
| Do not send | Älä lähetä | Skicka inte | Nicht senden | Ne pas envoyer | No enviar | Не отправлять |
| {storage} was added from {device}. | {storage} lisättiin laitteelta {device}. | {storage} lades till från {device}. | {storage} wurde von {device} hinzugefügt. | {storage} a été ajouté depuis {device}. | {storage} se añadió desde {device}. | {storage} добавлено с {device}. |
| The request ran out. Ask again. | Pyyntö vanheni. Pyydä uudelleen. | Begäran gick ut. Fråga igen. | Die Anfrage ist abgelaufen. Frage erneut an. | La demande a expiré. Redemandez. | La solicitud ha caducado. Pide de nuevo. | Срок запроса истёк. Запросите снова. |
| {device} did not send the credentials. | {device} ei lähettänyt tunnuksia. | {device} skickade inte inloggningsuppgifterna. | {device} hat die Zugangsdaten nicht gesendet. | {device} n'a pas envoyé les identifiants. | {device} no envió las credenciales. | {device} не отправило учётные данные. |
| This storage cannot be sent: {reason} | Tätä tallennuspaikkaa ei voi lähettää: {reason} | Det här lagringsutrymmet kan inte skickas: {reason} | Dieser Speicher kann nicht gesendet werden: {reason} | Ce stockage ne peut pas être envoyé : {reason} | Este almacenamiento no se puede enviar: {reason} | Это хранилище нельзя отправить: {reason} |
| Update Varsto on {device} first. | Päivitä ensin Varsto laitteella {device}. | Uppdatera Varsto på {device} först. | Aktualisiere zuerst Varsto auf {device}. | Mettez d'abord Varsto à jour sur {device}. | Actualiza primero Varsto en {device}. | Сначала обновите Varsto на {device}. |
| Send to another device… | Lähetä toiselle laitteelle… | Skicka till en annan enhet… | An ein anderes Gerät senden… | Envoyer à un autre appareil… | Enviar a otro dispositivo… | Отправить на другое устройство… |
| {device} offers the storage {storage}. | {device} tarjoaa tallennuspaikkaa {storage}. | {device} erbjuder lagringsutrymmet {storage}. | {device} bietet den Speicher {storage} an. | {device} propose le stockage {storage}. | {device} ofrece el almacenamiento {storage}. | {device} предлагает хранилище {storage}. |
| Your organization does not let this device add storages. | Organisaatiosi ei salli tämän laitteen lisätä tallennuspaikkoja. | Din organisation låter inte den här enheten lägga till lagringsutrymmen. | Deine Organisation erlaubt diesem Gerät nicht, Speicher hinzuzufügen. | Votre organisation n'autorise pas cet appareil à ajouter des stockages. | Tu organización no permite que este dispositivo añada almacenamientos. | Ваша организация не разрешает этому устройству добавлять хранилища. |
| Replace the credentials of {storage} at the storage provider: a removed device may still hold them. | Vaihda tallennuspaikan {storage} tunnukset palveluntarjoajalla: poistetulla laitteella voi yhä olla ne. | Byt inloggningsuppgifterna för {storage} hos lagringsleverantören: en borttagen enhet kan fortfarande ha dem. | Ersetze die Zugangsdaten von {storage} beim Speicheranbieter: ein entferntes Gerät kann sie noch haben. | Remplacez les identifiants de {storage} chez le fournisseur de stockage : un appareil retiré peut encore les détenir. | Cambia las credenciales de {storage} en el proveedor de almacenamiento: un dispositivo eliminado puede conservarlas. | Замените учётные данные {storage} у провайдера хранилища: они могут оставаться на удалённом устройстве. |
| I have replaced them | Olen vaihtanut ne | Jag har bytt dem | Ich habe sie ersetzt | Je les ai remplacés | Ya las he cambiado | Я их заменил(а) |

The terms for "storage" and "credentials" must follow the words each dictionary already uses ("Add credentials…" is translated in all five).

## 8. What can be sent

| Storage | Sendable | Notes |
|---|---|---|
| S3, secret in `secrets.enc` | yes (phase 1) | endpoint, region, bucket, prefix, access key id, addressing style, storage class, cold flag and place are carried; the secret is carried sealed |
| S3, secret only in `VARSTO_S3_SECRET_<NAME>` | yes, when the approving process can read the variable | pairing already does this; the target stores it in its own `secrets.enc`. Open question 6 |
| S3 marked cold or with an archive storage class | **unsure**, not in phase 1 | the request names a storage by its published identity, and the code that collects a device's identities takes only storages it reads without asking (`own_storage_ids`), so a cold storage may have no published identity to ask for; the check of 6.5 step 6 also reads two small objects, which a cold storage must allow (pairing's `reachable` does read `vault/meta.json` from every bundled storage). To be settled when phase 1 is built |
| S3 with `allow_insecure_http` | the flag is not carried | the target must be asked again whether it accepts an endpoint without transport encryption on *its* network; a phone refuses by default. A loopback endpoint (`localhost`) is never sendable: it names a different machine on the target |
| rclone | specification only (phase 3) | Varsto holds no rclone credentials. The grant carries `remote:path`; the target adds it only when its own rclone has a remote of that name, and says so otherwise. **Unsure:** phones may add rclone storages in the interface, but where an rclone program comes from on Android was not found in the tree; phase 1 leaves rclone out |
| Local directory | no | a path belongs to one machine. A network share mounted on both is added by hand |
| Transferrer (`carrier`) | no | it is a disk that is carried, not a credential |
| Disk pool | no | disks are attached per device; pairing skips pools for the same reason |
| Replica settings, restic repository and password, notification channels, camera Wi-Fi password | no | not storages; out of scope |
| Credentials wrapped for a Strongroom | none exist | only the draft key hierarchy describes them. If they are ever built: not sendable while the Strongroom is locked, and never to a device that cannot unlock it |

Per-device settings are not carried: prices, the result of the conditional-write probe, minimum free space. Quota and drain settings already travel in `storage-names`.

The name on the target is the sender's name for the storage, as the same-storage check of section 20 already expects; when that name is taken by a different storage here, the dialog asks for another.

Recipients: full devices of the same vault that are trusted now. Never a member device of a shared folder, a replica, a removed device, or (in an organization) a device outside the roster or locked out by the platform policy.

## 9. Organizations

- **No new policy flag in the first version.** Sending is adding a storage on another device, so it follows `OrgPolicy::members_may_add_storages`: an administrator device may always send; a member device may send, and a member device may receive, only when the flag is on.
- **An administrator's grant counts as the administrator's decision.** A member device accepts a grant signed by an administrator device even when members may not add storages themselves (the precedent is storage settings, which are taken from administrators regardless of the flag, `storages3_ops.rs`). This is how a company hands the team bucket to an employee's phone without letting employees add buckets. It is implemented inside the organization check of the add path, not by bypassing it.
- **Across people.** The roster knows each device's person. A member may send only between devices of the same person; an administrator to any listed device.
- **The log.** An administrator device writes a new event `storage_sent` (storage name and identity, recipient device and person; never a field of the specification) to its chained log. Member devices write no log today, so a member's send between their own devices is not logged. Open question 5.
- **Roster and platform.** Requests of devices that are not trusted (not listed, revoked, locked out) are never shown, and nothing is sealed to them. A device that becomes untrusted while its request is open gets no answer.
- Requiring an administrator's approval for *every* send between a member's own devices (a three-party flow) is possible on top of this but is not planned. Open question 5.

## 10. Removal, rotation and what a grant costs

A grant widens who can delete ciphertext. That is stated at the moment of sending (the warning sentence in section 7) and has these consequences:

1. **A removed device keeps the credentials it was given**, exactly as it keeps the ones it got at pairing. The existing warning is reused, with two fixes this feature makes necessary:
   - Today only the device that removed another marks storages, and it marks all of its own. With grants the removed device may hold credentials of storages the remover never had. So **every** remaining device, when it applies a revocation, marks all of its storages that have credentials, as the remover does today. Marking fewer (only the storages the removed device was known to have) would be wrong by default: a device keeps a secret it got at pairing or by a grant even after it dropped the storage from its configuration, and its records stop counting once it is removed. Narrowing is open question 9.
   - The interface gets the warning (a banner on the Storages page and the row, the last two strings of the table) and a route `POST /api/storage/mark-rotated`. Today it is command line only.
2. **After the person replaced the key at the provider** on one device (enter the new secret there, `mark-rotated`), the other devices fail to authenticate. Their row offers "Get from another device…" as a `refresh` request, so the new secret is typed once. A device that receives a refreshed secret clears its own mark for that storage only when the secret differs from the one it had and the sender's own mark for the storage is clear (the payload says so); a refresh that hands over the same old secret must not remove the warning.
3. **Best practice stays one access key per device** where the provider makes that easy: then a removal needs one key deleted, not a rotation everywhere. The user guide says so, and says that sending a storage trades this for convenience. This is the part of option C worth keeping now.
4. **A device that received a storage can send it on** (it is an ordinary storage there), subject to the same checks. The log of an organization shows only administrators' sends.

## 11. Threats

| Who | Learns | Can do | Cannot do |
|---|---|---|---|
| **The storage that carries the records** (or anyone with its credentials) | That device P asked device H for something and H answered, when, and the record sizes in 64 KiB classes. Not which storage, not any field of it | Withhold, delay or delete requests and grants (the request runs out; the person asks again or types the credentials); show old records again (refused: used or expired request ids) | Open a grant (two hybrid KEM layers), forge one (signature of a trusted device), make the target add a storage it did not ask for |
| **A recorder of today's ciphertext with a future quantum computer** | Nothing: both KEM layers are X25519 + ML-KEM-1024, the payload XChaCha20-Poly1305 | | |
| **A holder of the vault key that is not a trusted device** (old recovery kit, removed device) | The request records it can still decrypt: who asks whom for which storage identity, and the one-time public keys | | Open a grant; get a request shown on the source (not trusted) |
| **Another trusted device of the vault** (in a vault without an organization: anyone who joined with the vault key) | The same public request data | Ask for a storage in its own name: the source's person sees a request nobody made, or words that are on no screen in front of them, and declines. Answer the phone's request with a storage of its own choosing only if the phone asked *it* (`from` names one device) | Open a grant addressed to another device; make a request that shows the phone's words (66 bits) |
| **A thief with the unlocked phone** | Everything on the phone, as today, including the credentials it already has | Ask other devices for more storages: each needs a person at that device to approve words they can only see on the stolen phone. Approve requests *from* other devices (it holds those secrets anyway) | Obtain a storage silently. The owner sees the request notification on the other device, which is also a signal to remove the phone |
| **A thief with the unlocked source** | The secrets, directly from that device, as today | | Nothing new is exposed by this feature |
| **Someone who sees or photographs either screen** | Six words and names. The words are a public value | Nothing | The secret is never displayed, on any device, at any point |
| **Someone who later steals the phone's long-term K8** (a backup of the device directory and its passphrase) | | | Open an old grant kept from the storage: the inner layer needs the erased one-time key |
| **Malware running as the user on either device** | Whatever the unlocked process holds | Out of scope as everywhere (threat model A10) | |
| **An MCP client** (if the MCP server exists then) | Nothing: the routes are not MCP tools and no API answer carries a secret | | |

Honest limits: a person who approves without comparing defeats the check; expiry relies on the two devices' clocks; the approval is not protected by a second factor or a passphrase prompt (nothing in Varsto is, yet); a trusted device that was asked can hand over a bucket that merely *claims* the right identity (it controls that bucket), which costs durability, not confidentiality, and is no more than a trusted device can already do.

## 12. Logging

Rules of `docs/architecture/logging.md` apply; concretely:

- The grant payload type prints `[redacted]` in `Debug` (`redacted_debug!`, as `BundleStorage` does) and zeroes its secret on drop.
- The received secret is passed to `logging::register_secret` before the payload is used for anything; on the sender it is already registered from `secrets.enc`.
- The one-time KEM private key is a secret type like `DecapsKey` and is never formatted.
- Log lines name the request id, the device names and the storage name only. The sealed bytes are never logged, in hex or otherwise. Operation summaries drop the payload.
- No textual token exists, so the scrubber needs no new token shape. The six words are not secret but are not logged either (a run of words in a log invites confusion with recovery words; the scrubber cuts runs of 12 or more only).
- The state files hold no secret in clear: `storage-requests.enc` is sealed; `storage-grants.json` has ids and names.
- Support bundles: `redact_config_json` already masks `access_key_id` and secrets; nothing new enters `config.json`.
- `crates/varsto-core/tests/log_secrets.rs` gains the grant payload and a whole request-and-grant run at debug level with a marker secret, asserting it is in no log file and no bundle.

## 13. Failure modes

| Failure | Behaviour |
|---|---|
| No metadata storage that both devices reach | The request cannot be delivered: the dialog says which storages this device publishes to and that the other device must share one. Phase 4 would cover it |
| The source is offline or nobody approves | The request runs out; "The request ran out. Ask again." |
| The source runs an older version | It never answers; when its published app version is older than the first version with this feature the dialog says to update it instead of waiting |
| The target is offline when the grant is written | It is read at the next sync, if the request has not expired; expired grants are deleted unread |
| The new storage is unreachable from the target (network, firewall) | Kept as "waiting to be checked", verified at the next sync (6.5 step 6) |
| Wrong vault or wrong identity behind the received credentials | Not added; the message names the mismatch; the request ends |
| The secret no longer works (rotated since) | Not added: "home-server sent credentials the storage refuses" |
| Declined on the source | The source removes the request from its list and publishes nothing; the target sees the answer only as expiry. A signed "declined" would be kinder; open question 8 |
| Crash between receiving and adding | The one-time key is erased only after the storage was saved; the grant is read again |
| Two processes of one device | Under `state/home.lock`, as for imports |
| Clock of one device wrong by hours | Requests look expired at once or never; the message shows both times. **Unsure** how often phones are off by more than the 5 minute tolerance |
| The device is removed while its request is open | No answer; its request record is ignored from the removal on |
| The name is taken on the target by another storage | The dialog asks for a name |

## 14. Tests

Unit (`varsto-core`):

- Request and grant bodies: round trips, limits (8 requests, sizes), refusal of a body whose device, sender or recipient differs from the envelope.
- The words: stable test vector, change with every bound field.
- Inner seal: opens only with the right one-time key and unchanged associated data; a payload moved to another request id, recipient or identity is refused.
- Specification scrubbing: `allow_insecure_http` cleared, `secret_ref` emptied, loopback endpoints refused.
- The authorization matrix: members and replicas cannot write either kind.

Integration, two or three engines in one process (`crates/varsto-core/tests/storage_grants.rs`, against the local S3 server the remote-storage tests already use, skipped without rclone like them):

- `phone` asks, `home-server` approves, `phone` adds the bucket and syncs through it; the grant object is gone from the storages; the sender kept no secret outside `secrets.enc`.
- Wrong, empty or echoed words given to approve (`--words`, `/answer`): refused, nothing written; the incoming list carries no words.
- A third trusted device cannot open the grant; a device that was not asked answers and is ignored.
- Replay: the same grant object put back, and an old request record put back.
- Expiry on both sides; cancellation.
- Deferred check when the bucket is unreachable; wrong identity; wrong vault; rotated secret.
- `refresh` replaces only the secret and clears the rotation mark.
- Organization: member with and without `members_may_add_storages`; an administrator's grant accepted by a member; across people refused for members; requests of unlisted, removed and locked-out devices not shown; `storage_sent` in the log.
- Removal: after `phone` is removed, every remaining device marks its credentialed storages; a refresh with an unchanged secret, or from a sender whose mark is set, does not clear the mark.
- Two processes on one home answer a request once.
- Logs: section 12.

Command line (`crates/varsto-cli/tests/storage_send_cli.rs`): the whole flow through the binary and through the local API, JSON outputs, exit codes of `--wait`.

Interface:

- The translation gate test for every new string in all five dictionaries.
- A browser test in the style of `scripts/test/import-ui.test.js` and `ui-no-reload.py`: the "not set up here" row, the waiting dialog with words, the approval card, the result, driven by two services.
- Screenshots: entries in `scripts/screenshots/ui-shots.py` for the waiting dialog and the approval card, with invented data from `example_data.py`, in every interface language.
- Android: the emulator run of CI opens the Storages page with a pending request (page-level check); `docs/testing/manual/android.md` gains the two-device steps.

Lab: one scenario `storage-to-second-device` (pair over LAN with one storage, add a bucket on the first device, request from the second, approve by command line, sync through the bucket, remove the second device, expect the warning on the first), added to `REQUIRED` in `scripts/test/lab/scenarios.py` and to `docs/testing/lab.md`.

## 15. Documents to update when it is built

- `docs/spec/alpha-0-format.md`: a new section for the two kinds; section 20 ("Credentials are per device and never shared" becomes "sent only on request"); section 21 limits and 77.20 (who marks storages after a removal); the record table of 77.5 and the authorization matrix 77.11; section 27 (the `storage_sent` event and the administrator rule); section 51 (drop the stale token link; note that no link carries credentials).
- `docs/spec/format-3-design.md` (the mirror of record kinds) and `docs/spec/format-versions.md` (two additive kinds, older versions ignore them).
- `docs/spec/key-hierarchy.md`: K20 and the K12 note brought in line with what is built; the one-time request key added.
- `docs/architecture/threat-model.md`: the storage-credentials asset row and the revocation status note.
- `docs/architecture/logging.md`: the new secret type in the list.
- `docs/recovery.md`: step 4 of restoring ("add the other storages under the same names") gains the alternative.
- A user guide page (`docs/storage-on-another-device.md`) and the website in all seven languages; `docs/failure-model.md`; `docs/troubleshooting.md`.
- `docs/testing/lab.md`, `docs/testing/manual/android.md`, `TESTING.md`.
- `CHANGELOG.md` (`## Unreleased`) and `HANDOVER.md`, in every pull request of the work.

## 16. Phases

Sizes are rough estimates of focused work including tests and documents, not commitments.

| Phase | Content | Size |
|---|---|---|
| 0 | The removal warning made whole: every remaining device marks its credentialed storages; banner, row mark and `POST /api/storage/mark-rotated` in the interface; strings. Useful without the rest | S (1 to 2 days) |
| 1 | Core and command line for S3: the two record kinds, state files, the words, engine operations, checks of 6.4 and 6.5, `varsto storage request|requests|send|deny`, the local API and events, organization rules except the log event, unit, integration, CLI and log tests, the spec section | L (6 to 9 days) |
| 2 | Interface on desktop and Android: the row button, dialogs, approval card, notifications, five dictionaries, Android notification strings, browser test, screenshots, user guide, lab scenario | M (4 to 6 days) |
| 3 | `refresh` after a rotation; source-started invites ("Send to another device…"); rclone specifications; `storage_sent` in the organization log; website pages | M (3 to 5 days) |
| 4 | Optional, decide after use: a direct transport for two devices with no common reachable storage. The request (public) as a `varsto://storage/request` link or QR code shown by the target and scanned by the source, the grant returned over the pairing channel or as a sealed link. Same bodies, same checks | M (4 to 6 days) |
| later | Per-device keys made through a provider's API (option C), if a provider the owner uses makes it worthwhile | not sized |

Phases 0 to 2 are the feature as asked for. Each phase is one pull request that leaves main shippable.

## 17. Open questions for the owner

Decided on 2026-12-03, see section 0: 1 both directions in the first version; 2 the person types the six words (never served to the approving side); 3 30 minutes by default, 24 hours at most; 4 no passphrase; 5 reuse `members_may_add_storages`, no log event yet; 6 send environment-only secrets; 7 no rclone; 8 silent decline; 9 every device marks its S3 storages, no narrower mark; 10 no automatic distribution; 11 the sync cadence is used (the page polls every five seconds while the Storages page shows a request; the service syncs on its usual schedule).
