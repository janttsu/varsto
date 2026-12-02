# Battery and mobile data

A phone should not spend your mobile data on gigabytes of videos, or drain
its battery checking blocks that are safe already. Varsto looks at the
device's network, battery and temperature and decides, every time, what may
run now. There are no power settings to learn: one choice per folder, "Sync
on", and a line on the Overview that says what waits and lets you send it
anyway.

## What always syncs

File names and changes. The records of a folder (the ledger, the file lists,
the membership of the vault) are small and go on any network, so the other
devices learn at once that you took a photo or renamed a file, and you see
what they changed. Only the blocks, the contents of the files, wait.

## Sync on: any network or Wi-Fi only

Each folder has a "Sync on" setting on each device (Folders, the folder's
menu, "Sync settings…"):

- **Wi-Fi only** (the default on a phone): blocks of the folder move only on
  a Wi-Fi or a wired network that does not charge by use. Mobile data, a
  phone's hotspot and a Wi-Fi marked "metered" count as mobile data.
- **Any network** (the default on a computer): blocks move whatever the
  network.

From the command line: `varsto folder network <folder> any|wifi|default`.
Rules by Wi-Fi network name are not supported yet (no device reports the
name of its Wi-Fi).

A device that reports no network (iOS, macOS and Windows for now) enforces
no rule; its folders show "any network".

What waits is not lost and nothing is marked as stored that is not:

- A photo taken on mobile data is in the folder on the phone at once. Its
  file name reaches your other devices; its blocks stay on the phone until
  the next Wi-Fi. The folder shows blocks "without a storage copy" meanwhile,
  and a folder kept encrypted on the phone does not free them.
- A file another device added waits on the phone the way a file whose
  storage is out of reach waits: the old version stays as it is, and a change
  you make meanwhile becomes a conflict copy, never lost.
- When the phone joins a Wi-Fi, a sync starts at once and everything that
  waited moves.

A GoPro import into a Wi-Fi-only folder copies the camera's files to the
phone at once and takes them into the folder on the next Wi-Fi; tick "Upload
over mobile data for this import" under Advanced to upload at once.

## Battery and heat

On a phone:

- Verification, the bit-rot check and repair, forwarding, drains, backups
  and restic wait for the charger and an unmetered network. When a
  folder's durability policy is not met, verification, the bit-rot check and
  repair also run on a battery of at least 50 %.
- Uploads on battery need at least 30 %. A file held back for a day goes
  anyway (still only on the networks the folder allows).
- Under 15 % on battery or with power saving on, only file names and changes
  sync, besides what you ask for (opening a file, "Do it now"); a file whose
  blocks waited a day goes anyway, on a network its folder allows. While
  roaming or with the data saver on mobile data, or when the phone is too
  hot, Varsto does only what you ask for.
- On battery the phone syncs every 30 minutes instead of every 5, and at once
  when files change or another device says it published something.
- A phone on mobile data serves no blocks to your other devices; they fetch
  them from the storages.

On a Linux laptop on battery, verification, the bit-rot check and repair wait
for the charger; syncing, backups and the rest do not. A computer without a battery behaves as it
always has.

## Do it now

The Overview shows what waits and why, for example "Waiting for Wi-Fi —
Files to upload: 3". "Do it now" sends it anyway: everything runs on the
current network for up to six hours, or until the network changes.

## Camera link

A phone with one Wi-Fi radio leaves its home or hotel network while it is
joined to a camera's own Wi-Fi (the GoPro import). While it is, the service
pauses every class of work except the camera import: sync rounds (also one
you ask for), uploads, downloads, upkeep and serving peers. The Overview says
"Paused while connected to the camera"; "Do it now" does not apply. Files are
not marked unavailable and storages are not counted as failed because of it
(a storage that cannot be reached in that time is skipped without a rest). When the
camera is let go, the app posts the new conditions and a round starts at once.

## Where the conditions come from

- **Android:** the app reads the default network (so a camera's own Wi-Fi
  without internet never counts as Wi-Fi; behind a VPN the network
  underneath counts), the battery, power saving and the thermal state, and
  posts them to the service on every change and every five minutes. The
  service keeps the last ones in `state/device-conditions.json` on the
  phone; conditions older than 20 minutes count as the worst case (mobile
  data, on battery) until the app posts again.
- **Linux:** the service reads `/sys/class/power_supply` and NetworkManager's
  metered flag (`nmcli`, at most three seconds, once a minute). `VARSTO_CONDITIONS=off` turns this
  off.
- **iOS, macOS, Windows:** nothing yet; everything runs as before.

The camera upload of earlier versions had an "Only on Wi-Fi" switch. It is
gone: the camera folder's "Sync on" decides. "Only while charging" stays.

## For developers

`POST /api/device/conditions` takes `{network: none|wifi|ethernet|cellular|unknown,
metered, roaming, data_saver, ssid, charging, battery_pct, power_save,
thermal, camera_link, updated_utc}` and answers what is in force; `GET` shows it.
`POST /api/folder/network {folder, network}`; `POST /api/sync {"now": true}`
is "Do it now". The route is answered on its own thread, without the engine or the state lock,
so it works during a sync. `GET /api/service/busy` (also engine-free) says whether a job, a task or an upload runs
(`busy`, `job`, `tasks`, `uploads`, `camera_link`); the Android app holds its wake lock by it. `GET /api/status` and `GET /api/service` carry `waiting`
(`reason`, `uploads`, `downloads`, `upkeep`). The rules are
`varsto_core::conditions::decide`; spec section 87.
