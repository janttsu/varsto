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

Small is relative: a vault has hundreds of such records, so a record read
once is not downloaded again while the storage still lists it. Every sync
asks each storage for the names; a new device, a removal, a new key or any
other change is a new name and is read at once. A storage that swaps the
contents of a record under its old name (damage or tampering) cannot be seen
from the names: the kept copy is used for at most an hour on a computer and a
day on a phone, then the record is read from the storage again. The copies
are kept in memory, so a restart of the service reads everything once.

## Sync on: mobile data and Wi-Fi networks

Each folder has two choices on each device (Folders, the folder's menu,
"Sync settings…"):

- **Sync over mobile data**, yes or no. **No** (the default on a phone): the
  folder's blocks move only on a Wi-Fi or a wired network that does not
  charge by use. Mobile data, a phone's hotspot and a Wi-Fi marked
  "metered" count as mobile data. **Yes** (the default on a computer):
  blocks move whatever the network.
- **Wi-Fi networks**: any Wi-Fi network, only the networks on a list (an
  allow-list: "only these"), or every network except those on a list (a
  deny-list: "all except these"). Names are matched exactly, capital
  letters included. The list is typed one name per line; where the device
  can tell which Wi-Fi it is on, a button adds the connected network with
  one tap. The names count for Wi-Fi only: with mobile data allowed, an
  allow-list does not stop the folder on mobile data.

An allow-list also waits on a wired network (it names Wi-Fi networks, and the
device is on none). A folder waits (the Overview says "Waiting for a Wi-Fi network the folder
allows") when the device is on a Wi-Fi the rule leaves out, or cannot tell
the name of its Wi-Fi: a rule that cannot be checked is not assumed met,
whether it is an allow-list or a deny-list. The folder goes on as soon as
the name is known or the device is on another network.

From the command line:

```
varsto folder network <folder> any|wifi|default
varsto folder network <folder> ssid:HomeNet,Cabin          # only these, not on mobile data
varsto folder network <folder> --mobile false --except Hotel # every Wi-Fi but Hotel, no mobile data
varsto folder network <folder> --mobile true --only HomeNet  # mobile data, or HomeNet
varsto folder network <folder> --any-wifi                    # take the list away
```

`--only` and `--except` are repeated for each name (a comma in a name is no
problem there); the text forms take `any;only=<names>`,
`wifi;except=<names>` and so on, with a backslash before a comma, a
semicolon or a backslash inside a name. Flags that are left out keep what the
folder has now.

On Android, Android lets an app read the name of the connected Wi-Fi only
with the location permission. Varsto asks for it only when you tap "Allow
reading the Wi-Fi name" in a folder's settings, uses it for the name alone
and never reads your location. Android hides the name from an app that is
not shown, so the app keeps the name it read while it was shown for as long
as the phone stays on that network; a name it never got to read counts as
unknown. On a Linux computer the name comes from NetworkManager.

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
  and restic wait for the charger and an unmetered network (a metered Wi-Fi
  or a hotspot is not one). When a folder's durability policy is not met,
  verification, the bit-rot check and repair also run on a battery of at
  least 50 % (still never on a metered network).
- A verification, bit-rot check or repair that the service already started
  stops at its next batch when the conditions stop allowing it (the charger
  is unplugged, the phone leaves its Wi-Fi), and goes on from there at the
  next run. A check you start yourself does not stop.
- Uploads on battery need at least 30 %. A file held back for a day goes
  anyway (still only on the networks the folder allows).
- Under 15 % on battery or with power saving on, only file names and changes
  sync, besides what you ask for (opening a file, "Do it now"); a file whose
  blocks waited a day goes anyway, on a network its folder allows. While
  roaming or with the data saver on mobile data, or when the phone is too
  hot, Varsto does only what you ask for. A change another device
  announces is not something you asked for: it waits too.
- On battery the phone syncs every 30 minutes instead of every 5, and at once
  when files change or another device says it published something.
- A phone on mobile data serves no blocks to your other devices; they fetch
  them from the storages.

On a Linux laptop on battery, verification, the bit-rot check and repair wait
for the charger; syncing, backups and the rest do not. On any computer, verification, the bit-rot check, repair and the other upkeep wait
on a network that charges by use (mobile data, a hotspot, a Wi-Fi marked metered).
A computer without a battery on an ordinary network behaves as it always has.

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

- **Android:** the app reads the network, the battery, power saving and the
  thermal state, and posts them to the service on every change and every
  five minutes. A Wi-Fi with validated internet wins: when Wi-Fi and mobile
  data are both up, the service is pinned to the Wi-Fi (see below) and the
  conditions describe the Wi-Fi, even when Android's default network is
  mobile data. A camera's own Wi-Fi (no internet) never counts as Wi-Fi.
  Behind a VPN nothing is pinned (that would route around the VPN) and the
  network underneath counts. The
  service keeps the last ones in `state/device-conditions.json` on the
  phone; conditions older than 20 minutes count as the worst case (mobile
  data, on battery) until the app posts again.
- **Linux:** the service reads `/sys/class/power_supply` and NetworkManager's
  metered flag and the connected Wi-Fi's name (`nmcli`, at most three seconds, once a minute). `VARSTO_CONDITIONS=off` turns this
  off.
- **iOS, macOS, Windows:** nothing yet; everything runs as before.

### Wi-Fi first on a phone

The sync service is a child process of the Android app, so the app's own
network binding does not reach it. The app picks the Wi-Fi it wants used (a
network with validated internet that is not a VPN, never while joined to a
camera's Wi-Fi) and posts its handle as `net_handle` with the conditions;
the service binds itself to that network (`android_setprocnetwork` for every
new socket and DNS lookup, `android_setsocknetwork` for the peer-to-peer
socket that exists already) and lets go when the phone posts none, or when it
has heard nothing from the phone for twenty minutes. With a Wi-Fi that has no
validated internet, nothing is pinned and the default network is reported as
it is: a folder that must stay off mobile data then waits, and nothing of it
is sent over mobile data. File names and changes still go on any network.
Connections the service already had open when the binding changed are not
moved: an idle storage connection is dropped after 15 seconds, one in the
middle of a request ends there, and every new one uses the new network. If the
binding cannot be made at all, the phone's conditions are taken as mobile data
and a folder that must stay off it waits.

The camera upload of earlier versions had an "Only on Wi-Fi" switch. It is
gone: the camera folder's "Sync on" decides. "Only while charging" stays.

## For developers

`POST /api/device/conditions` takes `{network: none|wifi|ethernet|cellular|unknown,
metered, roaming, data_saver, ssid, net_handle, charging, battery_pct, power_save,
thermal, camera_link, updated_utc}` and answers what is in force; `GET` shows it.
`POST /api/folder/network {folder, network}` (`any`, `wifi`, `ssid:<names>`,
`any;except=<names>` ..., or `default`) or `{folder, mobile, wifi: any|only|except,
ssids: [names]}` (parts left out keep their value; names as a list need no
escaping); every folder row of `GET /api/status` carries `network`,
`network_text`, `network_mobile`, `network_wifi` and `network_ssids`.
`POST /api/sync {"now": true}`
is "Do it now". The route is answered on its own thread, without the engine or the state lock,
so it works during a sync. `GET /api/service/busy` (also engine-free) says whether a job, a task or an upload runs
(`busy`, `job`, `tasks`, `uploads`, `camera_link`); the Android app holds its wake lock by it. `GET /api/status` and `GET /api/service` carry `waiting`
(`reason`, `uploads`, `downloads`, `upkeep`). The rules are
`varsto_core::conditions::decide`; spec section 87.
