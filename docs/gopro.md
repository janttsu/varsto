# Importing from a GoPro camera

```sh
# join the camera's Wi-Fi first (Connections > Connect Device on the camera), then:
varsto import gopro --ssid GP12345678 --folder gopro
varsto import jobs status
```

Varsto copies the media of a GoPro camera over the camera's own Wi-Fi into a
spool directory, stores each finished file in a Varsto folder (encrypted on
your storages, like any other file), removes it from the spool once the
folder's durability policy holds, and tells you **when it is safe to erase
the camera**. It does what this manual command does, with the checks you would
otherwise do by eye:

```sh
wget -r -np -nH --cut-dirs=2 http://10.5.5.9:8080/videos/DCIM/100GOPRO/
```

The background service carries a job on after every sync and every 20
seconds in between; `varsto import jobs run` does it in the terminal, and the
Import page of the interface starts a job and shows it while it runs. The
Android app joins the camera's Wi-Fi itself (see below).

## What is copied

Photos, videos and the chapters of a long video (plain files). Thumbnails
(`.THM`) are never copied; low-resolution videos (`.LRV`) only with `--lrv`.
A file lands in the folder as `<directory>/<name>` (`100GOPRO/GX010001.MP4`)
with the camera's modification time. A file is known by its name, size and
time: running a job again, or a second job for the same camera, copies only
what the folder does not have yet. A name the camera reuses after a format
(`GX010001.MP4` with another size or time) is another file and gets a path of
its own (`GX010001 (<size>-<time>).MP4`).

## Files you already have

A camera file is not downloaded when Varsto can find it already. Before a
file is fetched, these places are searched for the same name and the same
size:

1. the destination folder, at the job's path (`100GOPRO/GX010123.MP4`) or
   under any other path with that file name;
2. any other folder of the vault;
3. an optional directory of earlier downloads, given with `--already-in DIR`
   (the Import page: Advanced, "Folder with files already copied from this
   camera"; `already_in` in `POST /api/import/start`). It is searched
   including its subfolders and only read. It is meant for what you copied by
   hand, for example `wget -r -np -nH --cut-dirs=2
   http://10.5.5.9:8080/videos/DCIM/100GOPRO/` in Termux, which leaves
   `.../100GOPRO/GX010123.MP4`. The file's time is not required to equal the
   camera's (the closest is tried first).

A candidate counts as the same file only after it is checked against the
camera: same size, and its first and last MiB equal the camera's (two ranged
reads per file, as in the end-of-job check). Then:

- a copy **in the vault** is neither downloaded nor imported again; the file
  is shown as already in Varsto;
- a copy **in the directory of earlier downloads** is imported from there
  instead of downloaded (it is copied into the download directory first, the
  original is never changed or removed) and follows the normal import,
  upload, verify and confirm path;
- a candidate that differs (same size, other bytes) is ignored: the file is
  downloaded, and the difference is logged and shown in
  `varsto import jobs status`.

The job says "N already in Varsto, M taken from earlier downloads, K
downloaded". Reusing a file never weakens the confirmation: a copy found in
the vault counts for "safe to erase" only when it is itself stored (every
block on a storage, found again by the job's last step) and its folder's
durability policy is met; otherwise the job says which copy waits and why.

## When it is safe to erase the camera

A job is **confirmed** only when all of this holds, and the page and
`varsto import jobs status` say what is missing until then ("Not safe to
erase yet: ..."):

1. every file the camera listed was copied whole (as many bytes as the camera
   said), and the camera was listed again after the last copy and holds the
   same files: nothing new, nothing changed; the first and last MiB of each
   copied file were read from the camera again and equal the copy's;
2. `varsto import verify` of the folder is complete: every block is on a
   storage and the folder's durability policy is met;
3. every copy has left the spool, which Varsto does only for a file that is
   in the folder, has every block on a storage and was read back from one.

A phone that copied the card away from home keeps the files in the spool and
waits for a network ("Waiting for Wi-Fi to upload"); the confirmation, and a
notification, come when the upload is done, which may be hours later. The
camera is checked at the end of the copy, while it is still connected, so
confirming does not need it again.

**Nothing is ever deleted on the camera unless you ask.** After the
confirmation `varsto import jobs delete-from-camera <job>` (the "Delete N
files from the camera" button on the Import page) reconnects, lists the camera
once more and deletes only the files whose name, size and time are what was
copied; one that changed is left and reported. `--delete-after-confirmed`
makes the job do this by itself; it is off by default.

## Free space

Files are copied in batches that fit above the reserve of the download disk
(`--free-min`, 15 % by default, and never less than Varsto's own minimum):
about 2 GiB at a time, then they are imported and leave the spool before the
next batch. A file larger than the room above the reserve waits ("Waiting
for room: ..."). `--download-dir` says where the spool goes (default
`~/Downloads/varsto-gopro`; not inside a Varsto folder).

## The camera's Wi-Fi

The camera serves its media on its own network at `http://10.5.5.9:8080`
(`--base-url` names another address). Turn on the wireless connection on the
camera (Connections > Connect Device) and join its network, the `GP...` name
it shows.

- **Linux.** Join the network yourself, or let Varsto do it: `--connect-for-me
  --wifi-password-stdin` keeps the password, sealed in the device's secret
  store (never synced, never in a job file or a log), and runs
  `nmcli dev wifi connect <name> password <password>` when the camera does not
  answer. While the computer is on the camera's network it may have no
  internet; the upload waits for it.
- **Android.** The app joins the camera's network as a second, non-default
  network (Android 10 or newer; the system asks once to allow it), keeps the
  password encrypted with an Android Keystore key, and relays a local address
  to the camera; the service reads the camera there. The process is never
  bound to the camera's network. A phone with one Wi-Fi radio leaves its home
  network while it is on the camera's; files are uploaded when it is back on a
  network. The app lets go of the camera's network when no job needs it. While the
  phone is joined to the camera's network the app tells the service
  (`camera_link` in the device conditions) and everything that needs another
  network pauses: sync rounds, uploads, downloads and upkeep wait with "Paused
  while connected to the camera", no file is marked unavailable and no storage
  counts as failed, and the notification says so. A round starts at once when
  the camera is let go. The camera import itself keeps running. The
  page asks for the camera's network again when a job cannot reach it, so keep
  the Import page open while a card is copied; the copy goes on from the
  part files whenever the camera is reached again.

How the camera is listed, in this order, whichever answers: `GET
/gopro/media/list` (Open GoPro, HERO9 and newer), `GET /gp/gpMediaList` (older
cameras), the HTML directory index of `/videos/DCIM/` (sizes and times from a
`HEAD` request per file). Files are read with `Range` requests of 16 MiB, so a
dropped connection costs one window (asked for again three times at once,
then the next step carries on from the `.part` file); a camera that ignores
ranges is read whole. The camera is kept awake with `GET
/gopro/camera/keep_alive`, or, on a camera that has no Open GoPro (HERO7 and
older answer 404 there), with `GET /gp/gpControl/status` every few seconds
during a download. Connections are never reused: an older camera closes idle
ones without saying so. These endpoints are written from
documentation and memory and have been tried against a fake camera only.

## Commands

```sh
varsto import gopro [--ssid S] [--base-url U] [--folder F] [--storage NAME]... [--free-min 15%]
                    [--download-dir DIR] [--already-in DIR] [--lrv] [--min-copies N | --keep-policy]
                    [--delete-after-confirmed] [--connect-for-me] [--wifi-password-stdin] [--no-run]
varsto import jobs list | status [JOB] [--videos] | run [JOB] [--retry-failed]
varsto import jobs pause|resume|remove JOB
varsto import jobs delete-from-camera JOB
```

A GoPro job is `gopro:<id>` (or its id, folder or network name). `status
--videos` lists every file with its state. The interface starts a job with
`POST /api/import/start` (`kind: "gopro"`, `ssid`, `folder`, `storages`,
`free_min`, `include_lrv`, `delete_after`, `base_url`, `already_in`), keeps the device's
settings at `GET/POST /api/gopro/settings`, and `POST
/api/import/jobs/gopro:<id>/pause|resume|retry|remove|delete-from-camera`
acts on a job.

Where the format is described: section 85 of
[spec/alpha-0-format.md](spec/alpha-0-format.md).
