# Troubleshooting

## Getting the logs when Varsto hangs

The logs are plain files in the Varsto home, so they can be got out even when the service, the window or the whole page is stuck. None of the ways below needs the Varsto service to answer, the passphrase, or a working interface. What goes out is only log files (already scrubbed of keys, passphrases and tokens when they were written) and a small `about.json`; never keys, vault files or the configuration secrets. The logs do hold file and folder names and device and storage names, so look through them before you send them to anyone.

### Android

Try these in order; the first three work whatever state Varsto is in.

1. **The notification.** Varsto's ongoing notification ("Varsto is syncing in the background") has a **Share logs** button. Pull down the notification shade and tap it.
2. **The app icon.** Long-press the Varsto icon on the home screen or in the app drawer and pick **Share logs**.
3. **The interface.** Settings, Logs, "Save log bundle". On a phone this uses the same native path as the two above, so it does not need the service to answer.

All three collect the files of the log directory (`files/vault/logs`, including the rotated `*.log.zst` files, which are zstd-compressed), the end of `service.log` and `restic-run.log`, and `about.json` (app version, time, phone model, Android version) into one `varsto-logs-<time>.zip` and open the share sheet (mail, a messaging app, "Save to Files", and so on). The export runs in a process of its own, apart from the page and the service, so a frozen page or a service that does not answer does not stop it. If the phone says the app is not responding, tap "Wait" and then use the notification, or use the icon shortcut.

### Gaps in the logs on Android

The service writes an `alive:` line to its log every five minutes (what it is doing: the job that has the engine, running tasks, the camera link) and the app log has `keepalive: alive:` lines (also the wake lock and whether the battery optimisation exemption is given). A gap longer than five minutes with no shutdown line means the process was frozen or killed by the phone, not that nothing happened. After a restart by the 15-minute watchdog the app log says `watchdog: VarstoService is not running (last alive N min ago)`. If gaps keep appearing, allow Varsto to run in the background (the card on the Overview, or Settings, "Keep Varsto running in the background"), and on Samsung also take Varsto out of "Sleeping apps" in Settings, Battery, Background usage limits.

### Linux, macOS and Windows

`varsto log bundle` writes `varsto-logs-<time>.tar.zst` in the current directory (`--output FILE` to choose). It reads the log files straight from the home; it does not start or need the service and does not ask for the passphrase. If the service runs, it also asks it for its state, but gives up after two seconds, so a stuck service does not hold it back.

```text
varsto log bundle --output ~/varsto-logs.tar.zst
varsto log path        # where the log files are, to copy them by hand
varsto log tail -f     # follow the service log
```

If even the `varsto` command does not start, the files are in the home: Linux `~/.local/share/varsto/logs`, macOS `~/Library/Application Support/Varsto/logs`, Windows `%APPDATA%\Varsto\logs`, together with `service.log` one level up. Copy that folder; `*.zst` files unpack with `zstd -d`.

The desktop interface's Settings, Logs, "Save log bundle" answers at once as well: the service answers it without waiting for the engine, the state lock or a running sync, and leaves out its status when it cannot get it at once.

See [Logging](architecture/logging.md) for what is logged and what never is.
