# Updating Varsto on Android

The Android app updates itself from inside Settings. Nothing is installed
behind your back: the background service finds and downloads a package and
checks it, and you tap **Install update**.

## Choosing what you follow

Settings, **Updates**, **Update channel**:

- **Release**: the tested versions, the same files as on the download page.
  Checked every six hours.
- **Daily**: the newest test builds of the main line. Checked every half hour.
  They are for trying new things out and may be unstable. The newer of two
  sources is taken: the daily build and the rolling "fast" build (arm64
  phones). Both are signed APKs that install over your app.

Switching from Daily back to Release never installs an older app: Android
refuses a lower version, so you stay on the newer build until a release
catches up.

## What happens

1. The service looks for a newer build (and when you open the app, or **Check
   now**). On Wi-Fi or another unmetered network it downloads the package by
   itself; on mobile data, a metered Wi-Fi or with the data saver on it waits
   until you tap **Download update**.
2. The package is checked before you are told it is ready: the list that
   names it must carry both valid signatures, Ed25519 and SLH-DSA (release keys
   for releases, daily keys for daily and fast builds, each for its own
   channel), must not be older
   than the last list seen, and the package's SHA-256 must be the signed one.
   A build older than the installed one is never offered.
3. A notification says "Varsto update ready" with an **Install** button; the
   status line in Settings shows the same.
4. Install: the app checks again that the package is Varsto, not older than
   the installed version, signed with the same certificate as the installed
   app, and has the SHA-256 the service reported. It waits until no sync is
   running, then hands the package to Android's installer. The first time,
   Android asks you to allow Varsto to install apps ("Allow installing
   updates"). Android may show its own confirmation; where it allows it, later
   updates install without a prompt. After the update the service starts
   again.

If something fails, the status line says why and nothing is changed; the
downloaded package is kept for the next try. A vault, its keys and its
settings are not touched by an update.
