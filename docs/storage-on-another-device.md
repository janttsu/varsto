# A storage on another device

An S3 bucket you added on one device (the examples use `home-server`, `laptop` and `phone`, and a storage called `box`) is listed on the others as "not set up here". You do not have to type its endpoint, keys and secret again: the device that has it can give it to the other one. Varsto never shows the secret on a screen and never sends it without a person at the device that has it saying yes.

Only S3 storages can be given. A directory belongs to one computer, a disk pool is attached on each device, and an rclone remote uses the rclone configuration of each device.

## From the device that wants the storage

On `phone`, Storages page: the row of `box` has a button **Get from another device...**. Press it, then **Ask**. The phone shows **Waiting for approval** with six words; they are shown only on the phone.

On `home-server` the Storages page shows a card "phone asks for the credentials of box" (no words are shown there). Read the six words on the phone's screen, press **Type the words and send…**, type them and press **Send**. Nothing is sent if they are not the phone's words. At its next sync (a few seconds when the service runs) the phone adds `box` and the card disappears.

With the command line:

```text
phone$       varsto storage request box --from home-server
home-server$ varsto storage requests
home-server$ varsto storage approve <id>
```

`approve` asks you to type the six words the other device shows; they must match (`--words "..."` passes them). Nothing is sent otherwise. `varsto storage request box --wait` blocks until the storage was added (exit code 1 when the request ended without it).

## From the device that has the storage

On `home-server`, the row of `box` has **Send to another device...**: pick `phone`. Or `varsto storage share box --to phone`. This only publishes an offer, with nothing secret in it. The phone shows "home-server offers the storage box" with **Accept** and **Decline** (`varsto storage accept <id>` / `decline`). Accepting makes the same request as above, and you approve it on `home-server` in the same way.

## What to know

- A request or an offer lives 30 minutes; `--valid 2h` makes it longer, 24 hours at most. If nobody approves, it runs out. Declining sends nothing and tells the other device nothing; its request just runs out.
- The six words are not a secret. They tie your approval to the one request the other device is showing, so a request from some other device is not answered by mistake. The approving device is never given them (not in the list, not in an event): you have to read them off the asking device's screen and type them. A request is open at most 24 hours from when the approving device first saw it, however often it is published again. If two devices happen to publish the same request id, give `<device>/<id>` to `approve`.
- The device that receives the storage can read, write and delete on the bucket until you replace the credentials at the provider. If a device is removed, every other device marks its S3 storages "replace credentials" (a removed device may have received them), and a banner on the Storages page reminds you until you press **I have replaced them** (`varsto storage mark-rotated <name>`). Where the provider allows it, one access key per device is safer than giving one key around: then a removal needs one key deleted, not a rotation everywhere.
- After you replaced the keys at the provider on one device, the other devices can get the new secret with `varsto storage request <name> --refresh`.
- In an organization an administrator's device can give a storage to any listed device, even where members may not add storages. A member can give one only where the policy lets members add storages, and only to another device of the same person.
- The other device must be able to reach the vault's storages (it joined through one), because the request and the answer travel as sealed records on them. A bucket on `localhost` is not sent: that address would mean a different machine on the other device. A plain `http://` endpoint outside your own computer is not inherited either; the other device decides about it itself.
