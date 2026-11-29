# Letters

A letter is a short message from one device to one other device. It is sealed to the recipient's device key (X25519 and ML-KEM-768 together, the same hybrid encapsulation a folder grant uses) and signed by the sender's device key. The sealed record is written to a storage the two devices already use:

- two devices of one vault use that vault's storages;
- two people who share a folder use the storage the share already uses.

The recipient's device reads it on `varsto sync`, or when `varsto message list` runs. Only that device holds the key that opens the body. The storage, the sender's other devices, and anyone else who can list the same bucket see an opaque object. They are not asked to carry it, and a Varsto installation that does not already share the vault or the folder never sees it.

The device that sent the letter keeps the text in its own `state/letters.json`, because it cannot open the stored record. That file stays on that device. An inbox letter is unread until this device opens it.

`varsto message delete <id>` removes the letter from this device and deletes the sealed record from the storages. A later sync does not bring it back. A copy the other device already opened stays on that device.

A letter is at most 16 KiB of text. An older Varsto does not know this kind of object: it leaves the object in place and cannot read it. Deleting the object removes it for everyone who has not opened it yet.

```
varsto message contacts
varsto message send --to phone --text "the disk is at home"
varsto message list
varsto message show <id>
varsto message delete <id>
```

The app shows Letters as a conversation: people on the left, the letters with one person on the right, and a box to write the next one. On a phone the list and the conversation are separate screens.

`phone` is the device name. `message contacts` also prints a 32-digit device id, which `--to` accepts. The same calls are `GET /api/messages/contacts`, `POST /api/messages` with `{"to","text"}`, `GET /api/messages`, `GET /api/messages?id=` and `POST /api/messages/delete` with `{"id"}`.

Someone you have not shared a folder with, and who is not another device of your vault, is not a contact. There is no directory of all Varsto users and no relay through their devices.
