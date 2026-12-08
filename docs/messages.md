# Letters

A letter is a short message from one device to one other device. It is sealed to the recipient's device key (X25519 and ML-KEM-1024 together, the same hybrid encapsulation a folder grant uses) and signed by the sender's device key. The sealed record is written to a storage the two devices already use:

- two devices of one vault use that vault's storages;
- two people who share a folder use the storage the share already uses.

The recipient's device reads it on `varsto sync`, or when `varsto message list` runs. It remembers, per storage, which letter objects it has already read (in `state/letters.json`) and fetches only new ones; a name the storage no longer lists is forgotten. Only that device holds the key that opens the body. The storage, the sender's other devices, and anyone else who can list the same bucket see an opaque object. They are not asked to carry it, and a Varsto installation that does not already share the vault or the folder never sees it.

The device that sent the letter keeps the text in its own `state/letters.json`, because it cannot open the stored record. That file stays on that device. An inbox letter is unread until this device opens it.

`varsto message delete <id>` removes the letter from this device and deletes the sealed record from the storages at once; there is no trash for letters. A later sync does not bring it back: the device remembers the ids and object names of letters it deleted, and when a storage still lists such an object (one that missed the deletion, or a copy put back), it deletes it again without reading it. A copy the other device already opened stays on that device. The sender never reuses the sequence number of a letter it wrote to the same device, so a new letter never takes the name of a deleted one.

A letter is at most 60 KiB: 61 440 bytes of UTF-8, counted in bytes, not characters (`ä` and `ж` are two bytes, most emoji four). The sender refuses a longer one before anything is written, and the recipient refuses one too. A letter is always one object: with the record's fields, the compression framing and the sealing it fits one 64 KiB size class even when the text does not compress. A recipient reads a letter object up to 128 KiB, refuses a record listed or sealed in more than one part without fetching its parts, and refuses a body that decompresses to more than 64 KiB while decompressing (a compression bomb). A refused object is not fetched again.

An older Varsto does not know this kind of object: it leaves the object in place and cannot read it. A Varsto from before the 60 KiB limit refuses a letter longer than 16 KiB and leaves it in place too. Deleting the object removes it for everyone who has not opened it yet.

```
varsto message contacts
varsto message send --to phone --text "the disk is at home"
varsto message send --to phone --from-file notes.txt
some-command | varsto message send --to phone --from-file -
varsto message list
varsto message show <id>
varsto message delete <id>
```

The app shows Letters as a conversation: people on the left, the letters with one person on the right, and a box to write the next one. On a phone the list and the conversation are separate screens.

`--from-file` reads a UTF-8 file, `-` standard input; one line ending at the very end is dropped. Use it for a long letter: a command line on Windows holds about 32 000 characters. The app counts the bytes as you write and does not send a letter over the limit.

`phone` is the device name. `message contacts` also prints a 32-digit device id, which `--to` accepts. The same calls are `GET /api/messages/contacts`, `POST /api/messages` with `{"to","text"}`, `GET /api/messages`, `GET /api/messages?id=` and `POST /api/messages/delete` with `{"id"}`.

Someone you have not shared a folder with, and who is not another device of your vault, is not a contact of these letters. There is no directory of all Varsto users and no relay through their devices. To write to anyone who runs Varsto, with a contact code instead, see [api-letters.md](api-letters.md): those letters travel through a rendezvous server, can be plain or formatted text, and have their own command line and HTTP API. Letters of both kinds carry a `format` (`text/plain` here, unless a sender wrote formatted text).
