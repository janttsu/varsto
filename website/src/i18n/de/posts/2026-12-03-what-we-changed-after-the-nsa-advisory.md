---
title: Was wir nach der NSA-Empfehlung und den Gitter-Arbeiten geändert haben
date: 2026-12-03
summary: Was diese Woche veröffentlicht wurde, was bestätigt ist und was nicht, welche Teile von Varsto sich nur auf klassische Kryptografie stützten und was Format 4 ändert.
---
Diese Woche gab es zwei Nachrichten zur Kryptografie. In [unserem früheren Beitrag](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) haben wir erklärt, warum Varsto Post-Quanten-Algorithmen nutzt. Dieser Beitrag handelt davon, was wir beim Blick auf den Rest des Systems gefunden haben und was diese Version ändert. Es ist eine Vorsichtsmaßnahme, keine Reaktion auf einen bekannten Bruch.

## Was veröffentlicht wurde

- Am 2. Dezember 2026 haben ONCD (der Nationale Cyberdirektor der USA), NSA und CISA eine gemeinsame Erklärung herausgegeben. Darin steht, dass Entdeckungen von KI-Unternehmen die Sicherheit mancher eingesetzten Kryptografie betreffen und dass die Behörden einschätzen, dass sie keine unmittelbare und weit verbreitete Bedrohung darstellen. Ein Algorithmus wird nicht genannt.
- Die NSA hat außerdem eine Empfehlung mit dem Titel „Immediate Actions to Push Toward Post-Quantum“ veröffentlicht. Sie drängt auf den Umstieg auf Post-Quanten-Algorithmen und setzt keine neue Frist. Das Dokument selbst konnten wir nicht lesen. Unsere Darstellung stützt sich auf die gemeinsame Erklärung und auf öffentliche Analysen.
- Am 30. November 2026 hat Anthropic vier theoretische Arbeiten zur Gitterkryptografie veröffentlicht. Das Hauptergebnis ist ein Quantenalgorithmus für einige Probleme auf strukturierten Gittern. Die Autoren beschreiben ihn als asymptotisch („galaktisch“) und für die Parametersätze von ML-KEM und ML-DSA nicht praktikabel. Eine klassische Verbesserung wurde nicht gemeldet. Die Cryptography Incident Review Group rät, den Umstieg auf Post-Quanten-Kryptografie fortzusetzen, die höchsten Parametersätze zu verwenden und auf austauschbare Algorithmen hin zu entwerfen.
- Hashbasierte Signaturen und symmetrische Bausteine, darunter XChaCha20-Poly1305, BLAKE3 und Argon2id, sind von nichts Veröffentlichtem betroffen.

## Was nicht bestätigt ist

Der Kryptograf Filippo Valsorda liest den Wortlaut der Empfehlung als Hinweis darauf, dass elliptische 256-Bit-Kurven (P-256, X25519 und Ed25519) schwächer sein könnten als angenommen. Die NSA hat das nicht bestätigt, und keine Behörde sagt das. Wir wissen nicht, ob er recht hat. Wir erwähnen es, weil wir deshalb nicht wollten, dass irgendein Teil von Varsto allein von diesen Kurven abhängt.

## Was Varsto schon hatte

Gespeicherte Daten und die signierte Datensatzkette verlangten bereits sowohl einen klassischen als auch einen Post-Quanten-Algorithmus: Ed25519 zusammen mit ML-DSA und X25519 zusammen mit ML-KEM. Ein Angreifer musste beide brechen. Soweit bekannt, sind gespeicherte Daten also in keinem der beiden Fälle gefährdet.

## Was wir gefunden haben

Als wir das System mit der Frage durchgegangen sind, was sich noch allein auf klassische Kurven stützt, haben wir fünf Stellen gefunden:

- Signaturen von Updates
- der Transport zwischen Geräten (Peer-to-Peer)
- der Schlüsselaustausch beim Koppeln
- Erkennungssignale (Discovery-Beacons)
- die Besitzer der Plätze am Treffpunkt (Rendezvous)

Keine davon enthält gespeicherte Dateien. Sie entscheiden, ob du einem Update, einem Peer oder einem neuen Gerät vertrauen kannst, und das ist Grund genug, sie genauso zu behandeln.

## Was Format 4 ändert

Das beschreibt, was die Version enthält. Alpha-Tresore müssen neu angelegt werden, weil es keine Abwärtskompatibilität gibt.

- **Updates.** Releases und tägliche Builds tragen zwei Signaturen: Ed25519 und das hashbasierte SLH-DSA-SHAKE-256s. Der Updater installiert nichts, solange nicht beide geprüft werden können.
- **Peer-to-Peer-Verbindungen.** Sie nutzen einen hybriden Schlüsselaustausch aus X25519 und ML-KEM-1024, in reinem Rust und ohne neue native Abhängigkeit. Jede Verbindung wird zudem an den Hybridschlüssel des Geräts gebunden, sodass ein gestohlenes TLS-Zertifikat allein nicht ausreicht.
- **Größere Parameter.** ML-KEM-1024 und ML-DSA-87 ersetzen ML-KEM-768 und ML-DSA-65.
- **Austauschbare Algorithmen.** Algorithmen sind in den Datensätzen gekennzeichnet, und Geräteschlüssel lassen sich rotieren, sodass eine künftige Änderung der Algorithmen keine neuen Geräte erfordert.
- **Koppeln.** Es kommt ein ML-KEM-Austausch hinzu, und du musst sechs Wörter bestätigen.
- **Treffpunkt.** Die Besitzer der Plätze werden hybrid signiert.
- **Erkennungssignale.** Sie verwenden ein symmetrisches MAC.
- **Passphrase.** Der Standard-Speicheraufwand von Argon2id steigt auf dem Desktop auf 256 MiB.
- **Abhängigkeiten.** Eine Sicherheitswarnung zu einer Abhängigkeit wurde behoben.

## Ehrliche Grenzen

- Die verwendeten Post-Quanten-Bibliotheken (RustCrypto ml-kem, ml-dsa und slh-dsa) wurden nicht unabhängig geprüft.
- Varsto selbst ist Alpha-Software und wurde nicht unabhängig geprüft.
- HTTPS-Verbindungen zu Speicheranbietern hängen von den Servern der Anbieter ab, nicht von Varsto. Dateiinhalte werden verschlüsselt, bevor sie dein Gerät verlassen, aber die Verbindung selbst zu schützen ist Sache des Anbieters.
- Niemand kann sagen, was die Mathematik in zehn Jahren findet. Die Änderung verringert, wie stark wir von einer einzelnen Annahme abhängen. Eine Garantie ist sie nicht.

## Was du tun kannst

1. Aktualisiere auf die Version mit Format 4.
2. Lege deinen Tresor neu an. Alpha-Tresore eines früheren Formats werden nicht migriert.
3. Sag uns Bescheid, wenn du ein Problem findest. Gewöhnliche Fehler gehören auf die [Issues-Seite](https://github.com/janttsu/varsto/issues). Bei Sicherheitsproblemen folge bitte der [Sicherheitsrichtlinie](../../docs/security-policy.html) und eröffne kein öffentliches Issue.

Wir verfolgen weiter die Empfehlung, die Prüfung der Arbeiten und die Empfehlungen des NIST und schreiben erneut, wenn sich der Rat ändert.
