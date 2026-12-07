---
title: Was wir nach der NSA-Empfehlung und den Gitter-Arbeiten geändert haben
date: 2026-12-03
summary: Was Anfang Dezember veröffentlicht wurde, was bestätigt ist und was nicht, welche Teile von Varsto sich nur auf klassische Kryptografie stützten und was die täglichen Builds jetzt enthalten.
---
Die ersten Dezembertage 2026 brachten zwei Nachrichten zur Kryptografie. In [unserem früheren Beitrag](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) haben wir erklärt, warum Varsto Post-Quanten-Algorithmen nutzt. Dieser Beitrag handelt davon, was wir beim Blick auf den Rest des Systems gefunden haben und was wir geändert haben. Die Änderungen sind im täglichen Build 20261206 und in späteren enthalten. Noch kein Release mit Versions-Tag enthält sie. Das nächste Release mit Versions-Tag wird sie enthalten. Es ist eine Vorsichtsmaßnahme, keine Reaktion auf einen bekannten Bruch.

## Was veröffentlicht wurde

- Am 30. November 2026 hat Anthropic [vier Arbeiten zu Gitterproblemen](https://github.com/anthropics/formal-math/tree/main/lattices) veröffentlicht. Die erste beschreibt einen Quantenalgorithmus für einige Probleme auf strukturierten Gittern. Im Titel heißt der Algorithmus „galaktisch“. Im Repository steht, dass die Ergebnisse asymptotisch sind und dass die Algorithmen für die Parametersätze von ML-KEM und ML-DSA nicht praktikabel sind.
- Am selben Tag hat die Cryptography Incident Review Group [ihre erste Einschätzung](https://cirg.org/statements/1/) dieser Ergebnisse veröffentlicht. Darin steht, dass Anthropic keine Verbesserung klassischer Angriffe auf gängige Gitter-Kryptosysteme gemeldet hat. Sie empfiehlt, den Umstieg auf Post-Quanten-Kryptografie fortzusetzen, die höchste Sicherheitsstufe zu wählen, die jede Anwendung unterstützen kann, Hybride auf unterschiedlicher Mathematik zu verwenden und Systeme so zu entwerfen, dass sich ein Verfahren schnell ersetzen lässt.
- Am 2. Dezember 2026 haben das Office of the National Cyber Director (ONCD), die NSA und die CISA eine [gemeinsame Erklärung](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) herausgegeben. Darin steht, dass amerikanische KI-Unternehmen Entdeckungen offengelegt haben, die die Sicherheit mancher eingesetzten Kryptografie betreffen, und dass die Behörden einschätzen, dass diese keine unmittelbare und weit verbreitete Bedrohung darstellen. Ein Algorithmus wird nicht genannt.
- Die NSA hat außerdem [eine Empfehlung](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) veröffentlicht. Das Dokument selbst konnten wir nicht lesen. Unsere Darstellung stützt sich auf die Passagen, die Filippo Valsorda in dem unten verlinkten Beitrag zitiert. Demnach rät die NSA den Eigentümern, Betreibern und Anbietern von Systemen der nationalen Sicherheit, den Umstieg auf Post-Quanten-Kryptografie sofort zu beschleunigen.
- In nichts, was wir gelesen haben, werden hashbasierte Signaturen oder symmetrische Bausteine wie XChaCha20-Poly1305, BLAKE3 und Argon2id genannt. Die Arbeiten handeln von Gittern, und die unten beschriebene Lesart betrifft elliptische Kurven.

## Was nicht bestätigt ist

Der Kryptograf Filippo Valsorda [liest die Empfehlung](https://words.filippo.io/nsa-advisory/) so, dass elliptische 256-Bit-Kurven (P-256, X25519 und Ed25519) wahrscheinlich gebrochen oder deutlich schwächer sind als angenommen. Das ist sein Schluss. Er nennt es ein Lesen zwischen den Zeilen. Er stützt sich auf eine Liste, die er aus der Empfehlung zitiert: Unter den Algorithmen, nach denen Betreiber suchen sollen, weil sie nicht zugelassen sind, stehen EdDSA und elliptische Kurven außer P-384 und P-521. Die gemeinsame Erklärung nennt keinen Algorithmus, und uns ist keine Behörde bekannt, die seine Lesart bestätigt hat. Wir wissen nicht, ob er recht hat. Wir erwähnen es, weil wir deshalb nicht wollten, dass irgendein Teil von Varsto allein von diesen Kurven abhängt.

Am 3. Dezember 2026 hat OpenSSH in seinem Entwicklungszweig zwei Standardwerte geändert. `ssh-keygen` erzeugt jetzt standardmäßig ECDSA-P-384-Schlüssel statt Ed25519-Schlüssel ([Commit 5b63da24](https://github.com/openssh/openssh-portable/commit/5b63da24)). Das Hybrid aus ML-DSA-44 und Ed25519 steht jetzt in der Standardreihenfolge der Signaturalgorithmen an erster Stelle, gefolgt von ECDSA P-384 ([Commit 0b47a8f6](https://github.com/openssh/openssh-portable/commit/0b47a8f6)). Die Commit-Nachrichten nennen keinen Grund. Wir führen sie nur als Änderung von Standardwerten an.

## Was Varsto schon hatte

Gespeicherte Daten und die signierte Datensatzkette verlangten bereits sowohl einen klassischen als auch einen Post-Quanten-Algorithmus: Ed25519 zusammen mit ML-DSA-65 und X25519 zusammen mit ML-KEM-768. Ein Angreifer musste beide brechen. Soweit bekannt, sind gespeicherte Daten also in keinem der beiden Fälle gefährdet.

## Was wir gefunden haben

Als wir das System mit der Frage durchgegangen sind, was sich noch allein auf klassische Kurven stützt, haben wir fünf Stellen gefunden:

- Signaturen von Updates
- der Transport zwischen Geräten (Peer-to-Peer)
- der Schlüsselaustausch beim Koppeln
- Erkennungssignale (Discovery-Beacons)
- die Besitzer der Plätze am Treffpunkt (Rendezvous)

Keine davon enthält gespeicherte Dateien. Sie entscheiden, ob du einem Update, einem Peer oder einem neuen Gerät vertrauen kannst, und das ist Grund genug, sie genauso zu behandeln.

## Was wir geändert haben

Alles Folgende ist gemergt und im täglichen Build 20261206 und in späteren enthalten, sofern eine Zeile nichts anderes sagt. Nichts Altes ist lesbar. Tresore werden neu angelegt, und es gibt keine Migration aus einem früheren Format.

- **Updates.** Die Prüfsummenliste jedes Releases und jedes täglichen Builds braucht zwei Signaturen: eine Ed25519-Signatur im minisign-Format und das hashbasierte SLH-DSA-SHAKE-256s. `varsto update` installiert nichts, solange nicht beide gegen die im Programm eingebauten Schlüssel geprüft werden können. Releases und tägliche Builds haben getrennte Schlüssel. Der Updater der Android-App prüft ebenfalls beide Signaturen. Er wurde nach Build 20261206 gemergt und kommt daher mit den Builds nach diesem. Ein Build, der älter ist als diese Änderungen, prüft weiterhin nur Ed25519. Das erste Update von einem solchen Build ist also durch eine Signatur geschützt.
- **Peer-to-Peer-Verbindungen.** Geräte sprechen nur mit einem hybriden Schlüsselaustausch aus X25519 und ML-KEM-1024 miteinander, in reinem Rust und ohne neue native Abhängigkeit. Es gibt keinen Rückfall auf einen klassischen Austausch. Jede Verbindung wird zudem an die Hybridschlüssel der Geräte gebunden: Jede Seite signiert einen Wert, der für die Verbindung einmalig ist, und nichts wird ausgeliefert, bevor die Signatur geprüft ist. Ein gestohlener Zertifikatsschlüssel allein reicht also nicht aus.
- **Größere Parameter.** Format 4 nutzt ML-KEM-1024 und ML-DSA-87 anstelle von ML-KEM-768 und ML-DSA-65. Das folgt dem Rat, die höchste Sicherheitsstufe zu wählen.
- **Algorithmus-Kennzeichen.** Jede Signatur und jeder versiegelte Schlüssel nennt seinen Algorithmus, und die Signatur deckt den Namen ab. Heute akzeptiert ein Leser genau einen Satz: Ed25519 mit ML-DSA-87 und X25519 mit ML-KEM-1024. Alles andere wird abgelehnt, auch rein klassische Algorithmen und der Satz von Format 3.
- **Schlüsselrotation.** Ein Gerät kann seine Schlüssel ersetzen und seine Identität behalten. In einem Tresor mit weiteren Geräten zählt die Rotation erst, nachdem ein anderes Gerät sie bestätigt hat. Getestet ist nur die Rotation auf neue Schlüssel derselben Algorithmen. Wir behaupten nicht, dass ein künftiger Wechsel der Algorithmen ohne neues Einrichten der Geräte funktioniert.
- **Koppeln.** Das Koppeln behält den codebasierten Austausch (SPAKE2) bei und fügt einen einmaligen Austausch aus X25519 und ML-KEM-1024 hinzu. Das beitretende Gerät zeigt sechs Wörter an. Du musst sie auf dem anbietenden Gerät eintippen, bevor es etwas sendet.
- **Treffpunkt.** Ein Platz gehört einem Hybridschlüssel, Ed25519 mit ML-DSA-87. Schreiben und Löschen brauchen beide Signaturen. Das ist Rendezvous-Protokoll 2. Ältere Clients und Server funktionieren damit nicht.
- **Erkennungssignale.** Sie tragen einen symmetrischen MAC (BLAKE3 mit Schlüssel) unter einem aus dem Tresorschlüssel abgeleiteten Schlüssel, statt einer Ed25519-Signatur.
- **Passphrase.** Neue Schlüsseldateien auf Desktops und Servern nutzen Argon2id mit 256 MiB Speicher und drei Durchgängen. Telefone nutzen 64 MiB, das ist auch der niedrigste Wert, den Varsto akzeptiert.
- **Abhängigkeiten.** `ed25519-dalek` ist jetzt Version 3 und `curve25519-dalek` Version 5.1. Damit ist die Sicherheitswarnung [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) behoben.

## Ehrliche Grenzen

- Wenn Valsorda recht hat, trägt die klassische Hälfte jedes Hybrids wenig bei. Der Schutz ruht dann auf der Post-Quanten-Hälfte: ML-KEM-1024, ML-DSA-87 und bei Updates SLH-DSA.
- Die verwendeten Post-Quanten-Bibliotheken wurden nicht unabhängig geprüft: RustCrypto `ml-kem` 0.3.2, `ml-dsa` 0.1.1 und `slh-dsa` 0.2.0-rc.5. Zwei unserer kryptografischen Abhängigkeiten sind Vorabversionen: `slh-dsa` 0.2.0-rc.5 und `spake2` 0.5.0-pre.0, das das Koppeln nutzt.
- Varsto selbst ist Alpha-Software. Eine externe Prüfung von Varsto gibt es nicht.
- Die symmetrische Kryptografie ist unverändert: XChaCha20-Poly1305, BLAKE3 und Argon2id.
- Schlüsselrotation ist keine Wiederherstellung nach einem gestohlenen Schlüssel. Wer den aktuellen Schlüssel besitzt, kann zuerst rotieren. Abhilfe ist, das Gerät zu entfernen. Ein Tresor mit nur einem Gerät hat kein anderes Gerät, das eine Rotation bestätigen könnte, die Bestätigung schützt ihn also nicht.
- Der Peer-to-Peer-Schlüsselaustausch nutzt einen privaten TLS-Codepunkt. Es ist keine Standardgruppe, und nur Varsto-Geräte sprechen ihn.
- Bei HTTPS-Verbindungen zu Speicheranbietern und zum Rendezvous-Dienst bietet Varsto zuerst die hybride Standardgruppe X25519MLKEM768 an. Unterstützt der Server sie nicht, fällt die Verbindung auf einen klassischen Schlüsselaustausch zurück. Dateiinhalte werden verschlüsselt, bevor sie dein Gerät verlassen, aber die Verbindung selbst ist nur so stark, wie der Server es zulässt.
- Niemand kann sagen, was die Mathematik in zehn Jahren findet. Die Änderung verringert, wie stark wir von einer einzelnen Annahme abhängen. Eine Garantie ist sie nicht.

## Was du tun kannst

1. Installiere den täglichen Build 20261206 oder einen späteren von der [Seite der täglichen Builds](../daily/index.html) oder warte auf das nächste Release mit Versions-Tag. Tägliche Builds sind Entwicklungs-Builds und nichts für Daten, die du nicht verlieren darfst.
2. Lege deinen Tresor neu an. Tresore eines früheren Formats können nicht gelesen werden und werden nicht migriert.
3. Sag uns Bescheid, wenn du ein Problem findest. Gewöhnliche Fehler gehören auf die [Issues-Seite](https://github.com/janttsu/varsto/issues). Bei Sicherheitsproblemen folge bitte der [Sicherheitsrichtlinie](../../docs/security-policy.html) und eröffne kein öffentliches Issue.

Wir verfolgen weiter die Empfehlung, die Prüfung der Arbeiten und die Empfehlungen des NIST und schreiben erneut, wenn sich der Rat ändert.
