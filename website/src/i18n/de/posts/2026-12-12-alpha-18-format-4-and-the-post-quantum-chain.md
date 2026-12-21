---
title: Alpha.18: Format 4, die Post-Quanten-Kette und Briefe an jede Person
date: 2026-12-12
summary: Ein neues Datensatzformat mit größeren Post-Quanten-Schlüsseln, signierte Updates mit zwei Signaturen, hybride Verbindungen zwischen Geräten, Schlüsselrotation, Briefe an jede Varsto-Person, Speicherfreigabe zwischen Geräten und ein neues Rendezvous-Protokoll. Tresore von alpha.17 und älter können nicht gelesen werden, du legst also einen neuen Tresor an.
---
Bei diesem Release musst du den nächsten Abschnitt lesen, bevor du aktualisierst. Alpha.18 schreibt Datensätze in einem neuen Format, Format 4, und kann nicht lesen, was frühere Alphas geschrieben haben. Es gibt keine Migration. Die Änderungen dahinter sind die, die wir in [unserem Beitrag vom 8. Dezember](https://varsto.net/blog/2026-12-08-what-we-changed-after-the-nsa-advisory.html) beschrieben haben: dieselbe Arbeit, jetzt in einem Release mit Versions-Tag.

## Bevor du aktualisierst

- **Ein Tresor, der mit alpha.17 oder älter angelegt wurde, kann nicht geöffnet werden.** Lege einen neuen Tresor an (`varsto reset --yes`, dann `varsto init`), füge deine Ordner erneut hinzu und koppel deine Geräte erneut. Die Dateien in deinen Speichern werden nicht angetastet, und du musst nichts von Hand löschen oder herunterladen. In einer Alpha gibt es schlicht keinen Upgrade-Pfad. Das ist weiterhin keine Version für Daten, die du nicht verlieren darfst.
- **Clients von alpha.17 und älter können nicht mit dem neuen Rendezvous-Dienst sprechen**, und alpha.18 kann keinen alten Rendezvous-Server nutzen. Das Rendezvous-Protokoll hat jetzt Version 3. Wenn du einen eigenen Rendezvous-Server betreibst, aktualisiere ihn zusammen mit den Clients.
- **Updates brauchen zwei Signaturen.** Ein Release oder eine tägliche Datei, die nur eine der beiden trägt, wird abgelehnt.
- **Der alte Updater kann diese Version für dich installieren.** Unter Windows prüft eine mit dem Setup-Programm installierte Kopie einmal am Tag, ob es eine neue Version gibt, und installiert sie still, sofern du das nicht abgeschaltet hast. Auch alpha.17 tut das und sieht alpha.18 als gewöhnliches Update. Nach der Installation findet die neue Version einen Tresor von alpha.17, lehnt ihn mit einer Meldung ab und bleibt gesperrt. Deine Dateien und der Tresor auf der Platte werden nicht angetastet, aber du musst einen neuen Tresor anlegen, bevor etwas synchronisiert. Wenn du dafür noch nicht bereit bist, führe `varsto config auto-update off` aus (oder entferne in den Einstellungen die tägliche Prüfung), bevor alpha.18 dich erreicht. Anderswo aktualisierst du von Hand, und nichts ändert sich, bis du es tust.

Wenn du trotzdem einen alten Tresor mit alpha.18 öffnest, bekommst du eine klare Meldung statt eines Fehlers pro Datensatz. Sie braucht keine Passphrase und ändert nichts. Die Befehlszeile, `varsto join`, der Hintergrunddienst, die Oberfläche, das Tray und die macOS-Menüleiste sagen alle dasselbe, und die Oberfläche bietet eine Schaltfläche, um von vorn zu beginnen. Der Dienst läuft gesperrt weiter und lässt die Ordnerkopien des alten Tresors in Ruhe.

## Format 4

Signierte Datensätze tragen zwei Signaturen, Ed25519 und ML-DSA-87, und beide müssen sich prüfen lassen. Schlüssel werden mit X25519 und ML-KEM-1024 an Geräte versiegelt. Frühere Alphas nutzten die kleineren Sätze, ML-DSA-65 und ML-KEM-768. Format 4 wechselt zu den größten, was dem Rat nach den Gitter-Arbeiten entspricht. Jede Signatur und jeder versiegelte Schlüssel nennt seinen Algorithmus, und die Signatur deckt den Namen ab. Ein Leser akzeptiert genau einen Satz. Eine rein klassische Signatur, ein Datensatz von Format 3 und jeder Schlüssel, jede Signatur und jeder Chiffretext in den alten Größen werden abgelehnt.

Die Nummer des Speicherlayouts bleibt 3. Das Datensatzformat ist 4. `varsto status` nennt jetzt beides: `storage layout 3 records format 4`. Neue Schlüsseldateien nutzen Argon2id mit 256 MiB Speicher auf Computern und Servern. Telefone und bestehende Dateien behalten die Untergrenze von 64 MiB. Die [Formathinweise](../../docs/alpha-0-format.html) haben die Einzelheiten.

## Updates mit zwei Signaturen

Jede Prüfsummenliste eines Releases und jedes täglichen Builds wird zweimal signiert: mit Ed25519 (minisign) und mit SLH-DSA-SHAKE-256s, einem hashbasierten Verfahren, das weder von elliptischen Kurven noch von Gittern abhängt. `varsto update` installiert nichts, solange nicht beide gegen die im Programm eingebauten Schlüssel geprüft werden können, und der Updater der Android-App macht dasselbe. Release- und Daily-Schlüssel sind getrennt. Ein Build, der älter ist als alpha.18, prüft nur die Ed25519-Signatur. Der Schritt von einem solchen Build zu diesem ist also durch eine Signatur geschützt.

## Von Gerät zu Gerät

Geräte sprechen nur mit einem hybriden Schlüsselaustausch aus X25519 und ML-KEM-1024 miteinander. Es gibt keinen Rückfall auf einen klassischen Austausch: Ein Gerät, das ihn nicht kann, verbindet sich nicht. Jede Verbindung wird zudem an die Hybridschlüssel der Geräte gebunden, ein gestohlener Zertifikatsschlüssel allein reicht also nicht aus. Der Schlüsselaustausch nutzt einen privaten TLS-Codepunkt, deshalb sprechen ihn nur Varsto-Geräte.

Verbindungen zu Speichern und zum Rendezvous-Dienst sind anders. Varsto bietet zuerst das Standardverfahren X25519MLKEM768 an und fällt auf einen klassischen Austausch zurück, wenn der Server es nicht kann. Dateiinhalte werden verschlüsselt, bevor sie dein Gerät verlassen, aber diese Verbindung ist nur so stark, wie der Server es zulässt.

Das Koppeln behält den codebasierten Austausch (SPAKE2) bei und fügt einen einmaligen Austausch aus X25519 und ML-KEM-1024 hinzu, sodass eine aufgezeichnete Kopplung samt Code nichts mehr öffnet. Das beitretende Gerät zeigt sechs Wörter an, die seinen Namen und seine Schlüssel abdecken. Du tippst sie auf dem anbietenden Gerät ein, und es sendet nichts, bis sie übereinstimmen. `varsto pair offer --yes` gibt es aus diesem Grund nicht mehr.

Ein Gerät kann jetzt seine Schlüssel ersetzen, ohne seine Identität zu ändern (`varsto device rotate-keys --yes`). Ein neuer Datensatz, signiert mit dem neuen und dem alten Schlüssel, trägt die neuen Schlüssel. Die anderen Geräte folgen der Kette, und Verlauf, der unter dem alten Schlüssel signiert wurde, lässt sich weiterhin prüfen. In einem Tresor mit weiteren Geräten zählt die Rotation erst, nachdem ein anderes Gerät sie bestätigt hat. Rotation ist keine Wiederherstellung nach einem gestohlenen Schlüssel, denn wer den aktuellen Schlüssel besitzt, kann zuerst rotieren. Abhilfe ist, das Gerät zu entfernen.

## Briefe an jede Varsto-Person

Bisher konnte ein Brief nur an deine eigenen Geräte oder an jemanden gehen, der einen Ordner mit dir teilt. In alpha.18 gibst du einer Person einen Kontaktcode (`varsto contact card`), und ihr schreibt einander über den Rendezvous-Server, der im Code genannt ist. Ein gemeinsamer Tresor, Ordner oder Speicher ist nicht nötig. Der Server hält Briefe nur im Arbeitsspeicher, und der Absender legt einen Brief erneut ab, bis eine signierte Quittung zurückkommt.

Ein Kontakt ist unbestätigt, bis du sechs Wörter mit der Person verglichen hast. Die erste Nachricht einer fremden Person wartet in einer Quarantäne mit höchstens 20 Plätzen, bis du sie annimmst, und mit `varsto letter policy contacts|quarantine|nobody` wählst du, wer dir schreiben darf. Ein Brief ist reiner Text oder eine kleine formatierte Teilmenge, die der Empfänger erneut bereinigt: Skripte, Ereignis-Handler, Bilder und unsichere Links werden entfernt. Auf dem Telefon hat „Letters“ jetzt einen eigenen Platz in der unteren Leiste mit der Zahl ungelesener Briefe.

## Einen Speicher an ein anderes Gerät geben

Ein S3-Speicher kann jetzt an ein anderes Gerät des Tresors weitergegeben werden, ohne die Zugangsdaten erneut einzutippen. Beide Seiten können beginnen: Ein Gerät ohne den Speicher fragt danach (`varsto storage request`), oder das Gerät, das ihn hat, bietet ihn an (`varsto storage share`). Die Anfrage trägt einen einmaligen Schlüssel und sechs Wörter, die das anfragende Gerät anzeigt. Das Gerät mit den Zugangsdaten sendet sie erst, nachdem seine Person diese sechs Wörter eingetippt hat, und ihm werden die erwarteten Wörter selbst nie angezeigt, Zustimmen heißt also vergleichen, nicht durchklicken. Eine Anfrage gilt standardmäßig 30 Minuten, und eine Freigabe funktioniert einmal. Nur S3-Speicher können weitergegeben werden. Nachdem ein Gerät entfernt wurde, markiert jedes verbleibende Gerät seine Speicher, die Zugangsdaten haben, denn das entfernte Gerät könnte Zugangsdaten gehabt haben, die nur ein anderes Gerät kannte. Ersetze sie beim Anbieter und drücke dann „I have replaced them“.

## Tägliche Builds, auch auf dem Telefon

Die Android-App kann sich selbst aktualisieren. Unter Einstellungen, Updates wählst du **Release** oder **Daily**, prüfst jetzt und installierst. Die App lädt das Paket in einem nicht getakteten Netz herunter, prüft die signierte Liste, den Paketnamen, die Version und das Signaturzertifikat, wartet, bis eine laufende Synchronisierung endet, und überlässt den Rest dem Installer des Systems. Linux arm64 hat jetzt ebenfalls tägliche Builds, für die App und für den Rendezvous-Server. Tägliche Builds sind Entwicklungs-Builds. Sie sind signiert, aber nichts für Daten, die du nicht verlieren darfst.

## Rendezvous-Protokoll 3

Jede Abfrage, jedes Löschen und jeder Anspruch nennt jetzt die Art des gemeinten Platzes. Vorher konnte ein Platz einer Art unter einem Tag einen anderen verdecken oder ersetzen: Eine Vorstellung, die unter dem Tag einer Kontaktkarte geschrieben wurde, konnte die Karte verdecken und zur Bestätigung eine gefälschte anbieten. Der Server hält Karten, Briefe und Geräteplätze getrennt, ordnet alles nach Eingang statt nach der Zeit, die ein Client angibt, und teilt jeden Pool nach Client-Adresse und Netz auf, sodass wenige Adressen nicht alle Plätze belegen können. Ein Platz gehört einem Hybridschlüssel aus Ed25519 und ML-DSA-87, und Schreiben oder Löschen braucht beide Signaturen. Erkennungssignale nutzen einen MAC mit Schlüssel statt einer Ed25519-Signatur. Das ist nicht kompatibel mit älteren Clients oder Servern.

## Synchronisierung, Telefone und der Rest

Das Changelog hat die lange Liste. Die Teile, die du bemerken wirst:

- Ein Gerät, das keinen Speicher erreicht, kann über ein vollständiges Gerät des Tresors Peer-to-Peer synchronisieren und lädt seine eigenen Änderungen hoch, sobald ein Speicher wieder antwortet.
- Telefone halten Dateinamen und Änderungen in jedem Netz synchron und folgen für Blöcke der Einstellung jedes Ordners (standardmäßig nur WLAN). Die Netzregel eines Ordners kann die WLAN-Netze auflisten, die genutzt oder gemieden werden sollen.
- Ein Telefon kann einen YouTube- oder Torrent-Import für einen Computer des Tresors vormerken. `varsto import gopro` kopiert eine GoPro-Kamera über deren eigenes WLAN und überspringt Dateien, die du schon hast.
- Lange Synchronisierungen lassen zwischen Dateien andere Anfragen durch, sodass der Kamera-Upload des Telefons und die Schaltflächen nicht mehr mit „Varsto is busy“ warten. Das Leeren eines Speichers lädt so wenig wie möglich herunter.
- Seiten zeigen ihre letzten Daten, solange eine Synchronisierung die Engine hält, und die Logs lassen sich unter Android teilen, auch wenn Varsto hängt.
- Varsto ist jetzt Open Source unter der AGPL Version 3 und nur dieser, wie wir es am 30. November geschrieben haben. Releases bis alpha.17 behalten die Lizenz, unter der sie veröffentlicht wurden.

## Ehrliche Grenzen

- Nichts davon wurde unabhängig geprüft, weder Varsto noch die Bibliotheken, die es nutzt. `slh-dsa` und `spake2` sind Vorabversionen. Das Crate `ml-kem` wird ohne sein Feature `zeroize` gebaut, geheimes Schlüsselmaterial wird also nicht aus dem Speicher gelöscht, wenn es freigegeben wird.
- Der Handshake zwischen Geräten mit ML-KEM-1024 ist in Rust auf rustls mit einem privaten Codepunkt geschrieben. Er wurde nicht unabhängig verifiziert.
- HTTPS zu Speichern und zum Rendezvous-Dienst hat einen klassischen Rückfall. Der hybride Handshake zu Cloudflare R2 wurde nicht gegen den echten Endpunkt geprüft.
- Der Beacon-Schlüssel gehört dem ganzen Tresor, nicht einzelnen Geräten. `letterbox.json` wird im Klartext gespeichert, solange der Tresor gesperrt ist.
- Wenn die Lesart der NSA-Empfehlung in unserem früheren Beitrag stimmt, trägt die klassische Hälfte jedes Hybrids wenig bei, und der Schutz ruht auf der Post-Quanten-Hälfte. Niemand kann sagen, was die Mathematik in zehn Jahren findet.
- Die Schlüsselrotation ist nur für neue Schlüssel derselben Algorithmen getestet. Wir behaupten nicht, dass ein künftiger Wechsel der Algorithmen ohne neues Einrichten der Geräte funktioniert.

## Was du tun kannst

1. Entscheide, ob du automatische Updates auf Windows-Computern abschaltest, die noch einen Tresor von alpha.17 halten, wie oben beschrieben.
2. Installiere alpha.18 von der [Download-Seite](https://varsto.net/downloads/) und lege einen neuen Tresor an.
3. Koppel deine Geräte erneut und aktualisiere deinen eigenen Rendezvous-Server, falls du einen betreibst.
4. Sag uns Bescheid, wenn du ein Problem findest. Gewöhnliche Fehler gehören auf die [Issues-Seite](https://github.com/janttsu/varsto/issues). Bei Sicherheitsproblemen folge bitte der [Sicherheitsrichtlinie](../../docs/security-policy.html) und eröffne kein öffentliches Issue.
