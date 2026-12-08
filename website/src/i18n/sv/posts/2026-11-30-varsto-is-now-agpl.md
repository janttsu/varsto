---
title: Varsto har nu öppen källkod, under AGPL
date: 2026-11-30
summary: Från i dag är Varstos kod licensierad under GNU AGPL-3.0, med några tilläggsvillkor. Äldre versioner stannar under den PolyForm Shield-licens de kom med.
---
Hittills hade Varsto synlig källkod. Du kunde läsa koden, bygga den och använda den, men PolyForm Shield-licensen den använde är ingen licens för öppen källkod: den tillät inte att du gjorde en produkt som konkurrerar med Varsto. Från i dag är koden licensierad under [GNU Affero General Public License, version 3](../../docs/licence.html) (`AGPL-3.0-only`), med några tilläggsvillkor som beskrivs nedan.

Det här gäller koden från och med den här ändringen. Versioner som publicerades före den, alpha.17 och tidigare, stannar under PolyForm Shield License 1.0.0, som de gavs ut under.

## Varför

Varsto förvarar människors filer. Sådan programvara bör vara öppen: vem som helst ska kunna läsa den, granska den, ändra den och hålla den vid liv, utan att först fråga projektet. En licens för öppen källkod säger det tydligare än en med bara synlig källkod.

AGPL håller också förbättringar öppna. Den som bygger vidare på Varsto och ger resultatet till andra måste ge dem källkoden också. På så sätt kan en rättning som görs i en fork hitta tillbaka till alla andra.

## Vad AGPL betyder för dig

- **Att använda Varsto** är gratis, till vad som helst, privat eller i ett företag. Inget ändras för dig om du bara använder det.
- **Att ändra det för eget bruk** är också gratis. Du behöver inte publicera ändringar som du behåller själv.
- **Att ge en ändrad version till andra**, som nedladdning eller app, betyder att du också ger dem källkoden, under samma licens.
- **Att köra en ändrad version som nätverkstjänst** för andra, till exempel en tillhandahållen synkroniserings- eller mötestjänst, betyder att du erbjuder användarna källkoden till det du kör. Det är den del som skiljer AGPL från den vanliga GPL:en.

## Tilläggsvillkoren

AGPL låter ett projekt lägga till några slags egna villkor (avsnitt 7). Varsto lägger till fyra, i [LICENSE-ADDITIONAL-TERMS.md](../../docs/licence-additional-terms.html):

- **En rad med upphovsangivelse.** En ändrad version behåller raden "Based on Varsto, https://github.com/janttsu/varsto" bland sina juridiska meddelanden, till exempel i `--version` eller på en Om-sida. En rad text, ingen logotyp.
- **Markerad som ändrad.** En ändrad version måste markeras som annorlunda än originalet, så att ingen tar den för Varsto.
- **App Store.** Apples villkor för App Store går dåligt ihop med GPL-familjen. Efter Signals exempel från 2016 ger Varsto ett uttryckligt tillstånd att distribuera det via App Store, så länge allt annat i AGPL följs, källkoden inräknad. Det gör att iOS-appen kan finnas där, och forkar också.
- **Inga varumärkesrättigheter.** Licensen gäller koden, inte namnet eller logotypen. [Varumärkespolicyn](../../docs/trademark.html) säger hur namnet får användas.

Villkoren är skrivna av projektet, inte av en jurist. De har inte granskats av någon jurist ännu och kan komma att förfinas.

## Bidrag

Bidrag är välkomna, under AGPL och tilläggsvillkoren. Med en pull request godkänner du också ett kort [licensavtal för bidragsgivare](../../docs/cla.html): du behåller upphovsrätten till det du skrev, och du ger projektet en licens att använda det, även under andra villkor, så att det till exempel kan publicera apparna i App Store. Det räcker att skriva "I agree to CLA.md" i pull requesten.

## Skicka tillbaka det

Licensen kräver att källkoden finns tillgänglig. Den kan inte kräva att du skickar tillbaka dina förbättringar, så det här är i stället en önskan: om du rättar något eller gör Varsto bättre, öppna gärna en pull request eller ett ärende på [GitHub](https://github.com/janttsu/varsto). Alla som använder Varsto får nytta av det, du också, nästa gång du uppdaterar.
