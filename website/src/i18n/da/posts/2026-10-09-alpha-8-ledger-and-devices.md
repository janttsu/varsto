---
title: Alpha.8: en hovedbog, der ikke vokser sig stor, enheder, der kan fjernes, og telefoner, der ikke gemmer noget i klartekst
date: 2026-10-09
summary: Hovedbogen lister nu kun det nye, har en visning i en cache og beskærer sig selv bag signerede checkpoints. Enheder kan fjernes, og alt, der gemmes bagefter, får nye nøgler. Telefoner gemmer krypterede mapper som krypterede blokke. Og brugerfladen viser, hvor dine data ligger, og hvordan peer-to-peer-trafikken løber.
---
Alpha.8 er blevet til efter en lang dags brug af alpha.7 på en Mac, en stationær Linux-computer og en Samsung-telefon, og efter at vi spurgte os selv, hvad der sker med designet efter nogle års brug.

## En hovedbog, der ikke vokser sig stor

Hver enhed fører en signeret, krypteret log over, hvad der er sket: hvilken blok den har gemt hvor, hvilken kopi den har verificeret, og hvilken filliste den har sendt. Indtil nu blev hver post liggende for altid som sit eget objekt på hver lagringsplads, og hver synkronisering listede dem alle. Nu lister en synkronisering kun det nye, enheden har en krypteret visning i en cache i stedet for at gennemgå alt forfra, én synkronisering skriver én batch, og hver enhed skriver jævnligt et signeret checkpoint. Når alle dine enheder har kvitteret for et checkpoint, slettes batchene bag det. De seneste få beholdes, så en enhed, der er gendannet fra en gammel sikkerhedskopi, stadig bliver opdaget. I en testboks med 20.000 batches gik en synkronisering uden noget nyt fra 668 ms til 28 ms (på det tidspunkt), og hovedbogen på lagringspladsen gik fra 171 MB til 5 MB. Siden [Sådan virker det](../how-it-works/) forklarer hovedbogen.

## Fjern en enhed

En mistet telefon eller en bærbar, du ikke længere bruger, kan fjernes fra en af dine andre enheder (Indstillinger eller Peers, »Fjern…«, eller `varsto device revoke`). Enhedens senere poster ignoreres, dine enheder afviser forbindelser fra den, og boksen skifter til nye nøgler, som kun dine tilbageværende enheder får. Derfor kan intet, der gemmes bagefter, åbnes med det, den fjernede enhed har. Du kan også give den en sletteordre, så den sletter sine data, næste gang den når en lagringsplads. Enhedslisten viser hver enheds system, model, Varsto-version og seneste synkronisering.

## Telefoner gemmer krypterede mapper krypteret

En mappe, der opbevares »krypteret på denne telefon«, indeholder nu kun krypterede blokke, de samme bytes, som ligger på dine lagringspladser. Selektiv synkronisering virker som alle andre steder. Filer vises i appens egen fremviser, dekrypteret i hukommelsen, og de gives kun videre til en anden app, når du beder om det, som en midlertidig kopi, der fjernes, når boksen låses. På Android kan nye fotos og videoer uploades til en mappe, du selv vælger.

## Se, hvad der sker

- **Hvor dine data ligger**: et diagram fra mapper til lagringspladser og enheder, der viser, hvor mange kopier der er af alt.
- **Peer-to-peer-trafik**: hvilken enhed der sender hvad til hvem, ad hvilken vej og med hvilken hastighed.
- **Automatisk verificering**: en anden enhed læser dine blokke igen efter en tidsplan, så en lagringsregel som »verificeret inden for 30 dage« bliver opfyldt af sig selv.
- Knapper viser med det samme, at noget er gået i gang, og downloads viser, hvor langt de er.

## Og mere

Eksisterende mapper kan laves om til Strongroom-mapper, og Strongroom-mapper får en ekstra sikkerhedsnøgle som reservenøgle. Lagringspladser kan fjernes, når deres blokke er kopieret derhen, hvor der er brug for dem. Mapper kan frakobles eller fjernes fra boksen, og navne på øverste niveau er entydige. Overførselsdiske kan få en modtagerenhed. Priserne på lagringspladser bruges til omkostningsoverslag og til at frigøre inaktive filer med ét klik. Assistenten (MCP) kan aldrig slette eller overskrive filer. Og på Linux installerer den første start Varsto for din bruger med en baggrundstjeneste, så synkroniseringen også kører videre for dem, der bruger kommandolinjen.

## Stadig en alfaversion

Kryptografien er ikke gennemgået af uafhængige, formatet kan stadig ændre sig, og en fejl kan ødelægge data. Brug testdata, og hav dine egne sikkerhedskopier.
