---
title: Alpha.8: en hovedbog, der holder sig lille, enheder, der kan fjernes, og telefoner, der ikke gemmer noget i klartekst
date: 2026-10-09
summary: Hovedbogen lister nu kun det nye, har en mellemlagret visning og beskærer sig selv bag signerede kontrolpunkter; enheder kan fjernes med nye nøgler til alt, der skrives bagefter; telefoner gemmer krypterede mapper som krypterede blokke; og brugerfladen viser, hvor dine data er, og hvordan peer-to-peer-trafikken løber.
---
Alpha.8 kom ud af en lang dags brug af alpha.7 på en Mac, en Linux-skrivebordsmaskine og en Samsung-telefon og af spørgsmålet om, hvad der sker med designet efter nogle års brug.

## En hovedbog, der holder sig lille

Hver enhed fører en signeret, krypteret log over fakta: hvilken blok den gemte hvor, hvilken kopi den kontrollerede, hvilken filliste den udgav. Indtil nu blev hver post liggende for evigt som sit eget objekt på hver lagringsplads, og hver synkronisering listede dem alle. Nu lister en synkronisering kun det nye, enheden holder en mellemlagret, krypteret visning i stedet for at afspille alt igen, én synkronisering skriver én batch, og hver enhed skriver jævnligt et signeret kontrolpunkt. Når alle dine enheder har kvitteret for et kontrolpunkt, slettes batchene bag det, bortset fra de sidste få, så en enhed, der er gendannet fra en gammel sikkerhedskopi, stadig bliver opdaget. I en testboks med 20.000 batches gik en synkronisering uden noget nyt fra 668 ms til 28 ms (dengang), og hovedbogen på lagringspladsen fra 171 MB til 5 MB. Siden [Sådan virker det](../how-it-works/) forklarer hovedbogen.

## At fjerne en enhed

En mistet telefon eller en bærbar, du ikke længere bruger, kan fjernes fra enhver anden enhed (Indstillinger eller Peers, «Fjern…», eller `varsto device revoke`). Dens senere poster ignoreres, dine enheder afviser dens forbindelser, og boksen skifter til nye nøgler, som kun dine tilbageværende enheder modtager, så intet, der skrives bagefter, kan åbnes med det, den fjernede enhed har. Du kan også beordre den til at slette sig selv, næste gang den når en lagringsplads. Enhedslisten viser hver enheds system, model, Varsto-version og seneste synkronisering.

## Telefoner holder krypterede mapper krypterede

En mappe, der opbevares «krypteret på denne telefon», rummer nu kun krypterede blokke, de samme bytes som dine lagringspladser har. Selektiv synkronisering virker som alle andre steder; filer vises i appens egen fremviser, dekrypteret i hukommelsen, og gives kun videre til en anden app, når du beder om det, som en midlertidig kopi, der fjernes, når boksen låses. Android kan sende nye fotos og videoer til en mappe, du selv vælger.

## At se, hvad der sker

- **Hvor dine data er**: et diagram fra mapper til lagringspladser og enheder, der viser, hvor mange kopier alt har.
- **Peer-to-peer-trafik**: hvilken enhed der sender hvad til hvilken, over hvilken vej og med hvilken hastighed.
- **Automatisk kontrol**: en anden enhed læser dine blokke igen efter en tidsplan, så en lagringsregel som «kontrolleret inden for 30 dage» holder af sig selv.
- Knapper viser straks, at noget er startet, og downloads viser deres fremdrift.

## Og mere

Strongroom-mapper kan konverteres fra eksisterende og får en ekstra sikkerhedsnøgle som reserve; lagringspladser kan fjernes, efter at deres blokke er kopieret derhen, hvor det er nødvendigt; mapper kan frakobles eller fjernes fra boksen, og topniveaunavne er entydige; transferrer-diske kan få en målenhed; lagringspriser indgår i omkostningsoverslag og frigørelse af ubrugte filer med ét klik; assistenten (MCP) kan aldrig slette eller overskrive filer; og på Linux installerer første start Varsto for din bruger med en baggrundstjeneste, der også holder synkroniseringen i gang for kommandolinjebrugere.

## Stadig alpha

Kryptografien er ikke auditeret, formatet kan stadig ændre sig, og en fejl kan ødelægge data. Brug testdata, og behold dine egne sikkerhedskopier.
