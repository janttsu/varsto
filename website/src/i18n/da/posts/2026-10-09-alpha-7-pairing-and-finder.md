---
title: Alpha.7: par enheder med en kode, Finder-handlinger og en rigtig NAT-vej
date: 2026-10-09
summary: Enheder parres nu fra brugerfladen med en engangskode, Finder kan hente en pladsholder eller frigøre plads med et højreklik, macOS-appen installeres fra et diskbillede, enheder når hinanden gennem NAT, og flytbare diske kan danne en pulje.
---
Alpha.7 er mest resultatet af en dags brug af alpha-versionen på rigtige enheder: en Samsung-telefon, en Mac og en testbucket. Hvert afsnit nedenfor begyndte som noget, der ikke virkede, som det skulle.

## Par en enhed med en kode

At tilføje en enhed betød tidligere at kopiere en boksnøgle på 64 tegn og skrive indstillingerne for en lagringsplads, som begge enheder kan nå. Nu viser den enhed, der allerede har boksen, **Tilføj en enhed** under Enheder: en kode på ni cifre, der virker én gang og i ti minutter. På den nye enhed vælger du **Par med din anden enhed**, skriver koden, et navn og en adgangssætning, og så er det det hele.

De to enheder finder hinanden på det lokale netværk, kører SPAKE2 med koden som nøgle (et forkert gæt kan ikke kontrolleres offline, og tre forkerte koder lukker tilbuddet), bekræfter nøglen i begge retninger, og først derefter rejser boksnøglen, sammen med lagringsindstillingerne og deres hemmeligheder, forseglet under den fælles nøgle. Den nye enhed tilslutter sig gennem den første lagringsplads, den kan nå. Hvis den ikke findes på netværket, virker adressen, der vises under koden, også. Det samme forløb findes på kommandolinjen: `varsto pair offer` og `varsto pair join`.

## Finder kender pladsholdere

På macOS kan du højreklikke på filer for **Download with Varsto** eller **Free up space with Varsto** og dobbeltklikke på en pladsholder for at hente filen og åbne den. Frigørelse af plads afvises, medmindre hver blok ligger på en lagringsplads, *og* filen på disken er den version, der blev synkroniseret; før denne udgivelse kunne en fil, der var redigeret efter den sidste synkronisering, blive erstattet af sin pladsholder. macOS-downloaden er nu et diskbillede: åbn det, og træk Varsto til Programmer.

## Enheder når hinanden gennem NAT

Peer-to-peer-overførsel virkede tidligere på det lokale netværk og gennem videresendte porte. Nu finder enhederne deres offentlige adresse via STUN, laver hul gennem NAT over QUIC med et certifikat, der er fastlåst pr. enhed, og falder tilbage til at bruge en af dine egne tilgængelige enheder som relæ. Det blev testet mellem et hjemmenetværk og en skymaskine bag sin egen NAT, begge veje, og med UDP blokeret for at gennemtvinge relæet.

## Puljer af flytbare diske

En lagringsplads kan være en pulje af flytbare diske: Varsto fylder dem efter ledig plads med en reserve, ved, hvilken disk der har hvilken blok, beder dig tilslutte en bestemt disk, når den skal bruge en, og tæller en offline disk som en kopi pr. dens seneste kontrol.

## Mindre ting

- Lagringsregler redigeres for alle mapper i én tabel på skrivebordet, og den fulde regel og dens begrundelser er synlige.
- På en telefon kan du tilføje filer og undermapper, åbne en fil i en anden app eller dele den og beholde en mappe som almindelige filer i intern lagring i stedet for krypteret.
- Fildetaljerne siger, om denne enhed har filen, og hvilke lagringspladser der har den.
- Vinduet følger en pause eller en synkronisering, der er startet fra menulinjen.
- Tilslutning accepterer både de 24 gendannelsesord og hex-nøglen.

## Stadig alpha

Advarslen på hver side gælder stadig: kryptografien er ikke auditeret, formatet kan stadig ændre sig, og en fejl kan ødelægge data. Brug testdata, og behold dine egne sikkerhedskopier.
