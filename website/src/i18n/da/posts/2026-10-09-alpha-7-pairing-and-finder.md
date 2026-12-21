---
title: Alpha.7: parring med en kode, handlinger i Finder og en rigtig vej gennem NAT
date: 2026-10-09
summary: Enheder parres nu i brugerfladen med en engangskode, i Finder kan du hente en pladsholder eller frigøre plads med et højreklik, macOS-appen installeres fra et diskbillede, enheder når hinanden gennem NAT, og flytbare diske kan samles i en pulje.
---
Alpha.7 er først og fremmest resultatet af en dags brug af alfaversionen på rigtige enheder: en Samsung-telefon, en Mac og en testbucket. Hvert afsnit nedenfor begyndte som noget, der ikke virkede, som det skulle.

## Par en enhed med en kode

Før skulle du kopiere en boksnøgle på 64 tegn og indtaste indstillingerne for en lagringsplads, som begge enheder kan nå, for at tilføje en enhed. Nu viser den enhed, der allerede har boksen, **Tilføj en enhed** under Enheder: en kode på ni cifre, der virker én gang og i ti minutter. På den nye enhed vælger du **Par med din anden enhed** og skriver koden, et navn og en adgangssætning. Mere skal der ikke til.

De to enheder finder hinanden på det lokale netværk og kører SPAKE2 med koden som nøgle (et forkert gæt kan ikke efterprøves offline, og efter tre forkerte koder lukkes tilbuddet). De bekræfter nøglen i begge retninger, og først derefter sendes boksnøglen sammen med indstillingerne for lagringspladserne og deres hemmeligheder, forseglet med den fælles nøgle. Den nye enhed sluttes til boksen gennem den første lagringsplads, den kan nå. Hvis den ikke bliver fundet på netværket, virker den adresse, der står under koden, også. Det samme forløb findes på kommandolinjen: `varsto pair offer` og `varsto pair join`.

## Finder kender pladsholdere

På macOS kan du højreklikke på filer og vælge **Download with Varsto** eller **Free up space with Varsto**, og du kan dobbeltklikke på en pladsholder for at hente filen og åbne den. Varsto frigør kun plads, hvis hver blok ligger på en lagringsplads, *og* filen på disken er den version, der blev synkroniseret. Før denne udgivelse kunne en fil, der var redigeret efter den seneste synkronisering, blive erstattet af sin pladsholder. Downloaden til macOS er nu et diskbillede: åbn det, og træk Varsto over i Programmer.

## Enheder når hinanden gennem NAT

Før virkede peer-to-peer-overførsel på det lokale netværk og gennem videresendte porte. Nu finder enhederne deres offentlige adresse med STUN og kommer gennem NAT med hole punching over QUIC med et certifikat, der er fastlåst pr. enhed. Lykkes det ikke, videresendes trafikken gennem en af dine egne enheder, der kan nås. Det er testet mellem et hjemmenetværk og en skymaskine bag sin egen NAT, i begge retninger, og med UDP blokeret for at tvinge trafikken gennem relæet.

## Puljer af flytbare diske

En lagringsplads kan være en pulje af flytbare diske. Varsto fylder dem efter ledig plads og holder en reserve fri, ved, hvilken disk hver blok ligger på, beder dig tilslutte en bestemt disk, når der er brug for den, og tæller en offlinedisk som en kopi, sådan som den så ud ved sidste kontrol.

## Mindre ting

- Lagringsregler redigeres for alle mapper i én tabel på computeren, og hele reglen og begrundelserne for den kan ses.
- På en telefon kan du tilføje filer og undermapper, åbne en fil i en anden app eller dele den og have en mappe liggende som almindelige filer i telefonens interne lager i stedet for krypteret.
- I fildetaljerne står der, om denne enhed har filen, og hvilke lagringspladser den ligger på.
- Vinduet følger med, når en pause eller en synkronisering startes fra menulinjen.
- Når en enhed sluttes til boksen, kan du bruge både de 24 gendannelsesord og hex-nøglen.

## Stadig en alfaversion

Advarslen på hver side gælder stadig: kryptografien er ikke gennemgået af uafhængige, formatet kan stadig ændre sig, og en fejl kan ødelægge data. Brug testdata, og hav dine egne sikkerhedskopier.
