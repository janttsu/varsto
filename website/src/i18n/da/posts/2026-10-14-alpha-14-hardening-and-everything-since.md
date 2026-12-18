---
title: Alpha.14: en sikkerhedsgennemgang, dens rettelser og alt, der er flettet ind siden alpha.13
date: 2026-10-14
summary: En sikkerhedsgennemgang på kodeniveau af hele programmet, de rettelser, den bad om, en meget hurtigere synkronisering, genoptagelige flytninger til en stak flytbare diske og de godt tyve funktioner, der havde ventet på hovedgrenen siden alpha.13.
---
Den aktuelle udgivelse er [0.0.1-alpha.18](https://varsto.net/blog/2026-12-12-alpha-18-format-4-and-the-post-quantum-chain.html). Dette indlæg beskriver en ældre udgivelse. [Downloads](https://varsto.net/downloads/) tilbyder alpha.18, og kildekoden ligger på [GitHub](https://github.com/janttsu/varsto).

Alpha.14 er den hidtil største udgivelse. Den bærer to ting: efterslæbet af funktioner, der landede på hovedgrenen efter alpha.13, og den første runde rettelser fra en sikkerhedsgennemgang, der læste hver linje i programmet med en fjendtlig lagringsplads, et fjendtligt netværk og en fjendtlig medenhed for øje.

## Sikkerhedsgennemgangen

Gennemgangen fandt de kryptografiske primitiver solide og autorisationen omkring dem mangelfuld. Alpha.14 lukker de dele, der kunne lukkes uden at ændre lagringsformatet:

- Hovedbogshændelser accepteres efter rolle: en replika må kun gøre krav på kopier, et medlem af en delt mappe må kun udtale sig om den mappe, og kontrolpunkter tages kun fra fulde enheder. En lagringsplads, der holder en batch tilbage, bliver opdaget, et skraldeobjekt under en enheds eget navn spærrer ikke længere enheden, og en tilbagekaldelse tæller kun sammen med dens signerede nøgleepoke.
- Tjenesten og peer-transporten: STUN-sidekanalen er afgrænset, browseren får en engangsstartkode i stedet for sessionstokenet, en fabrikeret forespørgsel kan ikke længere få API'et til at gå ned, Strongroom-nøgler skal matche en forpligtelse, og sikkerhedsnøglen beder om sin PIN, hemmeligheder er væk fra kommandolinjen, opdateringsprogrammet afviser forældede signerede lister, og læsninger fra lagringspladser er afgrænsede.
- Hygiejne: nøglefiler oprettes private fra første byte, tokens sammenlignes i konstant tid, nøglemateriale slettes fra hukommelsen, gendannelsesandele bærer en kontrol, og Shamir-biblioteket blev erstattet af en rettet fork.

To fund kræver et nyt lagringsformat og er ikke med i denne udgivelse: fillister og delingsepoker accepteres stadig alene på grundlag af mappenøglen, og blok-noncen kommer stadig fra klarteksten. Begge er bygget på grenene til format 2, som er den næste udgivelse. Indtil da skal du behandle delte mapper og ikke-betroede replikaer, som gennemgangen beskriver: en indehaver af en mappes nøgle kan stadig ændre, hvad den mappe viser.

## Hurtigere

Synkronisering af 50.000 små filer til en lokal lagringsplads gik fra 167 sekunder til 21; 10.000 filer fra 77 til 8,5. Uret skrives ikke længere til disk pr. fil, lagringspladser åbnes én gang pr. synkronisering, uploads fordeles pr. lagringsplads, S3-klienten undersøger én gang, om betingede skrivninger overholdes, og binærfilerne bygges med linktidsoptimering og en hurtigere allokator.

## Alt siden alpha.13

Liveaktivitet mellem enheder, bitforfaldskontrollen, hele drev til diskpuljer, sikkerhedskopier med restic, filanalyser og `varsto search`, MCP-nøgler med afgrænset omfang, genopbygning af hovedbogen, mediebevidst kontrol, diskbogføring og «den næste disk at tilslutte», guiden til gendannelsespakken, import fra git-annex, clouddrev og lokale mapper, papirkurven for hele boksen, kvoter og tømning af lagringspladser, lokale fejlsøgningslogge, originale navne, mappesikkerhed (markør, beskyttelse mod massesletning, kun-send og kun-modtag), ignoreringsregler, filmetadata, versionshistorik, QR-invitationer, portmapping på routeren, mindste ledige diskplads, hændelsesstrømmen, medlemmer med kun læseadgang, platformsregler, ændringshistorik og genoptagelige flytninger af en mappe til en stak flytbare diske én disk ad gangen.

## Kompatibilitet

Lagringsformatet er uændret, men hver enhed i en boks skal køre alpha.14: hovedbogens visningscache og postkontrollerne er ændret, og ældre enheder læser ikke det, alpha.14 skriver. Torrent-downloadfunktionen på hovedgrenen er ikke en del af denne udgivelse.
