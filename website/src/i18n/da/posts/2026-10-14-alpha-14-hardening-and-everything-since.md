---
title: Alpha.14: en sikkerhedsgennemgang, rettelserne efter den og alt, der er kommet til siden alpha.13
date: 2026-10-14
summary: En sikkerhedsgennemgang af hele programmet på kodeniveau, de rettelser, den gav anledning til, en meget hurtigere synkronisering, flytninger til en stak flytbare diske, der kan genoptages, og de godt tyve funktioner, der har ventet på hovedgrenen siden alpha.13.
---
Den aktuelle udgivelse er [0.0.1-alpha.18](https://varsto.net/blog/2026-12-12-alpha-18-format-4-and-the-post-quantum-chain.html). Dette indlæg beskriver en ældre udgivelse. Under [Downloads](https://varsto.net/downloads/) ligger alpha.18, og kildekoden ligger på [GitHub](https://github.com/janttsu/varsto).

Alpha.14 er den hidtil største udgivelse. Den indeholder to ting: de funktioner, der har hobet sig op på hovedgrenen efter alpha.13, og den første runde rettelser efter en sikkerhedsgennemgang, hvor hver linje i programmet blev læst med en fjendtlig lagringsplads, et fjendtligt netværk og en fjendtlig enhed i samme boks for øje.

## Sikkerhedsgennemgangen

Gennemgangen viste, at de kryptografiske primitiver er solide, men at autorisationen omkring dem var mangelfuld. Alpha.14 lukker de huller, der kunne lukkes uden at ændre lagringsformatet:

- Hændelser i hovedbogen accepteres efter rolle: en replika må kun melde om kopier, et medlem af en delt mappe må kun udtale sig om den mappe, og checkpoints accepteres kun fra fulde enheder. Det bliver opdaget, hvis en lagringsplads holder en batch tilbage, et skrammelobjekt under en enheds eget navn spærrer ikke længere enheden, og en tilbagekaldelse tæller kun sammen med sin signerede nøgleepoke.
- Tjenesten og peer-transporten: STUN-sidekanalen har fået grænser, browseren får en startkode til engangsbrug i stedet for sessionstokenet, en særligt udformet forespørgsel kan ikke længere få API'et til at gå ned, Strongroom-nøgler skal passe til et commitment, og sikkerhedsnøglen beder om sin pinkode, hemmeligheder er væk fra kommandolinjen, opdateringsprogrammet afviser forældede signerede lister, og læsninger fra lagringspladser har fået grænser.
- Hygiejne: nøglefiler oprettes som private fra første byte, tokens sammenlignes i konstant tid, nøglemateriale slettes fra hukommelsen, gendannelsesandele har en indbygget kontrol, og Shamir-biblioteket er erstattet af en rettet fork.

To fund kræver et nyt lagringsformat og er ikke med i denne udgivelse: fillister og delingsepoker accepteres stadig alene på grundlag af mappenøglen, og biddens nonce udledes stadig af klarteksten. Begge dele er bygget på grenene til format 2, som bliver den næste udgivelse. Indtil da skal du betragte delte mapper og replikaer uden nøgle sådan, som gennemgangen beskriver dem: den, der har nøglen til en mappe, kan stadig ændre, hvad mappen viser.

## Hurtigere

Synkronisering af 50.000 små filer til en lokal lagringsplads gik fra 167 sekunder til 21, og 10.000 filer fra 77 til 8,5. Uret skrives ikke længere til disken for hver fil, lagringspladser åbnes én gang pr. synkronisering, uploads kører parallelt pr. lagringsplads, S3-klienten undersøger én gang, om betingede skrivninger bliver respekteret, og programmerne bygges med linktidsoptimering og en hurtigere allokator.

## Alt siden alpha.13

Liveaktivitet mellem enheder, bitforfaldskontrollen, hele drev til diskpuljer, sikkerhedskopier med restic, filanalyser og `varsto search`, MCP-nøgler med afgrænset adgang, genopbygning af hovedbogen, verificering, der tager hensyn til mediet, diskbogføring og »den næste disk, der skal tilsluttes«, guiden til gendannelsespakken, import fra git-annex, skydrev og lokale mapper, papirkurven for hele boksen, kvoter på og tømning af lagringspladser, lokale fejlsøgningslogfiler, originale navne, mappesikkerhed (markør, beskyttelse mod massesletning, kun afsendelse og kun modtagelse), ignoreringsregler, filmetadata, versionshistorik, QR-invitationer, portmapping i routeren, mindste ledige diskplads, hændelsesstrømmen, medlemmer, der kun kan læse, platformsregler, ændringshistorik og flytning af en mappe til en stak flytbare diske, én disk ad gangen, som kan genoptages.

## Kompatibilitet

Lagringsformatet er uændret, men alle enheder i en boks skal køre alpha.14. Cachen med hovedbogsvisningen og kontrollen af poster er ændret, og ældre enheder kan ikke læse det, alpha.14 skriver. Funktionen til download af torrents på hovedgrenen er ikke med i denne udgivelse.
