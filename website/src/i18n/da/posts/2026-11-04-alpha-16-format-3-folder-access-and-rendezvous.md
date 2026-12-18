---
title: Alpha.16: lagringsformat 3, mappeadgang efter godkendelse og en rendezvous-tjeneste
date: 2026-11-04
summary: Et nyt lagringsformat med en hovedbog på pakkeniveau, signerede poster og gendannelsesord, så eksisterende bokse skal oprettes igen; mapper åbnes for en enhed efter en ejers godkendelse; enheder finder hinanden via en valgfri rendezvous-tjeneste; tilslutning og medlemsændringer virker offline; og import fra torrents og YouTube.
---
Den aktuelle udgivelse er [0.0.1-alpha.18](https://varsto.net/blog/2026-12-12-alpha-18-format-4-and-the-post-quantum-chain.html). Dette indlæg beskriver en ældre udgivelse. [Downloads](https://varsto.net/downloads/) tilbyder alpha.18, og kildekoden ligger på [GitHub](https://github.com/janttsu/varsto).

Alpha.16 ændrer lagringsformatet igen. Det er det vigtigste at vide, før du opdaterer: bokse, der er lavet med alpha.15 eller tidligere, kan ikke åbnes med denne version og skal oprettes igen. Resten af udgivelsen er en lang liste af ændringer i, hvordan enheder tilslutter sig, finder hinanden og klarer et dårligt netværk, en ny Import-side og et stort sæt rettelser og hærdning fra en gennemgang af det nye format.

## Sådan opretter du en boks igen

Der er ingen migrering. Alpha.16 afviser en ældre boks, når den åbnes, eller når en enhed tilslutter sig gennem dens lagringsplads, og meddelelsen siger, hvad du skal gøre. Alpha.15 afviser en format 3-boks på samme måde, så de to versioner kan ikke dele en boks i nogen af retningerne. Alle enheder i en boks skal køre alpha.16. Behold dine filer, hvor de er, og gør så følgende:

1. Gem alpha.15-programmet, hvis du kan få brug for at læse den gamle boks.
2. `varsto reset --yes` på enheden, derefter `varsto init`. Den udskriver et sæt med to ordlister: boksordene og, nyt i format 3, gendannelsesordene. Gem begge.
3. Tilføj lagringspladserne igen, tilføj mapperne (her bliver du bedt om gendannelsesordene), og synkroniser.

## Android: afinstaller den gamle APK først

Android-pakken er nu en udgivelsessigneret APK (`varsto-<version>-android.apk`), ikke en debug-build, så en senere udgivelse installeres oven på den som en opdatering. Den er signeret med en ny nøgle. En installation af en tidligere debug-APK (alpha.15 eller en ældre daglig build) kan ikke opdateres til den: Android afviser opdateringen. Afinstaller den gamle app først, og installer derefter den nye. Afinstallation fjerner den pågældende enheds kopi af boksen, så sørg for, at boksen har en anden enhed eller en lagringsplads, før du gør det. Den daglige Android-download forbliver en debug-build under navnet `varsto-daily-android-debug.apk`.

## Lagringsformat 3

Format 3 er beskrevet i afsnit 77 i specifikationen og i designdokumentet for format 3. Det, det ændrer for en bruger:

- Hovedbogen opregner ikke længere alle blokke. Den gør krav på pakker i nogle få faste størrelser (256 KiB til 64 MiB, udfyldt), så en lagringsplads ser størrelsesklasser og ikke, hvor mange blokke eller filer der er.
- Hvert udgivet objekt bortset fra en pakke er en signeret post, der navngiver den nøgle, den er forseglet med. Manifester, papirkurvslister og øjebliksbilleder er en base plus små deltaer, og hver mappe har et signeret blokkort pr. skrivende enhed.
- En mappenøgle når kun en enhed som en tildeling, som en ejer har godkendt. En enhed, der tilslutter sig med boksordene, ser mappenavne og har intet indhold; den beder om adgang med `varsto folder request`, en ejer sammenligner seks ord, der vises på begge enheder, og godkender med `varsto folder approve` (også `requests`, `deny`, `members`, `role`). Baggrundstjenesten godkender aldrig. Brugerfladen har kortet Mappeadgang på siden Filer.
- Hver mappenøgle-epoke har en gendannelseskopi under gendannelsesordene. `varsto folder add` laver den, `varsto recovery escrow` skriver en manglende senere, og `varsto status` advarer, indtil det er sket. `varsto join --recovery-words` åbner hver mappe, der har en gendannelseskopi.
- Peers taler kun TLS, med tokens bundet til forbindelsen, og sammenligner hovedbogens spidser, så en lagringsplads, der tilbageholder eller ruller batches tilbage, opdages, og siden Hjælp og en notifikation gør opmærksom på det.
- Fjernelse af en enhed holder nu: en tilbagekaldt enhed får ikke den næste mappenøgle, og dens poster holder op med at tælle ved fjernelsen.

## At finde hinanden: rendezvous-tjenesten

Enheder kan finde hinanden på tværs af netværk via en valgfri rendezvous-tjeneste, som standard `https://varsto.net/rv`. En enhed efterlader sin forseglede peer-post der, læser boksens poster, finder sin egen offentlige adresse og når, hvis ingen adresse svarer, en peer gennem koordineret hole punching eller, som sidste udvej, et ende-til-ende-krypteret relæ (vist som `relayed via rendezvous`). En enhed, der tilslutter sig og ikke finder noget på sit netværk, kan slå et tilbud op med en kode eller et link og blive parret gennem relæet. Tjenesten ser tags, IP-adresser og antal bytes, aldrig boksens identitet eller indhold. `varsto p2p rendezvous set <url> | on | --off | status` eller Peers-siden ændrer det, og du kan selv hoste serveren (`varsto-rendezvous`, en statisk Linux-binærfil i den daglige build; standard-UDP-porten er 3334). Alt virker også uden den.

## Et dårligt netværk og arbejde offline

- En lagringsplads, der ikke kan nås, får ikke længere en hel synkronisering til at fejle. Den markeres som nede for kørslen og hviler mellem kørsler, og de andre lagringspladser fortsætter; det, den gik glip af, kopieres dertil senere.
- S3- og rclone-kald har tidsgrænser, der passer til overførslens størrelse, genforsøg og genoptagelige multipart-uploads, så en langsom forbindelse koster sekunder, ikke minutter.
- Peer-to-peer virker uden nogen lagringsplads, fra en gemt peer-fortegnelse, så LAN-synkronisering virker uden internet.
- Tilslutning ved parring kræver ikke længere, at en lagringsplads svarer, og medlemsændringer (tilføje en mappe, godkende, ændre en rolle, dele) gemmes først på enheden og sendes, når en lagringsplads svarer. `varsto status` siger «N changes waiting to upload».
- Lokale handlinger (importer, Papirkurv-siden, miniaturebilleder, filskrivninger) bliver færdige, mens en lagringsplads er nede, og melder «upload afventer».
- Brugerfladen, systembakken, kommandolinjen og MCP fryser ikke længere, mens en synkronisering venter på en død forbindelse.

## Importer

- Én Import-side for alle kilder (en mappe eller disk, et git-annex-repository, et clouddrev via rclone, en torrent, YouTube) med en liste over importer i gang.
- `varsto import torrent` importerer torrents, der er større end disken, i batches, der bevarer en reserve af ledig plads; en fil forlader downloaddisken først, når dens blokke ligger på en lagringsplads, og mappens lagringsregel er opfyldt.
- `varsto import youtube` arkiverer kanaler, afspilningslister og videoer i mapper med yt-dlp, med høflige standardindstillinger og en reserve af ledig plads.

## Diske og servere

- `varsto mailbox` mellemlagrer blokke fra en tilsluttet disk til en puljedisk eller lagringsplads, der er væk, i en holdbar, hashkontrolleret udbakke, så en blok, der kun findes på disk A, når disk B, når B tilsluttes.
- `varsto service remember` virker uden en skrivebordssession (over SSH, på servere) gennem `systemd-creds` eller kernens nøglering; `varsto service forget` fjerner det.
- `varsto service stop` forbliver nu stoppet, og en selvopdatering genstarter stadig tjenesten.

## Rettelser og hærdning

- Pull overskriver ikke længere en fil, der er redigeret efter scanningen, og én dårlig fil stopper ikke længere en mappes pull eller push. En ulæselig fil eller mappe tælles i stedet for at få filer under den til at se slettede ud.
- Medlemskab: fjernelse af en enhed gælder for senere tilkomne og for mapper, der ikke fik nye nøgler, og kun en administrators epoke, tilbagekaldelse eller sletning bliver accepteret.
- Tømning, fjernelse af lagringsplads og oprydningen efter isætning af en disk beholder enhver pakke, der kan være den eneste kopi. Reparation, push efter en manglende batch og tilknytning efter frakobling er rettet.
- S3-områdelæsninger får ikke længere `fsck` til at kalde hver pakke for kort.
- Visualiseringen viser en indlæsningsbesked eller en besked om tom boks i stedet for eksempelscenen, og miniaturebilleder vises på siden.
- TLS-håndtryk har en frist, der holder, og en adresse kan højst have 64 uafsluttede. En fastlåst lokal klient kan ikke længere fryse det lokale API. Rendezvous-serveren har en hastighedsgrænse pr. forespørgselsklasse og begrænset hukommelse til opslag. Afhængighedsadvarsler fra `cargo audit` er rettet.
- GitHub-workflows kører kun med læserettigheder, undtagen hvor de udgiver.

## Kompatibilitet

Alle enheder i en boks skal køre alpha.16. Alpha.15 kan ikke læse en alpha.16-boks, og alpha.16 kan ikke læse en alpha.15-boks. Opdater alle enheder samtidig, og opret boksen igen som beskrevet ovenfor. Det er stadig en alpha: ikke til produktionsdata. Den fulde liste står i ændringsloggen.
