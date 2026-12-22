---
title: Alpha.16: lagringsformat 3, mappeadgang efter godkendelse og en rendezvous-tjeneste
date: 2026-11-04
summary: Et nyt lagringsformat med en hovedbog på pakkeniveau, signerede poster og gendannelsesord, så eksisterende bokse skal oprettes igen. En mappe åbnes for en enhed, når en ejer godkender det. Enheder finder hinanden via en valgfri rendezvous-tjeneste. Tilslutning af enheder og ændringer i medlemskab virker offline. Og der er import fra torrents og YouTube.
---
Den aktuelle udgivelse er [0.0.1-alpha.18](https://varsto.net/blog/2026-12-12-alpha-18-format-4-and-the-post-quantum-chain.html). Dette indlæg beskriver en ældre udgivelse. Under [Downloads](https://varsto.net/downloads/) ligger alpha.18, og kildekoden ligger på [GitHub](https://github.com/janttsu/varsto).

Alpha.16 ændrer lagringsformatet igen. Det er det vigtigste at vide, før du opdaterer: bokse, der er oprettet med alpha.15 eller tidligere, kan ikke åbnes med denne version og skal oprettes igen. Resten af udgivelsen er en lang række ændringer i, hvordan enheder sluttes til boksen, finder hinanden og klarer sig på et dårligt netværk, den nye side Import og en stor mængde rettelser og hærdning efter en gennemgang af det nye format.

## Sådan opretter du en boks igen

Der er ingen migrering. Alpha.16 afviser en ældre boks, når den åbner den, eller når en enhed sluttes til boksen gennem dens lagringsplads, og beskeden fortæller, hvad du skal gøre. Alpha.15 afviser på samme måde en boks i format 3, så de to versioner kan ikke dele en boks, hverken den ene eller den anden vej. Alle enheder i en boks skal køre alpha.16. Lad dine filer blive, hvor de er, og gør så følgende:

1. Behold alpha.15-programmet, hvis du kan få brug for at læse den gamle boks.
2. `varsto reset --yes` på enheden og derefter `varsto init`. Kommandoen udskriver et gendannelsessæt med to rækker ord: boksordene og, som noget nyt i format 3, gendannelsesordene. Opbevar begge dele.
3. Tilføj lagringspladserne igen, tilføj mapperne (her bliver du bedt om gendannelsesordene), og synkroniser.

## Android: afinstaller den gamle APK først

Android-pakken er nu en APK, der er signeret til udgivelse (`varsto-<version>-android.apk`), og ikke en debug-build, så en senere udgivelse kan installeres oven på den som en opdatering. Den er signeret med en ny nøgle. En tidligere debug-APK, der allerede er installeret (alpha.15 eller en ældre daglig build), kan ikke opdateres til den, for Android afviser opdateringen. Afinstaller først den gamle app, og installer så den nye. Afinstallationen fjerner enhedens kopi af boksen, så sørg for, at boksen har en anden enhed eller en lagringsplads, før du gør det. Den daglige download til Android er fortsat en debug-build med navnet `varsto-daily-android-debug.apk`.

## Lagringsformat 3

Format 3 er beskrevet i afsnit 77 i specifikationen og i designdokumentet for format 3. For en bruger ændrer det følgende:

- Hovedbogen opregner ikke længere hver enkelt blok. Den melder om pakker i nogle få faste størrelser (256 KiB til 64 MiB, udfyldt), så en lagringsplads ser størrelsesklasser og ikke, hvor mange blokke eller filer der er.
- Hvert objekt, der sendes, er, bortset fra pakker, en signeret post, der angiver, hvilken nøgle den er forseglet med. Manifester, papirkurvslister og øjebliksbilleder består af en basis plus små deltaer, og hver mappe har et signeret blokkort for hver enhed, der skriver til den.
- En mappenøgle når kun frem til en enhed som en nøgletildeling, som en ejer har godkendt. En enhed, der sluttes til boksen med boksordene, kan se mappenavne, men har intet indhold. Den beder om adgang med `varsto folder request`, en ejer sammenligner seks ord, der vises på begge enheder, og godkender med `varsto folder approve` (der er også `requests`, `deny`, `members` og `role`). Baggrundstjenesten godkender aldrig noget. I brugerfladen er der et kort, Mappeadgang, på siden Filer.
- Hver nøgleepoke for en mappenøgle har en gendannelseskopi, der er beskyttet af gendannelsesordene. `varsto folder add` opretter den, `varsto recovery escrow` skriver en manglende kopi senere, og `varsto status` advarer, indtil det er sket. `varsto join --recovery-words` åbner alle mapper, der har en gendannelseskopi.
- Peers taler kun sammen over TLS med tokens, der er bundet til forbindelsen, og de sammenligner, hvor langt hovedbogen er nået hos hver af dem. Dermed bliver det opdaget, hvis en lagringsplads holder batches tilbage eller ruller dem tilbage, og siden Hjælp og en notifikation gør opmærksom på det.
- Når en enhed fjernes, bliver den nu ved med at være fjernet: en tilbagekaldt enhed får ikke den næste mappenøgle tildelt, og dens poster tæller ikke længere fra det tidspunkt, den blev fjernet.

## Sådan finder enhederne hinanden: rendezvous-tjenesten

Enheder kan finde hinanden fra forskellige netværk via en valgfri rendezvous-tjeneste, som standard `https://varsto.net/rv`. En enhed lægger sin forseglede peerpost der, læser boksens poster og finder sin egen offentlige adresse. Hvis ingen adresse svarer, når den en peer gennem koordineret hole punching eller, som sidste udvej, gennem et ende-til-ende-krypteret relæ (vises som `relayed via rendezvous`). En enhed, der skal sluttes til boksen og ikke finder noget på sit eget netværk, kan slå et tilbud op med en kode eller et link og blive parret gennem relæet. Tjenesten ser tags, IP-adresser og antal bytes, men aldrig boksens identitet eller indhold. Du ændrer indstillingen med `varsto p2p rendezvous set <url> | on | --off | status` eller på siden Peers, og du kan selv hoste serveren (`varsto-rendezvous`, et statisk Linux-program i den daglige build; UDP-porten er som standard 3334). Alt virker også uden tjenesten.

## Dårligt netværk og arbejde offline

- En lagringsplads, der ikke kan nås, får ikke længere hele synkroniseringen til at fejle. Den markeres som nede under kørslen og får en pause mellem kørslerne, mens de andre lagringspladser fortsætter. Det, den gik glip af, kopieres dertil senere.
- Kald til S3 og rclone har tidsgrænser, der passer til overførslens størrelse, nye forsøg og multipart-uploads, der kan genoptages, så en langsom forbindelse koster sekunder og ikke minutter.
- Peer-to-peer virker helt uden lagringsplads ud fra en gemt peerfortegnelse, så synkronisering på det lokale netværk virker uden internet.
- Når en enhed sluttes til boksen ved parring, behøver en lagringsplads ikke længere at svare. Ændringer i medlemskab (tilføjelse af en mappe, godkendelse, ændring af en rolle, deling) gemmes først på enheden og sendes, når en lagringsplads svarer. `varsto status` skriver »N changes waiting to upload«.
- Lokale handlinger (import, siden Papirkurv, miniaturebilleder, skrivning af filer) bliver gjort færdige, mens en lagringsplads er nede, og melder »afventer upload«.
- Brugerfladen, systembakken, kommandolinjen og MCP fryser ikke længere, mens en synkronisering venter på en død forbindelse.

## Import

- Én side, Import, til alle kilder (en mappe eller en disk, et git-annex-repository, et skydrev via rclone, en torrent, YouTube) med en liste over de importer, der er i gang.
- `varsto import torrent` importerer torrents, der er større end disken, i batches og holder en reserve af ledig plads. En fil forlader først downloaddisken, når dens blokke ligger på en lagringsplads, og mappens lagringsregel er opfyldt.
- `varsto import youtube` arkiverer kanaler, playlister og videoer i mapper med yt-dlp, med hensynsfulde standardindstillinger og en reserve af ledig plads.

## Diske og servere

- `varsto mailbox` mellemlagrer blokke fra en tilsluttet disk til en puljedisk eller en lagringsplads, der ikke er til stede, i en holdbar udbakke med hashkontrol. En blok, der kun ligger på disk A, når dermed frem til disk B, når B bliver tilsluttet.
- `varsto service remember` virker uden en skrivebordssession (over SSH, på servere) ved hjælp af `systemd-creds` eller kernens nøglering. `varsto service forget` fjerner det igen.
- Efter `varsto service stop` bliver tjenesten nu ved med at være stoppet, og en selvopdatering genstarter stadig tjenesten.

## Rettelser og hærdning

- Pull overskriver ikke længere en fil, der er redigeret efter scanningen, og en enkelt dårlig fil stopper ikke længere en mappes pull eller push. En fil eller mappe, der ikke kan læses, tælles med, i stedet for at filerne under den ser ud til at være slettet.
- Medlemskab: fjernelsen af en enhed gælder også for enheder, der kommer til senere, og for mapper, der ikke har fået nye nøgler, og kun en administrators epoke, tilbagekaldelse eller sletteordre bliver overtaget.
- Tømning, fjernelse af en lagringsplads og oprydningen, efter at en disk er sat i, beholder alle pakker, der kan være den eneste kopi. Reparation, push efter en manglende batch og tilknytning efter frakobling er rettet.
- Læsning af byteområder på S3 får ikke længere `fsck` til at melde, at alle pakker er for korte.
- Visualiseringen viser en besked om indlæsning eller om en tom boks i stedet for eksempelscenen, og miniaturebilleder vises på siden.
- TLS-håndtryk har en tidsfrist, der bliver overholdt, og en adresse kan højst have 64 uafsluttede håndtryk. En lokal klient, der er gået i stå, kan ikke længere få det lokale API til at fryse. Rendezvous-serveren har en hastighedsgrænse pr. forespørgselsklasse og begrænset hukommelse til opslag. De advarsler om afhængigheder, som `cargo audit` rapporterer, er rettet.
- GitHub-workflows kører kun med læserettigheder, undtagen hvor de udgiver noget.

## Kompatibilitet

Alle enheder i en boks skal køre alpha.16. Alpha.15 kan ikke læse en alpha.16-boks, og alpha.16 kan ikke læse en alpha.15-boks. Opdater alle enheder på samme tid, og opret boksen igen som beskrevet ovenfor. Det er stadig en alfaversion: ikke til produktionsdata. Den fulde liste står i ændringsloggen.
