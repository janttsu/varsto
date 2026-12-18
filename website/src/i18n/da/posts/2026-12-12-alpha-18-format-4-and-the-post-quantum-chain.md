---
title: Alpha.18: format 4, den post-kvantesikre kæde og breve til alle
date: 2026-12-12
summary: Et nyt format til poster med større post-kvantenøgler, signerede opdateringer, der kræver to signaturer, hybride forbindelser mellem enheder, nøgleskift, breve til enhver Varsto-bruger, deling af lagringspladser mellem enheder og en ny rendezvous-protokol. Bokse fra alpha.17 og ældre kan ikke læses, så du opretter en ny boks.
---
Det her er den udgivelse, hvor du skal læse næste afsnit, før du opdaterer. Alpha.18 skriver poster i et nyt format, format 4, og kan ikke læse det, tidligere alpha-versioner har skrevet. Der er ingen migrering. Ændringerne bag det er dem, vi beskrev i [vores indlæg fra 8. december](https://varsto.net/blog/2026-12-08-what-we-changed-after-the-nsa-advisory.html): det samme arbejde, nu i en udgivelse med versionstag.

## Før du opdaterer

- **En boks lavet med alpha.17 eller ældre kan ikke åbnes.** Opret en ny boks (`varsto reset --yes`, derefter `varsto init`), tilføj dine mapper igen, og par dine enheder igen. Filerne på dine lagringspladser bliver ikke rørt, og du behøver ikke slette eller hente noget manuelt. Der er simpelthen ingen opgraderingsvej i en alpha. Det er stadig ikke en version til data, du ikke har råd til at miste.
- **Alpha.17 og ældre klienter kan ikke tale med den nye rendezvous-tjeneste**, og alpha.18 kan ikke bruge en gammel rendezvous-server. Rendezvous-protokollen er nu version 3. Hvis du kører din egen rendezvous-server, skal du opdatere den sammen med klienterne.
- **Opdateringer kræver to signaturer.** En udgivelse eller daglig fil, der kun har den ene af de to, afvises.
- **Det gamle opdateringsprogram installerer måske denne version for dig.** På Windows tjekker en kopi, der er installeret med installationsprogrammet, efter en ny version én gang om dagen og installerer den lydløst, medmindre du har slået det fra. Det gør alpha.17 også, og den ser alpha.18 som en almindelig opdatering. Når den er installeret, finder den nye version en alpha.17-boks, afviser den med en besked og forbliver låst. Dine filer og boksen på disken bliver ikke rørt, men du skal oprette en ny boks, før noget synkroniseres. Hvis du ikke er klar til det, så kør `varsto config auto-update off` (eller fjern den daglige kontrol under Indstillinger), før alpha.18 når frem til dig. Andre steder opdaterer du manuelt, og intet ændrer sig, før du gør det.

Hvis du alligevel åbner en gammel boks med alpha.18, får du én tydelig besked i stedet for en fejl pr. post. Den kræver ingen adgangssætning og ændrer intet. Kommandolinjen, `varsto join`, baggrundstjenesten, brugerfladen, systembakken og menulinjen på macOS siger alle det samme, og brugerfladen har en knap til at starte forfra. Tjenesten kører videre, låst, og lader mappekopierne af den gamle boks være i fred.

## Format 4

Signerede poster har to signaturer, Ed25519 og ML-DSA-87, og begge skal kunne verificeres. Nøgler forsegles til enheder med X25519 og ML-KEM-1024. Tidligere alpha-versioner brugte de mindre sæt, ML-DSA-65 og ML-KEM-768. Format 4 går over til de største, og det er det, rådene efter gitterartiklerne anbefalede. Hver signatur og hver forseglet nøgle navngiver sin algoritme, og navnet er dækket af signaturen. En læser accepterer præcis ét sæt. En rent klassisk signatur, en post i format 3 og enhver nøgle, signatur eller chiffertekst i de gamle størrelser afvises.

Lagringslayoutets nummer forbliver 3. Postformatet er 4. `varsto status` viser nu begge dele: `storage layout 3 records format 4`. Nye nøglefiler bruger Argon2id med 256 MiB hukommelse på computere og servere. Telefoner og eksisterende filer beholder minimumsgrænsen på 64 MiB. [Formatnoterne](../../docs/alpha-0-format.html) har detaljerne.

## Opdateringer, der kræver to signaturer

Kontrolsumlisten for hver udgivelse og hver daglig build er signeret to gange: med Ed25519 (minisign) og med SLH-DSA-SHAKE-256s, et hashbaseret skema, der hverken afhænger af elliptiske kurver eller gitre. `varsto update` installerer intet, medmindre begge kan verificeres mod nøgler, der er bygget ind i programmet, og Android-appens opdateringsprogram gør det samme. Nøglerne til udgivelser og daglige builds er adskilte. En build ældre end alpha.18 tjekker kun Ed25519-signaturen, så skridtet fra sådan en build til denne er beskyttet af én signatur.

## Fra enhed til enhed

Enheder taler kun med hinanden via en hybrid nøgleudveksling med X25519 og ML-KEM-1024. Der er ingen fallback til en klassisk udveksling: en enhed, der ikke kan det, opretter ikke forbindelse. Hver forbindelse er desuden bundet til enhedernes hybride nøgler, så en stjålet certifikatnøgle alene ikke er nok. Nøgleudvekslingen bruger et privat TLS-kodepunkt, så kun Varsto-enheder taler den.

Forbindelser til lagringspladser og til rendezvous-tjenesten er anderledes. Varsto tilbyder først standardgruppen X25519MLKEM768 og falder tilbage til en klassisk udveksling, hvis serveren ikke kan det. Filindhold krypteres, før det forlader din enhed, men den forbindelse er kun så stærk, som serveren tillader.

Parring beholder den kodebaserede udveksling (SPAKE2) og tilføjer en engangsudveksling med X25519 og ML-KEM-1024, så en optaget parring plus koden ikke længere åbner noget. Den enhed, der tilsluttes, viser seks ord, der dækker dens navn og nøgler. Du skriver dem på den enhed, der tilbyder parringen, og den sender intet, før de stemmer overens. `varsto pair offer --yes` er derfor fjernet.

En enhed kan nu skifte sine nøgler uden at ændre sin identitet (`varsto device rotate-keys --yes`). En ny post, signeret af både den nye og den gamle nøgle, bærer de nye nøgler. De andre enheder følger kæden, og historik, der er signeret med den gamle nøgle, kan stadig verificeres. I en boks med andre enheder tæller nøgleskiftet først, når en anden enhed har bekræftet det. Et nøgleskift er ikke en gendannelse efter en stjålet nøgle, for en tyv, der har den nuværende nøgle, kan skifte først. Løsningen er at fjerne enheden.

## Breve til enhver Varsto-bruger

Indtil nu kunne et brev kun sendes til dine egne enheder eller til en, der deler en mappe med dig. I alpha.18 giver du en person en kontaktkode (`varsto contact card`), og I skriver til hinanden via den rendezvous-server, der er navngivet i koden. Der kræves ingen fælles boks, mappe eller lagringsplads. Serveren holder kun breve i hukommelsen, og afsenderen lægger et brev ind igen, indtil en signeret kvittering kommer tilbage.

En kontakt er ubekræftet, indtil du har sammenlignet seks ord med personen. Den første besked fra en fremmed venter i en karantæne på højst 20, indtil du accepterer den, og du kan vælge, hvem der må skrive til dig, med `varsto letter policy contacts|quarantine|nobody`. Et brev er ren tekst eller en lille formateret delmængde, som modtageren renser igen: scripts, hændelseshåndterere, billeder og usikre links fjernes. På en telefon har Breve nu sin egen plads i bundlinjen med antallet af ulæste.

## At give en lagringsplads til en anden enhed

En S3-lagringsplads kan nu gives videre til en anden enhed i boksen uden at skrive adgangsoplysningerne ind igen. Begge sider kan starte: en enhed uden lagringspladsen beder om den (`varsto storage request`), eller den enhed, der har den, tilbyder den (`varsto storage share`). Anmodningen bærer en engangsnøgle og seks ord, som den anmodende enhed viser. Den enhed, der har adgangsoplysningerne, sender dem først, når dens bruger har skrevet de seks ord, og den får aldrig selv vist de forventede ord, så at godkende betyder at sammenligne, ikke at klikke sig igennem. En anmodning lever som standard i 30 minutter, og en tildeling virker én gang. Kun S3-lagringspladser kan gives videre. Når en enhed er fjernet, markerer hver af de tilbageværende enheder de lagringspladser, der har adgangsoplysninger, for den fjernede enhed kan have haft adgangsoplysninger, som kun en anden enhed kendte. Udskift dem hos udbyderen, og tryk derefter på «Jeg har udskiftet dem».

## Daglige builds, også på telefonen

Android-appen kan opdatere sig selv. Under Indstillinger, Opdateringer vælger du **Udgivelse** eller **Daglig**, tjekker nu og installerer. Appen henter pakken på et netværk uden datagrænse, kontrollerer den signerede liste, pakkenavnet, versionen og signeringscertifikatet, venter på, at en igangværende synkronisering slutter, og lader systemets installationsprogram klare resten. Linux arm64 har nu også daglige builds, til appen og til rendezvous-serveren. Daglige builds er udviklingsbuilds. De er signerede, men de er ikke til data, du ikke har råd til at miste.

## Rendezvous-protokol 3

Hvert opslag, hver sletning og hvert krav angiver nu, hvilken slags plads det gælder. Før kunne en plads af én slags under et tag skjule en anden eller stå i stedet for den: en introduktion skrevet under et kontaktkorts tag kunne skjule kortet og tilbyde et forfalsket til bekræftelse. Serveren holder kort, breve og enhedspladser adskilt, sorterer alt efter ankomst i stedet for efter det tidspunkt, en klient angiver, og fordeler hver pulje efter klientadresse og netværk, så nogle få adresser ikke kan optage alle pladserne. En plads ejes af en hybrid Ed25519- og ML-DSA-87-nøgle, og skrivning eller sletning kræver begge signaturer. Opdagelsesbeacons bruger en nøglebaseret MAC i stedet for en Ed25519-signatur. Det er ikke kompatibelt med ældre klienter eller servere.

## Synkronisering, telefoner og resten

Ændringsloggen har den lange liste. Det her er det, du kommer til at lægge mærke til:

- En enhed, der ikke når nogen lagringsplads, kan synkronisere peer-to-peer via en fuld enhed i boksen og sender sine egne ændringer, når en lagringsplads svarer igen.
- Telefoner holder filnavne og ændringer synkroniseret på ethvert netværk og følger hver mappes indstilling for blokke (som standard kun Wi-Fi). En mappes netværksregel kan angive de Wi-Fi-netværk, der skal bruges eller undgås.
- En telefon kan stille en YouTube- eller torrent-import i kø til en computer i boksen. `varsto import gopro` kopierer et GoPro-kamera over dets eget Wi-Fi og springer filer over, du allerede har.
- Lange synkroniseringer lader andre anmodninger komme til imellem filerne, så telefonens kameraupload og knapperne ikke længere venter med «Varsto er optaget». Tømning af en lagringsplads henter så lidt som muligt.
- Siderne viser deres seneste data, mens en synkronisering optager motoren, og logfilerne kan deles på Android, selv om Varsto hænger.
- Varsto er nu open source under AGPL, kun version 3, som vi skrev den 30. november. Udgivelser til og med alpha.17 beholder den licens, de blev udgivet under.

## Ærlige begrænsninger

- Intet af det her er auditeret uafhængigt, hverken Varsto eller de biblioteker, det bruger. `slh-dsa` og `spake2` er crates i førudgivelse. Crate'en `ml-kem` bygges uden sin `zeroize`-funktion, så hemmeligt nøglemateriale ikke slettes fra hukommelsen, når det frigives.
- Håndtrykket mellem enheder med ML-KEM-1024 er skrevet i Rust oven på rustls med et privat kodepunkt. Det er ikke verificeret uafhængigt.
- HTTPS til lagringspladser og rendezvous-tjenesten har en klassisk fallback. Det hybride håndtryk til Cloudflare R2 er ikke kontrolleret mod det rigtige endpoint.
- Beacon-nøglen deles af hele boksen, ikke pr. enhed. `letterbox.json` ligger i klartekst, mens boksen er låst.
- Hvis læsningen af NSA's advarsel i vores tidligere indlæg er rigtig, tilfører den klassiske halvdel af hver hybrid kun lidt, og beskyttelsen hviler på post-kvante-halvdelen. Ingen kan sige, hvad matematikken finder om ti år.
- Nøgleskift er kun testet for nye nøgler med de samme algoritmer. Vi påstår ikke, at et fremtidigt skifte af algoritme virker uden at sætte enhederne op igen.

## Hvad du kan gøre

1. Beslut, om du vil slå automatiske opdateringer fra på Windows-computere, der stadig har en alpha.17-boks, som beskrevet ovenfor.
2. Installer alpha.18 fra [downloadsiden](https://varsto.net/downloads/), og opret en ny boks.
3. Par dine enheder igen, og opdater din egen rendezvous-server, hvis du kører en.
4. Fortæl os, hvis du finder et problem. Almindelige fejl sendes til [issues-siden](https://github.com/janttsu/varsto/issues). Ved et sikkerhedsproblem skal du følge [sikkerhedspolitikken](../../docs/security-policy.html) og ikke åbne et offentligt issue.
