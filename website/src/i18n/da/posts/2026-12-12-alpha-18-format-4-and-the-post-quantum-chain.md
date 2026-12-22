---
title: Alpha.18: format 4, postkvantekæden og breve til alle
date: 2026-12-12
summary: Et nyt postformat med større postkvantenøgler, signerede opdateringer, der kræver to signaturer, hybride forbindelser mellem enheder, nøgleskift, breve til alle Varsto-brugere, deling af lagringspladser mellem enheder og en ny rendezvous-protokol. Bokse fra alpha.17 og ældre kan ikke læses, så du skal oprette en ny boks.
---
Læs næste afsnit, før du opdaterer til denne udgivelse. Alpha.18 gemmer poster i et nyt format, format 4, og kan ikke læse det, som tidligere alfaversioner har gemt. Der er ingen migrering. Ændringerne bag det er dem, vi beskrev i [vores indlæg fra den 8. december](https://varsto.net/blog/2026-12-08-what-we-changed-after-the-nsa-advisory.html). Det er det samme arbejde, nu i en udgivelse med versionstag.

## Før du opdaterer

- **En boks, der er oprettet med alpha.17 eller ældre, kan ikke åbnes.** Opret en ny boks (`varsto reset --yes`, derefter `varsto init`), tilføj dine mapper igen, og par dine enheder igen. Filerne på dine lagringspladser bliver ikke rørt, og du behøver ikke slette eller hente noget manuelt. En alfaversion har ganske enkelt ingen opgraderingsvej. Det er stadig ikke en version til data, du ikke har råd til at miste.
- **Klienter med alpha.17 og ældre kan ikke tale med den nye rendezvous-tjeneste**, og alpha.18 kan ikke bruge en gammel rendezvous-server. Rendezvous-protokollen er nu version 3. Hvis du kører din egen rendezvous-server, skal du opdatere den sammen med klienterne.
- **Opdateringer kræver to signaturer.** En udgivelse eller en daglig build, der kun har den ene af de to, afvises.
- **Det gamle opdateringsprogram installerer måske denne version for dig.** På Windows søger en kopi, der er installeret med installationsprogrammet, efter en ny version én gang om dagen og installerer den i det stille, medmindre du har slået det fra. Det gør alpha.17 også, og den opfatter alpha.18 som en almindelig opdatering. Efter installationen finder den nye version en alpha.17-boks, afviser den med en besked og bliver ved med at være låst. Dine filer og boksen på disken bliver ikke rørt, men du skal oprette en ny boks, før der synkroniseres noget. Er du ikke klar til det, så kør `varsto config auto-update off` (eller slå den daglige søgning efter opdateringer fra under Indstillinger), før alpha.18 når frem til dig. På andre systemer opdaterer du manuelt, og der sker ingen ændringer, før du gør det.

Hvis du alligevel åbner en gammel boks med alpha.18, får du én tydelig besked i stedet for en fejl pr. post. Den kræver ingen adgangssætning og ændrer ikke noget. Kommandolinjen, `varsto join`, baggrundstjenesten, brugerfladen, systembakken og menulinjen på macOS viser alle den samme besked, og brugerfladen har en knap til at starte forfra. Tjenesten kører videre i låst tilstand og rører ikke mappekopierne fra den gamle boks.

## Format 4

Signerede poster har to signaturer, Ed25519 og ML-DSA-87, og begge skal være gyldige. Nøgler forsegles til enheder med X25519 og ML-KEM-1024. Tidligere alfaversioner brugte de mindre sæt, ML-DSA-65 og ML-KEM-768. Format 4 går over til de største, som rådene efter gitterartiklerne anbefalede. Hver signatur og hver forseglet nøgle angiver navnet på sin algoritme, og navnet er dækket af signaturen. Ved læsning accepteres præcis ét sæt. En rent klassisk signatur, en post i format 3 og alle nøgler, signaturer og chiffertekster i de gamle størrelser afvises.

Lagringslayoutets nummer er stadig 3. Postformatet er 4. `varsto status` viser nu begge dele: `storage layout 3 records format 4`. Nye nøglefiler bruger Argon2id med 256 MiB hukommelse på computere og servere. Telefoner og eksisterende filer beholder minimumsgrænsen på 64 MiB. Detaljerne står i [formatnoterne](../../docs/alpha-0-format.html).

## Opdateringer, der kræver to signaturer

Kontrolsumlisten for hver udgivelse og hver daglig build er signeret to gange: med Ed25519 (minisign) og med SLH-DSA-SHAKE-256s, et hashbaseret skema, der hverken afhænger af elliptiske kurver eller gitre. `varsto update` installerer ikke noget, medmindre begge signaturer er gyldige for de nøgler, der er indbygget i programmet, og opdateringsprogrammet i Android-appen gør det samme. Udgivelser og daglige builds har hver sine nøgler. En build, der er ældre end alpha.18, kontrollerer kun Ed25519-signaturen, så skridtet fra sådan en build til denne er beskyttet af én signatur.

## Fra enhed til enhed

Enheder taler kun med hinanden via en hybrid nøgleudveksling med X25519 og ML-KEM-1024. Der er ingen fallback til en klassisk udveksling. En enhed, der ikke kan den hybride udveksling, får ingen forbindelse. Hver forbindelse er desuden bundet til enhedernes hybride nøgler, så en stjålet certifikatnøgle alene ikke er nok. Nøgleudvekslingen bruger et privat TLS-kodepunkt, så det er kun Varsto-enheder, der kan den.

Forbindelser til lagringspladser og til rendezvous-tjenesten er anderledes. Varsto tilbyder først standardgruppen X25519MLKEM768 og falder tilbage til en klassisk udveksling, hvis serveren ikke kan den. Filindhold krypteres, før det forlader din enhed, men den forbindelse er kun så stærk, som serveren tillader.

Parring beholder den kodebaserede udveksling (SPAKE2) og tilføjer en engangsudveksling med X25519 og ML-KEM-1024. En optaget parring plus koden åbner derfor ikke længere noget. Den enhed, der skal sluttes til boksen, viser seks ord, der dækker dens navn og nøgler. Du skriver dem på den enhed, der tilbyder parringen, og den sender ikke noget, før ordene stemmer. Derfor er `varsto pair offer --yes` fjernet.

En enhed kan nu skifte nøgler uden at ændre identitet (`varsto device rotate-keys --yes`). De nye nøgler står i en ny post, som er signeret med både den nye og den gamle nøgle. De andre enheder følger kæden, og historik, der er signeret med den gamle nøgle, er stadig gyldig. I en boks med andre enheder tæller nøgleskiftet først, når en anden enhed har bekræftet det. Et nøgleskift retter ikke op på en stjålet nøgle, for en tyv, der har den aktuelle nøgle, kan skifte først. Løsningen er at fjerne enheden.

## Breve til enhver Varsto-bruger

Indtil nu kunne et brev kun sendes til dine egne enheder eller til en, der deler en mappe med dig. I alpha.18 giver du en person en kontaktkode (`varsto contact card`), og så skriver I til hinanden via den rendezvous-server, der står i koden. I behøver hverken en fælles boks, mappe eller lagringsplads. Serveren har kun brevene i hukommelsen, og afsenderen lægger et brev op igen, indtil der kommer en signeret kvittering tilbage.

En kontakt er ikke verificeret, før du har sammenlignet seks ord med personen. Den første besked fra en fremmed venter i en karantæne på højst 20, indtil du accepterer den. Med `varsto letter policy contacts|quarantine|nobody` vælger du, hvem der må skrive til dig. Et brev er ren tekst eller en lille delmængde af formateringer, som renses en gang til hos modtageren. Scripts, hændelseshåndterere, billeder og usikre links fjernes. På telefonen har Breve nu sin egen plads i bjælken nederst og viser antallet af ulæste.

## At give en lagringsplads videre til en anden enhed

En S3-lagringsplads kan nu gives videre til en anden enhed i boksen, uden at adgangsoplysningerne skal skrives ind igen. Begge sider kan tage initiativet. En enhed uden lagringspladsen kan bede om den (`varsto storage request`), eller den enhed, der har den, kan tilbyde den (`varsto storage share`). Anmodningen indeholder en engangsnøgle og seks ord, som den anmodende enhed viser. Den enhed, der har adgangsoplysningerne, sender dem først, når brugeren ved den har skrevet de seks ord. De forventede ord vises aldrig på den enhed, så at godkende er at sammenligne, ikke at klikke sig igennem. En anmodning gælder som standard i 30 minutter, og en tildeling virker én gang. Kun S3-lagringspladser kan gives videre. Når en enhed er fjernet, markerer hver af de tilbageværende enheder de af sine lagringspladser, der har adgangsoplysninger, for den fjernede enhed kan have haft adgangsoplysninger, som kun en anden enhed kendte. Udskift dem hos udbyderen, og tryk derefter på »Jeg har udskiftet dem«.

## Daglige builds, også på telefonen

Android-appen kan opdatere sig selv. Under Indstillinger, Opdateringer vælger du **Udgivelse** eller **Dagligt**, trykker på Kontroller nu og installerer. Appen henter pakken på et netværk uden forbrugsafregning, kontrollerer den signerede liste, pakkenavnet, versionen og signeringscertifikatet, venter, til en igangværende synkronisering er færdig, og overlader resten til systemets installationsprogram. Linux arm64 har nu også daglige builds, både af appen og af rendezvous-serveren. Daglige builds er udviklingsbuilds. De er signerede, men de er ikke til data, du ikke har råd til at miste.

## Rendezvous-protokol 3

Hvert opslag, hver sletning og hver reservation angiver nu, hvilken slags plads det gælder. Tidligere kunne en plads af én slags under et tag skjule en plads af en anden slags eller træde i stedet for den. En introduktion, der var skrevet under et kontaktkorts tag, kunne skjule kortet og tilbyde et forfalsket kort til bekræftelse. Serveren holder kort, breve og enhedspladser adskilt og sorterer alt efter ankomst i stedet for efter det tidspunkt, en klient oplyser. Hver pulje fordeles efter klientadresse og netværk, så nogle få adresser ikke kan optage alle pladserne. En plads ejes af en hybrid nøgle med Ed25519 og ML-DSA-87, og det kræver begge signaturer at skrive eller slette. Opdagelsesbeacons bruger en MAC med nøgle i stedet for en Ed25519-signatur. Protokollen er ikke kompatibel med ældre klienter eller servere.

## Synkronisering, telefoner og resten

Den lange liste står i ændringsloggen. Her er det, du kommer til at lægge mærke til:

- En enhed, der ikke kan nå nogen lagringsplads, kan synkronisere peer-to-peer via en fuld enhed i boksen. Den uploader sine egne ændringer, når en lagringsplads svarer igen.
- Telefoner synkroniserer filnavne og ændringer på alle netværk og følger hver mappes indstilling for blokke (som standard kun Wi-Fi). En mappes netværksregel kan angive, hvilke Wi-Fi-netværk der skal bruges eller undgås.
- En telefon kan sætte en import fra YouTube eller en torrent i kø til en computer i boksen. `varsto import gopro` kopierer fra et GoPro-kamera over kameraets eget Wi-Fi og springer filer over, som du allerede har.
- Under lange synkroniseringer slipper andre anmodninger til mellem filerne, så telefonens kameraupload og knapperne ikke længere venter med »Varsto er optaget«. Når en lagringsplads tømmes, hentes der så lidt som muligt.
- Siderne viser de senest hentede data, mens en synkronisering optager motoren, og på Android kan logfilerne deles, selv om Varsto hænger.
- Varsto er nu open source under AGPL, kun version 3, som vi skrev den 30. november. Udgivelser til og med alpha.17 beholder den licens, de blev udgivet under.

## Forbehold

- Ikke noget af det her er gennemgået af uafhængige, hverken Varsto eller de biblioteker, den bruger. `slh-dsa` og `spake2` er crates i forhåndsversion. Biblioteket `ml-kem` bygges uden sin `zeroize`-funktion, så hemmeligt nøglemateriale ikke slettes fra hukommelsen, når det frigives.
- Håndtrykket mellem enheder med ML-KEM-1024 er skrevet i Rust oven på rustls med et privat kodepunkt. Det er ikke verificeret af uafhængige.
- HTTPS til lagringspladser og til rendezvous-tjenesten har en klassisk fallback. Det hybride håndtryk med Cloudflare R2 er ikke afprøvet mod det rigtige endpoint.
- Beacon-nøglen er fælles for hele boksen, ikke én pr. enhed. `letterbox.json` ligger i klartekst, mens boksen er låst.
- Hvis læsningen af NSA's advarsel i vores tidligere indlæg er rigtig, bidrager den klassiske halvdel af hver hybrid kun lidt, og beskyttelsen hviler på postkvantedelen. Ingen kan sige, hvad matematikken finder ud af om ti år.
- Nøgleskift er kun testet for nye nøgler med de samme algoritmer. Vi påstår ikke, at et fremtidigt skift af algoritme vil virke, uden at enhederne skal sættes op igen.

## Hvad du kan gøre

1. Beslut, om du vil slå automatiske opdateringer fra på Windows-computere, der stadig har en alpha.17-boks, som beskrevet ovenfor.
2. Installer alpha.18 fra [downloadsiden](https://varsto.net/downloads/), og opret en ny boks.
3. Par dine enheder igen, og opdater din egen rendezvous-server, hvis du kører en.
4. Sig til, hvis du finder et problem. Almindelige fejl hører hjemme på [issues-siden](https://github.com/janttsu/varsto/issues). Ved et sikkerhedsproblem skal du følge [sikkerhedspolitikken](../../docs/security-policy.html) og ikke oprette et offentligt issue.
