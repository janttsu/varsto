---
title: Postkvantekryptering: hvorfor nu, hvad Varsto bruger, og om det stadig er sikkert
date: 2026-12-01
summary: Hvorfor filer, der gemmes i årtier, allerede nu bør beskyttes mod kvantecomputere, hvilke algoritmer Varsto bruger, og hvad de gitterresultater, Anthropic offentliggjorde i går, betyder for dem.
---
I går offentliggjorde Anthropic fire forskningsartikler om gitterbaseret kryptografi, den matematik, der ligger bag de nye standarder for postkvantekryptering. En af dem beskriver en kvantealgoritme mod den matematik. Varsto bruger de standarder, så i dag er en god dag til at forklare, hvad Varsto gør, hvorfor, og om noget har ændret sig.

Det korte svar: så vidt man ved i dag, er data, der er krypteret med Varsto, sikre, og Varsto bygger ikke kun på gitre.

## Hvorfor gå over til postkvantekryptering allerede nu

En tilstrækkelig stor kvantecomputer ville kunne bryde de public key-algoritmer, som næsten alt bruger i dag: RSA og elliptiske kurver, herunder X25519 og Ed25519. Ingen har sådan en maskine endnu, og ingen ved, hvornår den kommer. Alligevel er der tre grunde til ikke at vente.

- **Høst nu, dekrypter senere.** Krypterede data kan kopieres i dag og gemmes, indtil de kan åbnes. Det, du gemmer på en andens disk eller i en andens sky, er netop den slags data, der kan kopieres.
- **Arkiver lever længe.** Billeder, dokumenter og sikkerhedskopier gemmes i årtier. Krypteringen skal holde, så længe dataene betyder noget, ikke kun til næste år.
- **Overgangen tager tid.** Det tager år at skifte algoritmer i formater, enheder og software. Begynder man først, når truslen er reel, er det for sent.

Standarderne er klar. I august 2024 færdiggjorde NIST ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) til nøgleudveksling samt ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) og SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) til signaturer.

## Hvad Varsto bruger

Varsto har tre lag kryptografi. Detaljerne står i [formatspecifikationen](../../docs/alpha-0-format.html) og [nøglehierarkiet](../../docs/key-hierarchy.html).

- **Filindhold, filnavne og metadata** krypteres med XChaCha20-Poly1305 med nøgler på 256 bit. Nøgler udledes af hinanden med BLAKE3, og en adgangssætning strækkes med Argon2id. Dette lag er symmetrisk. Kvantecomputere svækker symmetrisk kryptering langt mindre end public key-kryptering, og nøgler på 256 bit giver en bred margin.
- **Nøgler, der sendes til en anden enhed**, når du parrer en ny enhed eller giver nogen adgang til en mappe, forsegles med en hybrid af X25519 og ML-KEM-768. Begge giver en hemmelighed, og de to hemmeligheder hashes sammen til den nøgle, der bruges.
- **Signaturer** på enhedsposter og på boksens signerede poster er en hybrid af Ed25519 og ML-DSA-65. En signatur accepteres kun, hvis begge dele er gyldige.

Grunden til hybriderne er enkel. ML-KEM og ML-DSA er nye. X25519 og Ed25519 har man længe forsøgt at angribe uden held, men en kvantecomputer ville bryde dem. Med begge dele skal en angriber bryde begge: den klassiske del, som kræver en stor kvantecomputer, og postkvantedelen, som kræver et angreb på gitre, som ingen har.

Ikke alt er hybridt endnu. For eksempel bruger direkte forbindelser mellem dine enheder TLS 1.3 med klassisk nøgleudveksling, og de filer, du henter fra en udgivelse, er signeret med Ed25519. Filindhold sendes gennem de forbindelser som de samme krypterede blokke, der ligger på dine lagringspladser, så selv om nogen optager en forbindelse i dag, afslører det ikke filindhold senere.

## Hvad Anthropic offentliggjorde

Ifølge omtalen ([The Next Web](https://thenextweb.com/news/anthropic-claude-theoretical-attack-post-quantum-encryption), [Pasquale Pillitteri](https://pasqualepillitteri.it/en/news/38170/anthropic-lattice-attack-ml-kem)) beskriver en af de fire artikler en kvantealgoritme, der løser visse problemer på strukturerede gitre, den slags, ML-KEM og ML-DSA bygger på, hurtigere end nogen hidtil kendt metode. De tre andre styrker det teoretiske grundlag for ustrukturerede gitre.

Hastighedsgevinsten er teoretisk. Den viser sig først, når gitterets dimension vokser langt ud over de størrelser, der bruges i praksis. Ved de størrelser, ML-KEM og ML-DSA bruger, koster den nye algoritme langt mere end de angreb, man allerede kendte, og de var i forvejen uden for rækkevidde. De kryptografer, der gennemgik arbejdet før offentliggørelsen, kaldte angrebet »galaktisk«. Det gælder selv for de mindste parametersæt, ML-KEM-512 og ML-DSA-44. Varsto bruger de mellemste, ML-KEM-768 og ML-DSA-65.

Anthropic siger selv, at resultaterne ikke har praktiske konsekvenser for nutidens sikkerhedssystemer, og regner stadig begge standarder blandt de stærkeste public key-algoritmer, der findes. Virksomheden siger også, at dens langsigtede tillid til strukturerede gitre er mindre end før. Det er en rimelig opsummering. Intet er brudt, men der findes nu en ny slags angreb, hvor der før ikke var noget, og angreb har det med at blive bedre. Beviserne er nye og mangler stadig at blive kontrolleret af andre kryptografer.

## Er data, der er krypteret med Varsto, sikre?

Så vidt man ved i dag, ja.

- **Fildataene er slet ikke berørt.** Resultatet handler om gitre. XChaCha20-Poly1305, BLAKE3 og Argon2id har ikke noget med gitre at gøre.
- **ML-KEM-768 og ML-DSA-65 er ikke brudt**, og den nye algoritme er ikke i nærheden af at bryde dem.
- **Selv et fuldstændigt brud på gitre ville ikke være nok.** En angriber skulle stadig bryde X25519 eller Ed25519, og det kræver en stor kvantecomputer, som ikke findes. Det er netop den situation, hybrider er lavet til.

To forbehold. Varsto er alfasoftware, og det kryptografiske design er endnu ikke gennemgået af uafhængige, så dette indlæg handler om valget af algoritmer og er ikke en garanti for implementeringen. Og ingen kan love, hvad matematikken finder ud af om ti år.

## Hvad vi vil gøre

Vi følger gennemgangen af artiklerne og NIST's anbefalinger. Hvis rådet bliver større parametre eller et andet grundlag, for eksempel HQC, den kodebaserede nøgleudveksling, som NIST valgte i 2025, eller den hashbaserede SLH-DSA til signaturer, bliver Varsto ændret.

Formatet er bygget med det for øje. Hver boks har en formatversion, og krypterede objekter, signaturer og forseglede nøgler er bundet til de algoritmer, de bruger, så et senere format kan bruge andre. I dag kan Varsto ikke skifte algoritmer i en eksisterende boks. En ændring ville komme som en ny formatversion, og i alfastadiet har en ny formatversion betydet, at boksen skulle oprettes på ny.

Kryptografernes råd er det samme som før offentliggørelsen i går: fortsæt overgangen til postkvantekryptering, brug hybrider, og vær klar til at skifte algoritmer. En kvantecomputer bryder RSA og elliptiske kurver langt lettere, end den bryder gitre.
