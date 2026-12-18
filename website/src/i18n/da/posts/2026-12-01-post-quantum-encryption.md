---
title: Post-kvantekryptering: hvorfor nu, hvad Varsto bruger, og er det stadig sikkert
date: 2026-12-01
summary: Hvorfor filer, der opbevares i årtier, allerede nu bør beskyttes mod kvantecomputere, hvilke algoritmer Varsto bruger, og hvad de gitterresultater, Anthropic offentliggjorde i går, betyder for dem.
---
I går offentliggjorde Anthropic fire forskningsartikler om gitterbaseret kryptografi, matematikken bag de nye standarder for post-kvantekryptering. Den ene beskriver en kvantealgoritme mod den matematik. Varsto bruger de standarder, så i dag er en god dag til at forklare, hvad Varsto gør, hvorfor, og om noget har ændret sig.

Det korte svar: så vidt nogen ved i dag, er data krypteret med Varsto sikre, og Varsto hviler ikke alene på gitre.

## Hvorfor gå over til post-kvantekryptering allerede nu

En tilstrækkelig stor kvantecomputer ville bryde de public key-algoritmer, som næsten alt bruger i dag: RSA og elliptiske kurver, blandt dem X25519 og Ed25519. Ingen har endnu sådan en maskine, og ingen ved, hvornår der kommer en. Der er alligevel tre grunde til ikke at vente.

- **Høst nu, dekrypter senere.** Krypterede data kan kopieres i dag og gemmes, til de kan åbnes. Det, du gemmer på en andens disk eller sky, er præcis den slags data, der kan kopieres.
- **Arkiver lever længe.** Billeder, dokumenter og sikkerhedskopier opbevares i årtier. Krypteringen skal holde, så længe dataene har betydning, ikke kun til næste år.
- **Overgangen er langsom.** At skifte algoritmerne i formater, enheder og software tager år. At begynde, når truslen er reel, er for sent.

Standarderne er klar. I august 2024 færdiggjorde NIST ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) til nøgleudveksling og ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) og SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) til signaturer.

## Hvad Varsto bruger

Varsto har tre lag af kryptografi. Detaljerne står i [formatspecifikationen](../../docs/alpha-0-format.html) og [nøglehierarkiet](../../docs/key-hierarchy.html).

- **Filindhold, filnavne og metadata** krypteres med XChaCha20-Poly1305 under 256-bit-nøgler. Nøgler udledes af hinanden med BLAKE3, og en adgangssætning strækkes med Argon2id. Dette lag er symmetrisk. Kvantecomputere svækker symmetrisk kryptering langt mindre end public key-kryptering, og 256-bit-nøgler giver en bred margin.
- **Nøgler, der rejser til en anden enhed**, når du parrer en ny enhed eller giver nogen adgang til en mappe, forsegles med en hybrid af X25519 og ML-KEM-768. Begge frembringer en hemmelighed, og de to hemmeligheder hashes sammen til den nøgle, der bruges.
- **Signaturer** på enhedsposter og på boksens signerede poster er en hybrid af Ed25519 og ML-DSA-65. En signatur accepteres kun, hvis begge dele kan verificeres.

Grunden til hybriderne er enkel. ML-KEM og ML-DSA er nye, og X25519 og Ed25519 har længe været angrebet uden held, men en kvantecomputer ville bryde dem. Med begge sammen skal en angriber bryde begge: den klassiske del, som kræver en stor kvantecomputer, og post-kvante-delen, som kræver et angreb på gitre, som ingen har.

Ikke alt er hybrid endnu. For eksempel bruger direkte forbindelser mellem dine enheder TLS 1.3 med klassisk nøgleudveksling, og udgivelsesdownloads er signeret med Ed25519. Filindhold rejser inde i de forbindelser som de samme krypterede blokke, der ligger på dine lagringspladser, så en optagelse af en forbindelse i dag afslører ikke filindhold senere.

## Hvad Anthropic offentliggjorde

Ifølge rapporterne ([The Next Web](https://thenextweb.com/news/anthropic-claude-theoretical-attack-post-quantum-encryption), [Pasquale Pillitteri](https://pasqualepillitteri.it/en/news/38170/anthropic-lattice-attack-ml-kem)) præsenterer en af de fire artikler en kvantealgoritme, der løser visse problemer på strukturerede gitre, den slags ML-KEM og ML-DSA er bygget på, hurtigere end nogen tidligere kendt metode. De tre andre styrker det teoretiske grundlag for ustrukturerede gitre.

Hastighedsforbedringen er teoretisk. Den viser sig, når gitterets dimension vokser langt ud over de størrelser, der bruges i praksis. Ved de størrelser, ML-KEM og ML-DSA bruger, koster den nye algoritme langt mere end de allerede kendte angreb, og de var allerede uden for rækkevidde. De kryptografer, der gennemgik arbejdet før offentliggørelsen, kaldte angrebet «galaktisk». Det gælder selv for de mindste parametersæt, ML-KEM-512 og ML-DSA-44. Varsto bruger de mellemste, ML-KEM-768 og ML-DSA-65.

Anthropic siger selv, at resultaterne ikke har praktiske konsekvenser for nutidens sikkerhedssystemer, og tæller stadig begge standarder blandt de stærkeste public key-algoritmer, der findes. Det siger også, at dets langsigtede tillid til strukturerede gitre er lavere end før. Det er en rimelig opsummering: intet er brudt, men der findes en ny slags angreb, hvor der ikke fandtes nogen, og angreb har det med at blive bedre. Beviserne er nye og skal stadig kontrolleres af andre kryptografer.

## Er data krypteret med Varsto sikre?

Så vidt man ved i dag, ja.

- **Fildataene er slet ikke berørt.** Resultatet handler om gitre. XChaCha20-Poly1305, BLAKE3 og Argon2id har intet med dem at gøre.
- **ML-KEM-768 og ML-DSA-65 er ikke brudt**, og den nye algoritme er ikke i nærheden af at bryde dem.
- **Selv et fuldstændigt brud på gitre ville ikke være nok.** En angriber skulle stadig bryde X25519 eller Ed25519, og det kræver en stor kvantecomputer, som ikke findes. Det er netop det tilfælde, hybrider er bygget til.

To ærlige begrænsninger. Varsto er alpha-software, og dens kryptografiske design er endnu ikke gennemgået af en udenforstående, så dette indlæg handler om valget af algoritmer, ikke om en garanti for implementeringen. Og ingen kan love, hvad matematikken finder om ti år.

## Hvad vi vil gøre

Vi følger gennemgangen af artiklerne og det, NIST anbefaler. Hvis rådet bliver større parametre eller andre grundlag, såsom HQC, den kodebaserede nøgleudveksling, NIST valgte i 2025, eller den hashbaserede SLH-DSA til signaturer, vil Varsto ændre sig.

Formatet er bygget med det for øje: hver boks har en formatversion, og krypterede objekter, signaturer og forseglede nøgler er bundet til de algoritmer, de bruger, så et senere format kan bruge andre. Varsto kan i dag ikke skifte algoritmer i en eksisterende boks. En ændring ville komme som en ny formatversion, og i alpha-fasen har en ny formatversion betydet at oprette boksen igen.

Kryptografernes råd er det samme som før gårsdagens offentliggørelse: fortsæt overgangen til post-kvantekryptering, brug hybrider, og vær klar til at skifte algoritmer. En kvantecomputer bryder RSA og elliptiske kurver langt lettere, end den bryder gitre.
