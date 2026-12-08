---
title: Kvantsäker kryptering: varför nu, vad Varsto använder och är det fortfarande säkert
date: 2026-12-01
summary: Varför filer som sparas i decennier redan nu bör skyddas mot kvantdatorer, vilka algoritmer Varsto använder och vad de gitterresultat som Anthropic publicerade i går betyder för dem.
---
I går publicerade Anthropic fyra forskningsartiklar om gitterbaserad kryptografi, matematiken bakom de nya standarderna för kvantsäker kryptering. En av dem beskriver en kvantalgoritm mot den matematiken. Varsto använder de standarderna, så i dag är ett bra tillfälle att förklara vad Varsto gör, varför, och om något har ändrats.

Det korta svaret: så vitt någon vet i dag är data som krypterats med Varsto säker, och Varsto förlitar sig inte enbart på gitter.

## Varför gå över till kvantsäker kryptering redan nu

En tillräckligt stor kvantdator skulle bryta de algoritmer med offentlig nyckel som nästan allt använder i dag: RSA och elliptiska kurvor, bland dem X25519 och Ed25519. Ingen har någon sådan maskin ännu, och ingen vet när det kommer att finnas en. Det finns ändå tre skäl att inte vänta.

- **Samla nu, dekryptera senare (harvest now, decrypt later).** Krypterad data kan kopieras i dag och sparas tills den går att öppna. Det du lagrar på någon annans disk eller i någon annans moln är precis den sortens data som kan kopieras.
- **Arkiv lever länge.** Foton, dokument och säkerhetskopior sparas i decennier. Krypteringen måste hålla så länge datan spelar roll, inte bara till nästa år.
- **Migreringen är långsam.** Att byta algoritmer i format, enheter och programvara tar flera år. Att börja först när hotet är verkligt är för sent.

Standarderna är färdiga. I augusti 2024 fastställde NIST ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) för nyckelutbyte samt ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) och SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) för signaturer.

## Vad Varsto använder

Varsto har tre lager av kryptografi. Detaljerna finns i [formatspecifikationen](../../docs/alpha-0-format.html) och [nyckelhierarkin](../../docs/key-hierarchy.html).

- **Filinnehåll, filnamn och metadata** krypteras med XChaCha20-Poly1305 under 256-bitarsnycklar. Nycklarna härleds från varandra med BLAKE3, och en lösenfras förstärks med Argon2id. Det här lagret är symmetriskt. Kvantdatorer försvagar symmetrisk kryptering mycket mindre än kryptering med offentlig nyckel, och 256-bitarsnycklar ger en bred marginal.
- **Nycklar som skickas till en annan enhet**, när du parkopplar en ny enhet eller ger någon åtkomst till en mapp, förseglas med en hybrid av X25519 och ML-KEM-768. Båda ger en hemlighet, och de två hemligheterna hashas ihop till den nyckel som används.
- **Signaturer** på enhetsposter och på valvets signerade poster är en hybrid av Ed25519 och ML-DSA-65. En signatur godtas bara om båda delarna går att verifiera.

Skälet till hybriderna är enkelt. ML-KEM och ML-DSA är nya, och X25519 och Ed25519 har utsatts för angrepp utan framgång under lång tid, men en kvantdator skulle bryta dem. Med båda tillsammans måste en angripare bryta båda: den klassiska delen, vilket kräver en stor kvantdator, och den kvantsäkra delen, vilket kräver ett angrepp på gitter som ingen har.

Allt är inte hybrid ännu. Till exempel använder direkta anslutningar mellan dina enheter TLS 1.3 med klassiskt nyckelutbyte, och nedladdningar av versioner signeras med Ed25519. Filinnehållet går genom de anslutningarna som samma krypterade block som ligger på dina lagringsplatser, så en anslutning som spelas in i dag avslöjar inte filinnehållet senare.

## Vad Anthropic publicerade

Enligt rapporterna ([The Next Web](https://thenextweb.com/news/anthropic-claude-theoretical-attack-post-quantum-encryption), [Pasquale Pillitteri](https://pasqualepillitteri.it/en/news/38170/anthropic-lattice-attack-ml-kem)) ger en av de fyra artiklarna en kvantalgoritm som löser vissa problem på strukturerade gitter, den sorts gitter som ML-KEM och ML-DSA bygger på, snabbare än någon tidigare känd metod. De andra tre stärker det teoretiska underlaget för ostrukturerade gitter.

Uppsnabbningen är teoretisk. Den syns när gitterdimensionen växer långt över de storlekar som används i praktiken. Vid de storlekar som ML-KEM och ML-DSA använder kostar den nya algoritmen mycket mer än de angrepp som redan var kända, och de låg utom räckhåll. De kryptografer som granskade arbetet före publiceringen kallade angreppet "galaktiskt". Det gäller även de minsta parameteruppsättningarna, ML-KEM-512 och ML-DSA-44. Varsto använder de mellersta, ML-KEM-768 och ML-DSA-65.

Anthropic själva säger att resultaten saknar praktiska följder för dagens säkerhetssystem, och räknar fortfarande båda standarderna till de starkaste algoritmerna med offentlig nyckel som finns. De säger också att deras långsiktiga förtroende för strukturerade gitter är lägre än tidigare. Det är en rättvis sammanfattning: inget är brutet, men det finns nu en ny sorts angrepp där det förut inte fanns någon, och angrepp brukar bli bättre. Bevisen är nya och måste fortfarande granskas av andra kryptografer.

## Är data som krypterats med Varsto säker?

Så vitt man vet i dag, ja.

- **Fildatan påverkas inte alls.** Resultatet gäller gitter. XChaCha20-Poly1305, BLAKE3 och Argon2id har inget med dem att göra.
- **ML-KEM-768 och ML-DSA-65 är inte brutna**, och den nya algoritmen är inte i närheten av att bryta dem.
- **Inte ens ett fullständigt brott på gitter skulle räcka.** En angripare skulle ändå behöva bryta X25519 eller Ed25519, och det kräver en stor kvantdator som inte finns. Det är precis det fall som hybrider är byggda för.

Två ärliga begränsningar. Varsto är alfaprogramvara och dess kryptografiska design har inte granskats av någon utomstående ännu, så det här inlägget handlar om valet av algoritmer, inte om en garanti för implementationen. Och ingen kan lova vad matematiken hittar om tio år.

## Vad vi kommer att göra

Vi följer granskningen av artiklarna och vad NIST rekommenderar. Om rådet blir större parametrar eller andra grunder, till exempel HQC, det kodbaserade nyckelutbyte som NIST valde 2025, eller den hashbaserade SLH-DSA för signaturer, kommer Varsto att ändras.

Formatet är byggt med det i åtanke: varje valv har en formatversion, och krypterade objekt, signaturer och förseglade nycklar är bundna till de algoritmer de använder, så ett senare format kan använda andra. Varsto kan i dag inte byta algoritmer i ett befintligt valv. En ändring skulle komma som en ny formatversion, och under alfafasen har en ny formatversion inneburit att valvet måste skapas på nytt.

Kryptografernas råd är detsamma som före gårdagens publicering: fortsätt gå över till kvantsäker kryptering, använd hybrider och var beredd att byta algoritmer. En kvantdator bryter RSA och elliptiska kurvor mycket lättare än den bryter gitter.
