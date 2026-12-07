---
title: Vad vi ändrade efter NSA:s rådgivning och gitterartiklarna
date: 2026-12-03
summary: Vad som publicerades i början av december, vad som är bekräftat och vad som inte är det, vilka delar av Varsto som bara förlitade sig på klassisk kryptografi och vad de dagliga byggena nu innehåller.
---
De första dagarna i december 2026 kom två nyheter om kryptografi. I [vårt tidigare inlägg](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) förklarade vi varför Varsto använder kvantsäkra algoritmer. Det här inlägget handlar om vad vi hittade när vi gick igenom resten av systemet och vad vi ändrade. Ändringarna finns i det dagliga bygget 20261206 och senare. Ingen taggad version innehåller dem ännu. Nästa taggade version gör det. Det är en försiktighetsåtgärd, inte en reaktion på ett känt genombrott.

## Vad som publicerades

- Den 30 november 2026 publicerade Anthropic [fyra artiklar om gitterproblem](https://github.com/anthropics/formal-math/tree/main/lattices). Den första beskriver en kvantalgoritm för vissa problem på strukturerade gitter. Dess titel kallar algoritmen "galaktisk". Arkivet säger att resultaten är asymptotiska och att algoritmerna inte är praktiska för parameteruppsättningarna i ML-KEM och ML-DSA.
- Samma dag publicerade Cryptography Incident Review Group [sin första bedömning](https://cirg.org/statements/1/) av resultaten. Den säger att Anthropic uppgav sig inte ha funnit någon förbättring av klassiska angrepp mot gängse gitterkryptosystem. Gruppen rekommenderar att övergången till kvantsäker kryptografi fortsätter, att man väljer den högsta säkerhetsnivå som varje tillämpning kan stödja, att man använder hybrider som bygger på olika matematik och att man konstruerar system så att ett schema snabbt kan bytas ut.
- Den 2 december 2026 utfärdade Office of the National Cyber Director (ONCD), NSA och CISA ett [gemensamt uttalande](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities). Det säger att amerikanska AI-företag har redovisat upptäckter som påverkar säkerheten hos viss kryptografi som används, och att myndigheterna bedömer att de inte utgör ett omedelbart och utbrett hot. Uttalandet nämner ingen algoritm.
- NSA publicerade också [en rådgivning](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). Vi kunde inte läsa själva dokumentet. Det vi säger om den bygger på de stycken som Filippo Valsorda citerar i inlägget som länkas nedan. Enligt dem råder NSA ägare, operatörer och leverantörer av system för nationell säkerhet att genast påskynda övergången till kvantsäker kryptografi.
- Inget vi har läst nämner hashbaserade signaturer eller symmetriska primitiver som XChaCha20-Poly1305, BLAKE3 och Argon2id. Artiklarna handlar om gitter, och den tolkning som beskrivs nedan handlar om elliptiska kurvor.

## Vad som inte är bekräftat

Kryptografen Filippo Valsorda [läser rådgivningen](https://words.filippo.io/nsa-advisory/) som att 256-bitars elliptiska kurvor (P-256, X25519 och Ed25519) sannolikt är brutna eller betydligt svagare än man trott. Det är hans slutsats. Han kallar det att läsa mellan raderna. Han grundar den på en lista som han citerar ur rådgivningen: bland de algoritmer som operatörerna uppmanas leta efter, som icke godkända, finns EdDSA och andra elliptiska kurvor än P-384 och P-521. Det gemensamma uttalandet nämner ingen algoritm, och vi känner inte till någon myndighet som har bekräftat hans tolkning. Vi vet inte om han har rätt. Vi nämner det eftersom det är skälet till att vi inte ville att någon del av Varsto skulle bero enbart på de kurvorna.

Den 3 december 2026 ändrade OpenSSH två standardvärden i sitt utvecklingsträd. `ssh-keygen` skapar nu ECDSA P-384-nycklar som standard i stället för Ed25519-nycklar ([commit 5b63da24](https://github.com/openssh/openssh-portable/commit/5b63da24)). Hybriden av ML-DSA-44 och Ed25519 står nu först i standardordningen för signaturalgoritmer, följd av ECDSA P-384 ([commit 0b47a8f6](https://github.com/openssh/openssh-portable/commit/0b47a8f6)). Commit-meddelandena anger ingen orsak. Vi hänvisar till dem bara som en ändring av standardvärden.

## Vad Varsto redan hade

Lagrad data och den signerade postkedjan krävde redan både en klassisk och en kvantsäker algoritm: Ed25519 tillsammans med ML-DSA-65, och X25519 tillsammans med ML-KEM-768. En angripare måste bryta båda. Så vitt någon vet är alltså ingen lagrad data i fara, vare sig det ena eller andra visar sig stämma.

## Vad vi hittade

När vi gick igenom systemet med frågan "vad förlitar sig fortfarande enbart på klassiska kurvor" hittade vi fem ställen:

- uppdateringssignaturer
- transporten mellan enheter (peer-to-peer)
- utbytet vid parkoppling
- upptäcktssignaler (discovery beacons)
- ägarskapet till platserna vid mötespunkten (rendezvous)

Inget av dem innehåller lagrade filer. De avgör om du kan lita på en uppdatering, en peer eller en ny enhet, och det är skäl nog att behandla dem på samma sätt.

## Vad vi ändrade

Allt nedan är infogat och finns i det dagliga bygget 20261206 och senare, om inte en rad säger något annat. Inget gammalt går att läsa. Valv skapas på nytt, och det finns ingen migrering från ett tidigare format.

- **Uppdateringar.** Kontrollsummelistan för varje version och varje dagligt bygge kräver två signaturer: en Ed25519-signatur i minisign-format och den hashbaserade SLH-DSA-SHAKE-256s. `varsto update` installerar ingenting om inte båda kan verifieras mot nycklar som är inbyggda i programmet. Versioner och dagliga byggen har separata nycklar. Uppdateraren i Android-appen kontrollerar också båda signaturerna. Den infogades efter bygge 20261206 och följer därför med i byggena efter det. Ett bygge som är äldre än dessa ändringar kontrollerar fortfarande bara Ed25519, så den första uppdateringen från ett sådant bygge skyddas av en enda signatur.
- **Peer-to-peer-anslutningar.** Enheter talar med varandra bara med ett hybrid nyckelutbyte med X25519 och ML-KEM-1024, i ren Rust och utan nytt inbyggt beroende. Det finns ingen reservväg till ett klassiskt utbyte. Varje anslutning binds dessutom till enheternas hybridnycklar: vardera sidan signerar ett värde som är unikt för anslutningen, och ingenting levereras förrän signaturen har verifierats. En stulen certifikatnyckel räcker alltså inte ensam.
- **Större parametrar.** Format 4 använder ML-KEM-1024 och ML-DSA-87 i stället för ML-KEM-768 och ML-DSA-65. Det följer rådet att välja den högsta säkerhetsnivån.
- **Algoritmmärkning.** Varje signatur och varje förseglad nyckel anger sin algoritm, och signaturen omfattar namnet. I dag godtar en läsare exakt en uppsättning: Ed25519 med ML-DSA-87, och X25519 med ML-KEM-1024. Allt annat avvisas, även algoritmer som bara är klassiska och uppsättningen i format 3.
- **Nyckelrotation.** En enhet kan byta sina nycklar och behålla sin identitet. I ett valv med andra enheter räknas rotationen först när en annan enhet har godkänt den. Bara rotation till nya nycklar med samma algoritmer är testad. Vi påstår inte att en framtida algoritmändring fungerar utan att enheterna sätts upp på nytt.
- **Parkoppling.** Parkopplingen behåller det kodbaserade utbytet (SPAKE2) och lägger till ett engångsutbyte med X25519 och ML-KEM-1024. Den anslutande enheten visar sex ord. Du måste skriva in dem på den enhet som erbjuder parkopplingen innan den skickar något.
- **Mötespunkt.** En plats ägs av en hybridnyckel, Ed25519 med ML-DSA-87. Skrivning och radering kräver båda signaturerna. Detta är mötespunktsprotokoll 2. Äldre klienter och servrar fungerar inte med det.
- **Upptäcktssignaler.** De bär en symmetrisk MAC (nyckelad BLAKE3) under en nyckel som härleds från valvnyckeln, i stället för en Ed25519-signatur.
- **Lösenfraser.** Nya nyckelfiler på skrivbord och servrar använder Argon2id med 256 MiB minne och tre pass. Telefoner använder 64 MiB, vilket också är det lägsta värde som Varsto godtar.
- **Beroenden.** `ed25519-dalek` är nu version 3 och `curve25519-dalek` version 5.1. Detta åtgärdar rådgivningen [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html).

## Ärliga gränser

- Om Valsorda har rätt tillför den klassiska halvan av varje hybrid inte mycket. Skyddet vilar då på den kvantsäkra halvan: ML-KEM-1024, ML-DSA-87 och, för uppdateringar, SLH-DSA.
- De kvantsäkra bibliotek vi använder har inte granskats oberoende: RustCrypto `ml-kem` 0.3.2, `ml-dsa` 0.1.1 och `slh-dsa` 0.2.0-rc.5. Två av våra kryptografiska beroenden är förhandsversioner: `slh-dsa` 0.2.0-rc.5 och `spake2` 0.5.0-pre.0, som parkopplingen använder.
- Varsto är i sig alfaprogramvara. Ingen extern granskning av Varsto finns.
- Den symmetriska kryptografin är oförändrad: XChaCha20-Poly1305, BLAKE3 och Argon2id.
- Nyckelrotation är ingen återhämtning från en stulen nyckel. En tjuv som har den aktuella nyckeln kan rotera först. Botemedlet är att ta bort enheten. Ett valv med en enda enhet har ingen annan enhet som kan godkänna en rotation, så godkännandet skyddar det inte.
- Nyckelutbytet mellan peers använder en privat TLS-kodpunkt. Det är ingen standardgrupp, och bara Varsto-enheter talar den.
- Vid HTTPS-anslutningar till lagringsleverantörer och till mötespunktstjänsten erbjuder Varsto först standardgruppen X25519MLKEM768 för hybrid. Om servern inte stöder den faller anslutningen tillbaka på ett klassiskt nyckelutbyte. Filernas innehåll krypteras innan det lämnar din enhet, men själva anslutningen är bara så stark som servern tillåter.
- Ingen kan säga vad matematiken hittar om tio år. Ändringen minskar hur mycket vi beror på ett enskilt antagande. Den är ingen garanti.

## Vad du kan göra

1. Installera det dagliga bygget 20261206 eller ett senare från [sidan för dagliga byggen](../daily/index.html), eller vänta på nästa taggade version. Dagliga byggen är utvecklingsbyggen och är inte till för data du inte har råd att förlora.
2. Skapa ditt valv på nytt. Valv med ett tidigare format kan inte läsas och migreras inte.
3. Berätta för oss om du hittar ett problem. Vanliga fel hör hemma på [issues-sidan](https://github.com/janttsu/varsto/issues). För säkerhetsproblem, följ [säkerhetspolicyn](../../docs/security-policy.html) och öppna inte ett offentligt ärende.

Vi fortsätter följa rådgivningen, granskningen av artiklarna och NIST:s rekommendationer, och skriver igen om rådet ändras.
