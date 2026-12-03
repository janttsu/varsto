---
title: Vad vi ändrade efter NSA:s rådgivning och gitterartiklarna
date: 2026-12-03
summary: Vad som publicerades den här veckan, vad som är bekräftat och vad som inte är det, vilka delar av Varsto som bara förlitade sig på klassisk kryptografi och vad format 4 ändrar.
---
Den här veckan kom två nyheter om kryptografi. I [vårt tidigare inlägg](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) förklarade vi varför Varsto använder kvantsäkra algoritmer. Det här inlägget handlar om vad vi hittade när vi gick igenom resten av systemet och vad den här versionen ändrar. Det är en försiktighetsåtgärd, inte en reaktion på ett känt genombrott.

## Vad som publicerades

- Den 2 december 2026 utfärdade ONCD (USA:s nationella cyberdirektör), NSA och CISA ett gemensamt uttalande. Det säger att upptäckter från AI-företag påverkar säkerheten hos viss kryptografi som används, och att myndigheterna bedömer att de inte utgör ett omedelbart och utbrett hot. Uttalandet nämner ingen algoritm.
- NSA publicerade också en rådgivning med titeln "Immediate Actions to Push Toward Post-Quantum". Den uppmanar till övergång till kvantsäkra algoritmer och sätter ingen ny tidsgräns. Vi kunde inte läsa själva dokumentet. Vår redogörelse bygger på det gemensamma uttalandet och på offentlig analys.
- Den 30 november 2026 publicerade Anthropic fyra teoretiska artiklar om gitterkryptografi. Huvudresultatet är en kvantalgoritm för vissa problem på strukturerade gitter. Författarna beskriver den som asymptotisk ("galaktisk") och inte praktisk för parameteruppsättningarna i ML-KEM och ML-DSA. Ingen klassisk förbättring rapporterades. Cryptography Incident Review Group rekommenderar att övergången till kvantsäker kryptering fortsätter, att de högsta parameteruppsättningarna används och att man konstruerar för utbytbara algoritmer.
- Hashbaserade signaturer och symmetriska primitiver, bland dem XChaCha20-Poly1305, BLAKE3 och Argon2id, påverkas inte av något som har publicerats.

## Vad som inte är bekräftat

Kryptografen Filippo Valsorda läser rådgivningens formuleringar som en antydan om att 256-bitars elliptiska kurvor (P-256, X25519 och Ed25519) kan vara svagare än man trott. NSA har inte bekräftat detta, och ingen myndighet säger det. Vi vet inte om han har rätt. Vi nämner det eftersom det är skälet till att vi inte ville att någon del av Varsto skulle bero enbart på de kurvorna.

## Vad Varsto redan hade

Lagrad data och den signerade postkedjan krävde redan både en klassisk och en kvantsäker algoritm: Ed25519 tillsammans med ML-DSA, och X25519 tillsammans med ML-KEM. En angripare måste bryta båda. Så vitt någon vet är alltså ingen lagrad data i fara, vare sig det ena eller andra visar sig stämma.

## Vad vi hittade

När vi gick igenom systemet med frågan "vad förlitar sig fortfarande enbart på klassiska kurvor" hittade vi fem ställen:

- uppdateringssignaturer
- transporten mellan enheter (peer-to-peer)
- utbytet vid parkoppling
- upptäcktssignaler (discovery beacons)
- ägarskapet till platserna vid mötespunkten (rendezvous)

Inget av dem innehåller lagrade filer. De avgör om du kan lita på en uppdatering, en peer eller en ny enhet, och det är skäl nog att behandla dem på samma sätt.

## Vad format 4 ändrar

Detta beskriver vad versionen innehåller. Alfavalv måste skapas på nytt, eftersom det inte finns någon bakåtkompatibilitet.

- **Uppdateringar.** Versioner och dagliga byggen bär två signaturer: Ed25519 och den hashbaserade SLH-DSA-SHAKE-256s. Uppdateraren installerar ingenting om inte båda kan verifieras.
- **Peer-to-peer-anslutningar.** De använder ett hybrid nyckelutbyte med X25519 och ML-KEM-1024, i ren Rust och utan nytt inbyggt beroende. Varje anslutning binds dessutom till enhetens hybridnyckel, så ett stulet TLS-certifikat räcker inte ensamt.
- **Större parametrar.** ML-KEM-1024 och ML-DSA-87 ersätter ML-KEM-768 och ML-DSA-65.
- **Utbytbara algoritmer.** Algoritmer märks upp i posterna och enhetsnycklar kan roteras, så en framtida algoritmändring kräver inga nya enheter.
- **Parkoppling.** Den får ett ML-KEM-utbyte och kräver att du bekräftar sex ord.
- **Mötespunkt.** Platsägare signeras med hybrid.
- **Upptäcktssignaler.** De använder en symmetrisk MAC.
- **Lösenfras.** Standardminnet för Argon2id på skrivbordet höjs till 256 MiB.
- **Beroenden.** En säkerhetsrådgivning för ett beroende har åtgärdats.

## Ärliga gränser

- De kvantsäkra bibliotek vi använder (RustCrypto ml-kem, ml-dsa och slh-dsa) har inte granskats oberoende.
- Varsto är i sig alfaprogramvara och har inte granskats oberoende.
- HTTPS-anslutningar till lagringsleverantörer beror på leverantörernas servrar, inte på Varsto. Filernas innehåll krypteras innan det lämnar din enhet, men anslutningen är leverantörens att skydda.
- Ingen kan säga vad matematiken hittar om tio år. Ändringen minskar hur mycket vi beror på ett enskilt antagande. Den är ingen garanti.

## Vad du kan göra

1. Uppdatera till versionen med format 4.
2. Skapa ditt valv på nytt. Alfavalv med ett tidigare format migreras inte.
3. Berätta för oss om du hittar ett problem. Vanliga fel hör hemma på [issues-sidan](https://github.com/janttsu/varsto/issues). För säkerhetsproblem, följ [säkerhetspolicyn](../../docs/security-policy.html) och öppna inte ett offentligt ärende.

Vi fortsätter följa rådgivningen, granskningen av artiklarna och NIST:s rekommendationer, och skriver igen om rådet ändras.
