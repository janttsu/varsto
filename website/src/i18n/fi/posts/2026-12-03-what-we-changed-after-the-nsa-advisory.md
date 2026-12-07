---
title: Mitä muutimme NSA:n tiedotteen ja hilapaperien jälkeen
date: 2026-12-03
summary: Mitä joulukuun alussa julkaistiin, mikä on vahvistettua ja mikä ei, mitkä Varston osat nojasivat vain klassiseen kryptografiaan ja mitä päivittäiset koosteet nyt sisältävät.
---
Joulukuun 2026 ensimmäisinä päivinä kryptografiasta tuli kaksi uutiskokonaisuutta. [Aiemmassa kirjoituksessamme](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) kerroimme, miksi Varsto käyttää kvanttiturvallisia algoritmeja. Tämä kirjoitus kertoo, mitä löysimme tarkastellessamme muuta järjestelmää ja mitä muutimme. Muutokset ovat päivittäisessä koosteessa 20261206 ja sitä uudemmissa. Yksikään versiomerkitty julkaisu ei vielä sisällä niitä. Seuraava versiomerkitty julkaisu sisältää. Kyse on varotoimesta, ei reaktiosta tunnettuun murtoon.

## Mitä julkaistiin

- Anthropic julkaisi 30. marraskuuta 2026 [neljä artikkelia hilaongelmista](https://github.com/anthropics/formal-math/tree/main/lattices). Ensimmäinen niistä kuvaa kvanttialgoritmin joihinkin rakenteellisten hilojen ongelmiin. Artikkelin otsikko kutsuu algoritmia "galaktiseksi". Julkaisuarkiston mukaan tulokset ovat asymptoottisia, eivätkä algoritmit ole käytännöllisiä ML-KEM:n ja ML-DSA:n parametrijoukoilla.
- Samana päivänä Cryptography Incident Review Group julkaisi [ensimmäisen arvionsa](https://cirg.org/statements/1/) näistä tuloksista. Sen mukaan Anthropic kertoi, ettei se löytänyt parannusta klassisiin hyökkäyksiin yleisiä hilakryptojärjestelmiä vastaan. Se suosittelee jatkamaan siirtymää kvanttiturvalliseen salaukseen, valitsemaan korkeimman turvallisuustason, jota kukin sovellus pystyy tukemaan, käyttämään hybridejä, jotka perustuvat eri matematiikkaan, ja suunnittelemaan järjestelmät niin, että yksi menetelmä voidaan vaihtaa nopeasti.
- Yhdysvaltain kyberturvallisuuden kansallinen johtaja (ONCD), NSA ja CISA antoivat 2. joulukuuta 2026 [yhteisen lausunnon](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities). Sen mukaan yhdysvaltalaiset tekoälyyritykset ovat julkistaneet löytöjä, jotka vaikuttavat joidenkin käytössä olevien salausmenetelmien turvallisuuteen, ja viranomaisten arvion mukaan ne eivät aiheuta välitöntä ja laaja-alaista uhkaa. Lausunto ei nimeä yhtäkään algoritmia.
- NSA julkaisi myös [tiedotteen](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). Emme voineet lukea itse asiakirjaa. Se, mitä sanomme siitä, perustuu kohtiin, jotka Filippo Valsorda lainaa alla linkitetyssä kirjoituksessaan. Niiden mukaan NSA kehottaa kansallisen turvallisuuden järjestelmien omistajia, ylläpitäjiä ja toimittajia nopeuttamaan siirtymää kvanttiturvalliseen kryptografiaan välittömästi.
- Mikään lukemamme ei nimeä tiivistepohjaisia allekirjoituksia eikä symmetrisiä perusosia, kuten XChaCha20-Poly1305, BLAKE3 ja Argon2id. Artikkelit koskevat hiloja, ja alla kuvattu tulkinta koskee elliptisiä käyriä.

## Mikä ei ole vahvistettua

Kryptografi Filippo Valsorda [tulkitsee tiedotteen](https://words.filippo.io/nsa-advisory/) sanovan, että 256-bittiset elliptiset käyrät (P-256, X25519 ja Ed25519) ovat todennäköisesti murrettuja tai merkittävästi oletettua heikompia. Tämä on hänen oma päätelmänsä. Hän sanoo lukevansa rivien välistä. Hän perustaa sen luetteloon, jonka hän lainaa tiedotteesta: algoritmeihin, joita ylläpitäjien tulee etsiä hyväksymättöminä, kuuluvat EdDSA ja muut elliptiset käyrät kuin P-384 ja P-521. Yhteinen lausunto ei nimeä yhtäkään algoritmia, emmekä tiedä yhtäkään viranomaista, joka olisi vahvistanut hänen tulkintansa. Emme tiedä, onko hän oikeassa. Mainitsemme asian, koska siksi emme halunneet minkään Varston osan nojaavan pelkästään näihin käyriin.

OpenSSH muutti 3. joulukuuta 2026 kehityshaarassaan kahta oletusarvoa. `ssh-keygen` luo nyt oletuksena ECDSA P-384 -avaimia Ed25519-avainten sijaan ([commit 5b63da24](https://github.com/openssh/openssh-portable/commit/5b63da24)). ML-DSA-44:n ja Ed25519:n hybridi on nyt allekirjoitusalgoritmien oletusjärjestyksessä ensimmäisenä, ja sitä seuraa ECDSA P-384 ([commit 0b47a8f6](https://github.com/openssh/openssh-portable/commit/0b47a8f6)). Commit-viestit eivät kerro syytä. Viittaamme niihin vain oletusarvojen muutoksena.

## Mitä Varstolla jo oli

Tallennettu data ja allekirjoitettu tietuejono vaativat jo valmiiksi sekä klassisen että kvanttiturvallisen algoritmin: Ed25519:n ja ML-DSA-65:n yhdessä sekä X25519:n ja ML-KEM-768:n yhdessä. Hyökkääjän piti murtaa molemmat. Tiettävästi mikään tallennettu data ei siis ole vaarassa kummassakaan tapauksessa.

## Mitä löysimme

Kävimme järjestelmän läpi kysymyksellä "mikä nojaa yhä pelkkiin klassisiin käyriin" ja löysimme viisi kohtaa:

- päivitysten allekirjoitukset
- vertaisyhteyksien (peer-to-peer) siirtokerros
- laiteparin muodostuksen avaintenvaihto
- löytämisviestit (discovery beacon)
- kohtaamispaikan (rendezvous) paikkojen omistajuus

Mikään näistä ei sisällä tallennettuja tiedostoja. Ne ratkaisevat, voitko luottaa päivitykseen, vertaiseen tai uuteen laitteeseen, ja se riittää syyksi kohdella niitä samoin.

## Mitä muutimme

Kaikki alla oleva on yhdistetty päähaaraan ja sisältyy päivittäiseen koosteeseen 20261206 ja sitä uudempiin, ellei rivillä toisin sanota. Mikään vanha ei ole luettavissa. Holvit luodaan uudelleen, eikä aiemmasta formaatista ole siirtoa.

- **Päivitykset.** Jokaisen julkaisun ja päivittäisen koosteen tarkistussummaluettelo vaatii kaksi allekirjoitusta: Ed25519-allekirjoituksen minisign-muodossa ja tiivistepohjaisen SLH-DSA-SHAKE-256s:n. `varsto update` ei asenna mitään, ellei molempia voida todentaa ohjelmaan sisäänrakennetuilla avaimilla. Julkaisuilla ja päivittäisillä koosteilla on eri avaimet. Android-sovelluksen päivittäjä tarkistaa myös molemmat allekirjoitukset. Se yhdistettiin koosteen 20261206 jälkeen, joten se tulee sitä uudempien koosteiden mukana. Näitä muutoksia vanhempi kooste tarkistaa yhä vain Ed25519:n, joten ensimmäistä päivitystä sellaisesta koosteesta suojaa yksi allekirjoitus.
- **Vertaisyhteydet.** Laitteet puhuvat keskenään vain hybridiavaimenvaihdolla X25519 ja ML-KEM-1024, puhtaalla Rustilla ja ilman uutta natiiviriippuvuutta. Paluuta klassiseen avaimenvaihtoon ei ole. Lisäksi jokainen yhteys sidotaan laitteiden hybridiavaimiin: kumpikin osapuoli allekirjoittaa arvon, joka on yksilöllinen yhteydelle, eikä mitään luovuteta ennen kuin allekirjoitus on todennettu. Varastettu varmenneavain ei siis yksin riitä.
- **Suuremmat parametrit.** Formaatti 4 käyttää ML-KEM-1024:ää ja ML-DSA-87:ää ML-KEM-768:n ja ML-DSA-65:n sijaan. Tämä noudattaa neuvoa valita korkein turvallisuustaso.
- **Algoritmimerkinnät.** Jokainen allekirjoitus ja jokainen sinetöity avain nimeää algoritminsa, ja allekirjoitus kattaa nimen. Nykyisin lukija hyväksyy täsmälleen yhden joukon: Ed25519 ja ML-DSA-87 sekä X25519 ja ML-KEM-1024. Kaikki muu hylätään, myös pelkästään klassiset algoritmit ja formaatin 3 joukko.
- **Avainten uusiminen.** Laite voi uusia avaimensa ja säilyttää identiteettinsä. Holvissa, jossa on muita laitteita, uusiminen lasketaan vasta, kun toinen laite on vahvistanut sen. Testattu on vain uusiminen samojen algoritmien uusiin avaimiin. Emme väitä, että tuleva algoritmin vaihto toimisi ilman laitteiden asettamista uudelleen.
- **Laiteparin muodostus.** Laiteparin muodostus säilyttää koodiin perustuvan avaintenvaihdon (SPAKE2) ja lisää kertaluonteisen X25519:n ja ML-KEM-1024:n avaintenvaihdon. Liittyvä laite näyttää kuusi sanaa. Ne on kirjoitettava tarjoavalla laitteella ennen kuin se lähettää mitään.
- **Kohtaamispaikka.** Paikan omistaa hybridiavain, Ed25519 ja ML-DSA-87. Kirjoittaminen ja poistaminen vaativat molemmat allekirjoitukset. Tämä on kohtaamispaikan protokolla 2. Vanhemmat asiakkaat ja palvelimet eivät toimi sen kanssa.
- **Löytämisviestit.** Niissä on symmetrinen MAC (avaimellinen BLAKE3) holviavaimesta johdetulla avaimella Ed25519-allekirjoituksen sijaan.
- **Salasanalauseet.** Työpöytien ja palvelimien uudet avaintiedostot käyttävät Argon2id:tä 256 MiB:n muistilla ja kolmella kierroksella. Puhelimet käyttävät 64 MiB:ää, joka on myös pienin arvo, jonka Varsto hyväksyy.
- **Riippuvuudet.** `ed25519-dalek` on nyt versio 3 ja `curve25519-dalek` versio 5.1. Tämä ratkaisee tietoturvatiedotteen [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html).

## Rehelliset rajat

- Jos Valsorda on oikeassa, kunkin hybridin klassinen puoli lisää vain vähän. Suoja nojaa silloin kvanttiturvalliseen puoleen: ML-KEM-1024:ään, ML-DSA-87:ään ja päivityksissä SLH-DSA:han.
- Käyttämiämme kvanttiturvallisia kirjastoja ei ole auditoitu itsenäisesti: RustCrypto `ml-kem` 0.3.2, `ml-dsa` 0.1.1 ja `slh-dsa` 0.2.0-rc.5. Kaksi kryptografisista riippuvuuksistamme on esiversioita: `slh-dsa` 0.2.0-rc.5 ja `spake2` 0.5.0-pre.0, jota laiteparin muodostus käyttää.
- Varsto itse on alpha-ohjelmisto. Varstoa ei ole auditoinut ulkopuolinen taho.
- Symmetrinen kryptografia on ennallaan: XChaCha20-Poly1305, BLAKE3 ja Argon2id.
- Avainten uusiminen ei ole palautumista varastetusta avaimesta. Varas, jolla on nykyinen avain, voi uusia avaimet ensin. Korjaus on poistaa laite. Holvilla, jossa on vain yksi laite, ei ole toista laitetta vahvistamassa uusimista, joten vahvistus ei suojaa sitä.
- Vertaisyhteyksien avaimenvaihto käyttää yksityistä TLS-koodipistettä. Se ei ole standardiryhmä, ja vain Varston laitteet puhuvat sitä.
- HTTPS-yhteyksissä tallennuspalveluihin ja kohtaamispaikkapalveluun Varsto tarjoaa ensin standardia hybridiryhmää X25519MLKEM768. Jos palvelin ei tue sitä, yhteys palaa klassiseen avaimenvaihtoon. Tiedostojen sisältö salataan ennen kuin se poistuu laitteeltasi, mutta itse yhteys on vain niin vahva kuin palvelin sallii.
- Kukaan ei voi sanoa, mitä matematiikka löytää kymmenen vuoden päästä. Tämä muutos vähentää riippuvuuttamme yksittäisestä oletuksesta. Se ei ole takuu.

## Mitä voit tehdä

1. Asenna päivittäinen kooste 20261206 tai uudempi [päivittäisten koosteiden sivulta](../daily/index.html) tai odota seuraavaa versiomerkittyä julkaisua. Päivittäiset koosteet ovat kehitysversioita, eivätkä ne sovi tiedoille, joita et voi menettää.
2. Luo holvisi uudelleen. Aiempien formaattien holveja ei voi lukea, eikä niitä siirretä.
3. Kerro meille, jos löydät ongelman. Tavalliset viat kuuluvat [issues-sivulle](https://github.com/janttsu/varsto/issues). Tietoturvaongelmissa noudata [tietoturvakäytäntöä](../../docs/security-policy.html) äläkä avaa julkista issuea.

Seuraamme jatkossakin tiedotetta, artikkelien arviointia ja NISTin suosituksia, ja kirjoitamme uudelleen, jos neuvo muuttuu.
