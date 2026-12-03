---
title: Mitä muutimme NSA:n tiedotteen ja hilapaperien jälkeen
date: 2026-12-03
summary: Mitä tällä viikolla julkaistiin, mikä on vahvistettua ja mikä ei, mitkä Varston osat nojasivat vain klassiseen kryptografiaan ja mitä formaatti 4 muuttaa.
---
Tällä viikolla kryptografiasta tuli kaksi uutiskokonaisuutta. [Aiemmassa kirjoituksessamme](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) kerroimme, miksi Varsto käyttää kvanttiturvallisia algoritmeja. Tämä kirjoitus kertoo, mitä löysimme tarkastellessamme muuta järjestelmää ja mitä tämä julkaisu muuttaa. Kyse on varotoimesta, ei reaktiosta tunnettuun murtoon.

## Mitä julkaistiin

- Yhdysvaltain kyberturvallisuuden kansallinen johtaja (ONCD), NSA ja CISA antoivat 2. joulukuuta 2026 yhteisen lausunnon. Sen mukaan tekoälyyritysten löydöt vaikuttavat joidenkin käytössä olevien salausmenetelmien turvallisuuteen, ja viranomaisten arvion mukaan ne eivät aiheuta välitöntä ja laaja-alaista uhkaa. Lausunto ei nimeä yhtäkään algoritmia.
- NSA julkaisi myös tiedotteen "Immediate Actions to Push Toward Post-Quantum". Se kehottaa siirtymään kvanttiturvallisiin algoritmeihin eikä aseta uutta määräaikaa. Emme voineet lukea itse asiakirjaa. Kuvauksemme perustuu yhteiseen lausuntoon ja julkiseen analyysiin.
- Anthropic julkaisi 30. marraskuuta 2026 neljä teoreettista artikkelia hilakryptografiasta. Pääasiallinen tulos on kvanttialgoritmi joihinkin rakenteellisten hilojen ongelmiin. Kirjoittajat kuvaavat sen asymptoottiseksi ("galaktiseksi") ja käytännössä mahdottomaksi ML-KEM:n ja ML-DSA:n parametrijoukoilla. Klassista parannusta ei raportoitu. Cryptography Incident Review Group neuvoo jatkamaan siirtymää kvanttiturvalliseen salaukseen, käyttämään suurimpia parametrijoukkoja ja suunnittelemaan algoritmien vaihdettavuus.
- Tiivistepohjaiset allekirjoitukset ja symmetriset perusosat, kuten XChaCha20-Poly1305, BLAKE3 ja Argon2id, eivät ole julkaistun tiedon perusteella vaarassa.

## Mikä ei ole vahvistettua

Kryptografi Filippo Valsorda tulkitsee tiedotteen sanamuodon vihjeeksi siitä, että 256-bittiset elliptiset käyrät (P-256, X25519 ja Ed25519) voivat olla oletettua heikompia. NSA ei ole vahvistanut tätä, eikä mikään viranomainen sano niin. Emme tiedä, onko hän oikeassa. Mainitsemme asian, koska siksi emme halunneet minkään Varston osan nojaavan pelkästään näihin käyriin.

## Mitä Varstolla jo oli

Tallennettu data ja allekirjoitettu tietuejono vaativat jo valmiiksi sekä klassisen että kvanttiturvallisen algoritmin: Ed25519:n ja ML-DSA:n yhdessä sekä X25519:n ja ML-KEM:n yhdessä. Hyökkääjän piti murtaa molemmat. Tiettävästi mikään tallennettu data ei siis ole vaarassa kummassakaan tapauksessa.

## Mitä löysimme

Kävimme järjestelmän läpi kysymyksellä "mikä nojaa yhä pelkkiin klassisiin käyriin" ja löysimme viisi kohtaa:

- päivitysten allekirjoitukset
- vertaisyhteyksien (peer-to-peer) siirtokerros
- laiteparin muodostuksen avaintenvaihto
- löytämisviestit (discovery beacon)
- kohtaamispaikan (rendezvous) paikkojen omistajuus

Mikään näistä ei sisällä tallennettuja tiedostoja. Ne ratkaisevat, voitko luottaa päivitykseen, vertaiseen tai uuteen laitteeseen, ja se riittää syyksi kohdella niitä samoin.

## Mitä formaatti 4 muuttaa

Tämä kuvaa, mitä julkaisu sisältää. Alpha-holvit on luotava uudelleen, koska taaksepäin yhteensopivuutta ei ole.

- **Päivitykset.** Julkaisuilla ja päivittäisillä koosteilla on kaksi allekirjoitusta: Ed25519 ja tiivistepohjainen SLH-DSA-SHAKE-256s. Päivittäjä ei asenna mitään, ellei molempia voida todentaa.
- **Vertaisyhteydet.** Ne käyttävät hybridiavaimenvaihtoa X25519 ja ML-KEM-1024, puhtaalla Rustilla ja ilman uutta natiiviriippuvuutta. Lisäksi jokainen yhteys sidotaan laitteen hybridiavaimeen, joten varastettu TLS-varmenne ei yksin riitä.
- **Suuremmat parametrit.** ML-KEM-1024 ja ML-DSA-87 korvaavat ML-KEM-768:n ja ML-DSA-65:n.
- **Vaihdettavat algoritmit.** Algoritmit on merkitty tietueisiin ja laiteavaimet voi vaihtaa, joten tuleva algoritmimuutos ei vaadi uusia laitteita.
- **Laiteparin muodostus.** Siihen lisätään ML-KEM-avaimenvaihto, ja kuusi sanaa on vahvistettava.
- **Kohtaamispaikka.** Paikkojen omistajat allekirjoitetaan hybridillä.
- **Löytämisviestit.** Ne käyttävät symmetristä MAC:ia.
- **Salasanalause.** Argon2id:n oletusmuistivaatimus työpöydällä nousee 256 MiB:iin.
- **Riippuvuudet.** Yksi riippuvuuden tietoturvatiedote on ratkaistu.

## Rehelliset rajat

- Käyttämiämme kvanttiturvallisia kirjastoja (RustCrypto ml-kem, ml-dsa ja slh-dsa) ei ole auditoitu itsenäisesti.
- Varsto itse on alpha-ohjelmisto, eikä sitä ole auditoitu itsenäisesti.
- HTTPS-yhteydet tallennuspalveluihin riippuvat palveluntarjoajien palvelimista, eivät Varstosta. Tiedostojen sisältö salataan ennen kuin se poistuu laitteeltasi, mutta yhteyden suojaaminen on palveluntarjoajan vastuulla.
- Kukaan ei voi sanoa, mitä matematiikka löytää kymmenen vuoden päästä. Tämä muutos vähentää riippuvuuttamme yksittäisestä oletuksesta. Se ei ole takuu.

## Mitä voit tehdä

1. Päivitä julkaisuun, jossa on formaatti 4.
2. Luo holvisi uudelleen. Aiempien formaattien alpha-holveja ei siirretä.
3. Kerro meille, jos löydät ongelman. Tavalliset viat kuuluvat [issues-sivulle](https://github.com/janttsu/varsto/issues). Tietoturvaongelmissa noudata [tietoturvakäytäntöä](../../docs/security-policy.html) äläkä avaa julkista issuea.

Seuraamme jatkossakin tiedotetta, artikkelien arviointia ja NISTin suosituksia, ja kirjoitamme uudelleen, jos neuvo muuttuu.
