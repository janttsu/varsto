---
title: Ce que nous avons changé après l’avis de la NSA et les articles sur les réseaux euclidiens
date: 2026-12-03
summary: Ce qui a été publié début décembre, ce qui est confirmé et ce qui ne l’est pas, quelles parties de Varsto reposaient sur la seule cryptographie classique, et ce que contiennent désormais les builds quotidiens.
---
Les premiers jours de décembre 2026 ont apporté deux séries de nouvelles sur la cryptographie. Dans [notre article précédent](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html), nous avons expliqué pourquoi Varsto utilise des algorithmes post-quantiques. Cet article raconte ce que nous avons trouvé en examinant le reste du système, et ce que nous avons changé. Les changements sont dans le build quotidien 20261206 et les suivants. Aucune version étiquetée ne les contient encore. La prochaine les contiendra. C’est une précaution, pas une réaction à une faille connue.

## Ce qui a été publié

- Le 30 novembre 2026, Anthropic a publié [quatre articles sur les problèmes de réseaux euclidiens](https://github.com/anthropics/formal-math/tree/main/lattices). Le premier décrit un algorithme quantique pour certains problèmes sur les réseaux structurés. Son titre qualifie l’algorithme de « galactique ». Le dépôt indique que les résultats sont asymptotiques et que les algorithmes ne sont pas praticables pour les jeux de paramètres de ML-KEM et de ML-DSA.
- Le même jour, le Cryptography Incident Review Group a publié [sa première évaluation](https://cirg.org/statements/1/) de ces résultats. Elle indique qu’Anthropic n’a signalé aucune amélioration des attaques classiques contre les cryptosystèmes à réseaux courants. Elle recommande de poursuivre la transition post-quantique, de choisir le niveau de sécurité le plus élevé que chaque application peut supporter, d’utiliser des hybrides fondés sur des mathématiques différentes, et de concevoir les systèmes pour qu’un algorithme puisse être remplacé rapidement.
- Le 2 décembre 2026, l’Office of the National Cyber Director (ONCD), la NSA et la CISA ont publié une [déclaration commune](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities). Elle indique que des entreprises d’IA américaines ont divulgué des découvertes qui touchent la sécurité de certaines cryptographies en usage, et que les agences estiment qu’elles ne présentent pas de menace immédiate et généralisée. Elle ne nomme aucun algorithme.
- La NSA a aussi publié [un avis](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). Nous n’avons pas pu lire le document lui-même. Ce que nous en disons s’appuie sur les passages que Filippo Valsorda cite dans l’article indiqué plus bas. Selon eux, la NSA conseille aux propriétaires, aux exploitants et aux fournisseurs de systèmes de sécurité nationale d’accélérer immédiatement le passage à la cryptographie post-quantique.
- Rien de ce que nous avons lu ne nomme les signatures fondées sur les fonctions de hachage ni les primitives symétriques comme XChaCha20-Poly1305, BLAKE3 et Argon2id. Les articles portent sur les réseaux euclidiens, et la lecture décrite plus bas porte sur les courbes elliptiques.

## Ce qui n’est pas confirmé

Le cryptographe Filippo Valsorda [lit l’avis](https://words.filippo.io/nsa-advisory/) comme disant que les courbes elliptiques de 256 bits (P-256, X25519 et Ed25519) sont probablement cassées ou nettement plus faibles qu’on ne le croyait. C’est son inférence. Il parle de lire entre les lignes. Il se fonde sur une liste qu’il cite dans l’avis : parmi les algorithmes que l’avis demande aux exploitants de repérer, comme non approuvés, figurent EdDSA et les courbes elliptiques autres que P-384 et P-521. La déclaration commune ne nomme aucun algorithme, et nous ne connaissons aucune agence qui ait confirmé sa lecture. Nous ne savons pas s’il a raison. Nous le mentionnons parce que c’est la raison pour laquelle nous ne voulions pas qu’une partie de Varsto dépende uniquement de ces courbes.

Le 3 décembre 2026, OpenSSH a changé deux valeurs par défaut dans son arbre de développement. `ssh-keygen` crée désormais par défaut des clés ECDSA P-384 au lieu de clés Ed25519 ([commit 5b63da24](https://github.com/openssh/openssh-portable/commit/5b63da24)). L’hybride de ML-DSA-44 et d’Ed25519 passe en tête de l’ordre par défaut des algorithmes de signature, suivi d’ECDSA P-384 ([commit 0b47a8f6](https://github.com/openssh/openssh-portable/commit/0b47a8f6)). Les messages de commit n’en donnent aucune raison. Nous les citons seulement comme un changement de valeurs par défaut.

## Ce que Varsto avait déjà

Les données stockées et la chaîne d’enregistrements signés exigeaient déjà à la fois un algorithme classique et un algorithme post-quantique : Ed25519 avec ML-DSA-65, et X25519 avec ML-KEM-768. Un attaquant devait casser les deux. À notre connaissance, aucune donnée stockée n’est donc menacée, dans un cas comme dans l’autre.

## Ce que nous avons trouvé

En passant le système en revue avec la question « qu’est-ce qui repose encore uniquement sur des courbes classiques », nous avons trouvé cinq endroits :

- les signatures des mises à jour
- le transport pair à pair
- l’échange d’appairage
- les balises de découverte
- la propriété des emplacements de rendez-vous

Aucun ne contient de données de fichiers stockées. Ils décident si vous pouvez faire confiance à une mise à jour, à un pair ou à un nouvel appareil, ce qui suffit pour les traiter de la même façon.

## Ce que nous avons changé

Tout ce qui suit est fusionné et se trouve dans le build quotidien 20261206 et les suivants, sauf si une ligne dit le contraire. Rien d’ancien n’est lisible. Les coffres sont recréés, et il n’y a aucune migration depuis un format antérieur.

- **Mises à jour.** La liste des sommes de contrôle de chaque version et de chaque build quotidien exige deux signatures : une signature Ed25519 au format minisign et SLH-DSA-SHAKE-256s, fondée sur le hachage. `varsto update` n’installe rien si les deux ne sont pas vérifiées avec des clés intégrées au programme. Les versions et les builds quotidiens ont des clés distinctes. Le programme de mise à jour de l’application Android vérifie lui aussi les deux signatures. Il a été fusionné après le build 20261206 et arrive donc avec les builds suivants. Un build antérieur à ces changements ne vérifie encore qu’Ed25519 ; la première mise à jour depuis un tel build n’est donc protégée que par une signature.
- **Connexions pair à pair.** Les appareils ne communiquent entre eux qu’avec un échange de clés hybride X25519 et ML-KEM-1024, en Rust pur et sans nouvelle dépendance native. Il n’y a aucun repli vers un échange classique. Chaque connexion est en outre liée aux clés hybrides des appareils : chaque côté signe une valeur propre à la connexion, et rien n’est servi avant que la signature soit vérifiée. Une clé de certificat volée ne suffit donc pas à elle seule.
- **Paramètres plus grands.** Le format 4 utilise ML-KEM-1024 et ML-DSA-87 à la place de ML-KEM-768 et ML-DSA-65. Cela suit le conseil de choisir le niveau de sécurité le plus élevé.
- **Étiquettes d’algorithme.** Chaque signature et chaque clé scellée nomme son algorithme, et la signature couvre ce nom. Aujourd’hui, un lecteur n’accepte qu’un seul ensemble : Ed25519 avec ML-DSA-87, et X25519 avec ML-KEM-1024. Tout le reste est refusé, y compris les algorithmes uniquement classiques et l’ensemble du format 3.
- **Renouvellement des clés.** Un appareil peut remplacer ses clés et garder son identité. Dans un coffre qui compte d’autres appareils, le renouvellement ne compte qu’après avoir été approuvé par un autre appareil. Seul le renouvellement vers de nouvelles clés des mêmes algorithmes est testé. Nous ne prétendons pas qu’un futur changement d’algorithme fonctionnera sans reconfigurer les appareils.
- **Appairage.** L’appairage garde l’échange fondé sur le code (SPAKE2) et ajoute un échange unique X25519 et ML-KEM-1024. L’appareil qui se joint affiche six mots. Vous devez les saisir sur l’appareil qui propose l’appairage avant qu’il envoie quoi que ce soit.
- **Rendez-vous.** Un emplacement appartient à une clé hybride, Ed25519 avec ML-DSA-87. L’écriture et la suppression exigent les deux signatures. C’est le protocole de rendez-vous 2. Les anciens clients et serveurs ne fonctionnent pas avec lui.
- **Balises de découverte.** Elles portent un MAC symétrique (BLAKE3 à clé) sous une clé dérivée de la clé du coffre, au lieu d’une signature Ed25519.
- **Phrases secrètes.** Les nouveaux fichiers de clés sur ordinateur et sur serveur utilisent Argon2id avec 256 MiB de mémoire et trois passes. Les téléphones utilisent 64 MiB, qui est aussi la valeur la plus basse que Varsto accepte.
- **Dépendances.** `ed25519-dalek` est désormais en version 3 et `curve25519-dalek` en version 5.1. Cela résout l’avis [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html).

## Limites honnêtes

- Si Valsorda a raison, la moitié classique de chaque hybride apporte peu. La protection repose alors sur la moitié post-quantique : ML-KEM-1024, ML-DSA-87 et, pour les mises à jour, SLH-DSA.
- Les bibliothèques post-quantiques que nous utilisons n’ont pas fait l’objet d’un audit indépendant : RustCrypto `ml-kem` 0.3.2, `ml-dsa` 0.1.1 et `slh-dsa` 0.2.0-rc.5. Deux de nos dépendances cryptographiques sont des versions préliminaires : `slh-dsa` 0.2.0-rc.5 et `spake2` 0.5.0-pre.0, que l’appairage utilise.
- Varsto lui-même est un logiciel alpha. Il n’existe aucun audit externe de Varsto.
- La cryptographie symétrique est inchangée : XChaCha20-Poly1305, BLAKE3 et Argon2id.
- Le renouvellement des clés n’est pas une récupération après un vol de clé. Un voleur qui détient la clé actuelle peut la renouveler le premier. Le remède est de retirer l’appareil. Un coffre à un seul appareil n’a aucun autre appareil pour approuver un renouvellement ; l’approbation ne le protège donc pas.
- L’échange de clés pair à pair utilise un point de code TLS privé. Ce n’est pas un groupe standard, et seuls les appareils Varsto le parlent.
- Pour les connexions HTTPS vers les fournisseurs de stockage et vers le service de rendez-vous, Varsto propose en premier le groupe hybride standard X25519MLKEM768. Si le serveur ne le prend pas en charge, la connexion se replie sur un échange de clés classique. Le contenu des fichiers est chiffré avant de quitter votre appareil, mais la connexion elle-même n’est qu’aussi solide que le serveur le permet.
- Personne ne peut dire ce que les mathématiques trouveront dans dix ans. Ce changement réduit notre dépendance à une hypothèse unique. Ce n’est pas une garantie.

## Ce que vous pouvez faire

1. Installez le build quotidien 20261206 ou un build plus récent depuis la [page des builds quotidiens](../daily/index.html), ou attendez la prochaine version étiquetée. Les builds quotidiens sont des versions de développement et ne conviennent pas à des données que vous ne pouvez pas vous permettre de perdre.
2. Recréez votre coffre. Les coffres d’un format antérieur sont illisibles et ne sont pas migrés.
3. Dites-nous si vous trouvez un problème. Les bogues ordinaires vont sur la [page des tickets](https://github.com/janttsu/varsto/issues). Pour un problème de sécurité, suivez la [politique de sécurité](../../docs/security-policy.html) et n’ouvrez pas de ticket public.

Nous continuerons de suivre l’avis, la relecture des articles et les recommandations du NIST, et nous écrirons de nouveau si le conseil change.
