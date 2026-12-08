---
title: Chiffrement post-quantique : pourquoi maintenant, ce que Varsto utilise, et est-ce toujours sûr
date: 2026-12-01
summary: Pourquoi les fichiers conservés pendant des décennies devraient déjà être protégés contre les ordinateurs quantiques, quels algorithmes Varsto utilise, et ce que les résultats sur les réseaux euclidiens publiés hier par Anthropic signifient pour eux.
---
Hier, Anthropic a publié quatre articles de recherche sur la cryptographie fondée sur les réseaux euclidiens, les mathématiques qui sous-tendent les nouveaux standards de chiffrement post-quantique. L’un d’eux décrit un algorithme quantique contre ces mathématiques. Varsto utilise ces standards, alors c’est le bon jour pour expliquer ce que fait Varsto, pourquoi, et si quelque chose a changé.

La réponse courte : d’après ce que l’on sait aujourd’hui, les données chiffrées avec Varsto sont sûres, et Varsto ne repose pas uniquement sur les réseaux euclidiens.

## Pourquoi passer dès maintenant au chiffrement post-quantique

Un ordinateur quantique assez puissant casserait les algorithmes à clé publique que presque tout le monde utilise aujourd’hui : RSA et les courbes elliptiques, dont X25519 et Ed25519. Personne n’a encore une telle machine, et personne ne sait quand elle existera. Il y a pourtant trois raisons de ne pas attendre.

- **Collecter maintenant, déchiffrer plus tard (harvest now, decrypt later).** Des données chiffrées peuvent être copiées aujourd’hui et conservées jusqu’au moment où l’on pourra les ouvrir. Ce que vous stockez sur le disque ou le cloud de quelqu’un d’autre est exactement le genre de données qui peut être copié.
- **Les archives vivent longtemps.** Les photos, les documents et les sauvegardes sont conservés pendant des décennies. Le chiffrement doit tenir aussi longtemps que les données comptent, pas seulement jusqu’à l’an prochain.
- **La migration est lente.** Changer les algorithmes dans les formats, les appareils et les logiciels prend des années. Commencer quand la menace est devenue réelle est trop tard.

Les standards sont prêts. En août 2024, le NIST a finalisé ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) pour l’échange de clés, ainsi que ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) et SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) pour les signatures.

## Ce que Varsto utilise

Varsto a trois couches de cryptographie. Les détails se trouvent dans la [spécification du format](../../docs/alpha-0-format.html) et la [hiérarchie des clés](../../docs/key-hierarchy.html).

- **Le contenu des fichiers, les noms de fichiers et les métadonnées** sont chiffrés avec XChaCha20-Poly1305 sous des clés de 256 bits. Les clés sont dérivées les unes des autres avec BLAKE3, et une phrase secrète est renforcée avec Argon2id. Cette couche est symétrique. Les ordinateurs quantiques affaiblissent bien moins le chiffrement symétrique que le chiffrement à clé publique, et des clés de 256 bits laissent une large marge.
- **Les clés qui voyagent vers un autre appareil**, quand vous appairez un nouvel appareil ou donnez à quelqu’un l’accès à un dossier, sont scellées avec un hybride de X25519 et de ML-KEM-768. Les deux produisent un secret, et les deux secrets sont hachés ensemble pour donner la clé utilisée.
- **Les signatures** sur les enregistrements d’appareils et sur les enregistrements signés du coffre sont un hybride d’Ed25519 et de ML-DSA-65. Une signature n’est acceptée que si les deux parties sont valides.

La raison des hybrides est simple. ML-KEM et ML-DSA sont nouveaux, et X25519 et Ed25519 sont attaqués sans succès depuis longtemps, mais un ordinateur quantique les casserait. Avec les deux ensemble, un attaquant doit casser les deux : la partie classique, ce qui demande un grand ordinateur quantique, et la partie post-quantique, ce qui demande une attaque sur les réseaux euclidiens que personne ne possède.

Tout n’est pas encore hybride. Par exemple, les connexions directes entre vos appareils utilisent TLS 1.3 avec un échange de clés classique, et les téléchargements des versions sont signés avec Ed25519. Le contenu des fichiers circule dans ces connexions sous la forme des mêmes blocs chiffrés que ceux qui se trouvent sur vos stockages, donc une connexion enregistrée aujourd’hui ne révélera pas le contenu des fichiers plus tard.

## Ce qu’Anthropic a publié

D’après les comptes rendus ([The Next Web](https://thenextweb.com/news/anthropic-claude-theoretical-attack-post-quantum-encryption), [Pasquale Pillitteri](https://pasqualepillitteri.it/en/news/38170/anthropic-lattice-attack-ml-kem)), l’un des quatre articles donne un algorithme quantique qui résout certains problèmes sur les réseaux structurés, ceux sur lesquels reposent ML-KEM et ML-DSA, plus vite que toute méthode connue jusque-là. Les trois autres renforcent l’argument théorique en faveur des réseaux non structurés.

Le gain de vitesse est théorique. Il n’apparaît que lorsque la dimension du réseau dépasse de très loin les tailles utilisées en pratique. Aux tailles qu’utilisent ML-KEM et ML-DSA, le nouvel algorithme coûte bien plus cher que les attaques déjà connues, et celles-ci étaient hors de portée. Les cryptographes qui ont relu le travail avant sa publication ont qualifié l’attaque de « galactique ». Cela vaut même pour les plus petits jeux de paramètres, ML-KEM-512 et ML-DSA-44. Varsto utilise les jeux intermédiaires, ML-KEM-768 et ML-DSA-65.

Anthropic dit elle-même que ces résultats n’ont aucune conséquence pratique pour les systèmes de sécurité actuels, et elle continue de compter ces deux standards parmi les algorithmes à clé publique les plus solides disponibles. Elle dit aussi que sa confiance à long terme dans les réseaux structurés est plus faible qu’avant. C’est un résumé juste : rien n’est cassé, mais un nouveau type d’attaque existe là où il n’y en avait pas, et les attaques ont tendance à s’améliorer. Les preuves sont nouvelles et doivent encore être vérifiées par d’autres cryptographes.

## Les données chiffrées avec Varsto sont-elles sûres ?

D’après ce que l’on sait aujourd’hui, oui.

- **Les données des fichiers ne sont pas du tout concernées.** Le résultat porte sur les réseaux euclidiens. XChaCha20-Poly1305, BLAKE3 et Argon2id n’ont rien à voir avec eux.
- **ML-KEM-768 et ML-DSA-65 ne sont pas cassés**, et le nouvel algorithme est loin de les casser.
- **Même des réseaux euclidiens entièrement cassés ne suffiraient pas.** Un attaquant devrait encore casser X25519 ou Ed25519, et cela demande un grand ordinateur quantique qui n’existe pas. C’est le cas pour lequel les hybrides sont conçus.

Deux limites honnêtes. Varsto est un logiciel alpha et sa conception cryptographique n’a pas encore été relue par un tiers, donc cet article porte sur le choix des algorithmes, pas sur une garantie concernant l’implémentation. Et personne ne peut promettre ce que les mathématiques découvriront dans dix ans.

## Ce que nous ferons

Nous suivons la relecture des articles et ce que recommande le NIST. Si le conseil devient d’utiliser des paramètres plus grands ou d’autres fondements, comme HQC, l’échange de clés fondé sur les codes que le NIST a choisi en 2025, ou SLH-DSA, fondé sur les fonctions de hachage, pour les signatures, Varsto changera.

Le format est conçu avec cela en tête : chaque coffre a une version de format, et les objets chiffrés, les signatures et les clés scellées sont liés aux algorithmes qu’ils utilisent, de sorte qu’un format ultérieur peut en utiliser d’autres. Varsto ne peut pas aujourd’hui changer d’algorithmes dans un coffre existant. Un changement viendrait sous la forme d’une nouvelle version de format, et pendant l’alpha, une nouvelle version de format a voulu dire recréer le coffre.

Le conseil des cryptographes est le même qu’avant la publication d’hier : continuer à passer au chiffrement post-quantique, utiliser des hybrides, et être prêt à changer d’algorithmes. Un ordinateur quantique casse RSA et les courbes elliptiques bien plus facilement qu’il ne casse les réseaux euclidiens.
