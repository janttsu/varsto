---
title: Ce que nous avons changé après l’avis de la NSA et les articles sur les réseaux euclidiens
date: 2026-12-03
summary: Ce qui a été publié cette semaine, ce qui est confirmé et ce qui ne l’est pas, quelles parties de Varsto reposaient sur la seule cryptographie classique, et ce que change le format 4.
---
Cette semaine a apporté deux séries de nouvelles sur la cryptographie. Dans [notre article précédent](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html), nous avons expliqué pourquoi Varsto utilise des algorithmes post-quantiques. Cet article raconte ce que nous avons trouvé en examinant le reste du système, et ce que change cette version. C’est une précaution, pas une réaction à une faille connue.

## Ce qui a été publié

- Le 2 décembre 2026, l’ONCD (le directeur national de la cybersécurité des États-Unis), la NSA et la CISA ont publié une déclaration commune. Elle indique que des découvertes faites par des entreprises d’IA touchent la sécurité de certaines cryptographies en usage, et que les agences estiment qu’elles ne présentent pas de menace immédiate et généralisée. Elle ne nomme aucun algorithme.
- La NSA a aussi publié un avis intitulé « Immediate Actions to Push Toward Post-Quantum ». Il presse de passer à des algorithmes post-quantiques et ne fixe aucune nouvelle échéance. Nous n’avons pas pu lire le document lui-même. Notre compte rendu s’appuie sur la déclaration commune et sur des analyses publiques.
- Le 30 novembre 2026, Anthropic a publié quatre articles théoriques sur la cryptographie fondée sur les réseaux euclidiens. Le résultat principal est un algorithme quantique pour certains problèmes sur les réseaux structurés. Les auteurs le décrivent comme asymptotique (« galactique ») et non praticable pour les jeux de paramètres de ML-KEM et de ML-DSA. Aucune amélioration classique n’a été signalée. Le Cryptography Incident Review Group conseille de poursuivre la transition post-quantique, d’utiliser les jeux de paramètres les plus élevés et de concevoir les systèmes pour que les algorithmes soient remplaçables.
- Les signatures fondées sur les fonctions de hachage et les primitives symétriques, dont XChaCha20-Poly1305, BLAKE3 et Argon2id, ne sont touchées par rien de ce qui a été publié.

## Ce qui n’est pas confirmé

Le cryptographe Filippo Valsorda lit la formulation de l’avis comme un indice que les courbes elliptiques de 256 bits (P-256, X25519 et Ed25519) pourraient être plus faibles qu’on ne le croit. La NSA ne l’a pas confirmé et aucune agence ne le dit. Nous ne savons pas s’il a raison. Nous le mentionnons parce que c’est la raison pour laquelle nous ne voulions pas qu’une partie de Varsto dépende uniquement de ces courbes.

## Ce que Varsto avait déjà

Les données stockées et la chaîne d’enregistrements signés exigeaient déjà à la fois un algorithme classique et un algorithme post-quantique : Ed25519 avec ML-DSA, et X25519 avec ML-KEM. Un attaquant devait casser les deux. À notre connaissance, aucune donnée stockée n’est donc menacée, dans un cas comme dans l’autre.

## Ce que nous avons trouvé

En passant le système en revue avec la question « qu’est-ce qui repose encore uniquement sur des courbes classiques », nous avons trouvé cinq endroits :

- les signatures des mises à jour
- le transport pair à pair
- l’échange d’appairage
- les balises de découverte
- la propriété des emplacements de rendez-vous

Aucun ne contient de fichiers stockés. Ils décident si vous pouvez faire confiance à une mise à jour, à un pair ou à un nouvel appareil, ce qui suffit pour les traiter de la même façon.

## Ce que change le format 4

Ceci décrit ce que contient la version. Les coffres alpha doivent être recréés, car il n’y a aucune rétrocompatibilité.

- **Mises à jour.** Les versions et les builds quotidiens portent deux signatures : Ed25519 et SLH-DSA-SHAKE-256s, fondée sur le hachage. Le programme de mise à jour n’installe rien si les deux ne sont pas vérifiées.
- **Connexions pair à pair.** Elles utilisent un échange de clés hybride X25519 et ML-KEM-1024, en Rust pur et sans nouvelle dépendance native. Chaque connexion est en outre liée à la clé hybride de l’appareil, de sorte qu’un certificat TLS volé ne suffit pas à lui seul.
- **Paramètres plus grands.** ML-KEM-1024 et ML-DSA-87 remplacent ML-KEM-768 et ML-DSA-65.
- **Algorithmes remplaçables.** Les algorithmes sont indiqués dans les enregistrements et les clés d’appareil peuvent être renouvelées, de sorte qu’un futur changement d’algorithme n’exige pas de nouveaux appareils.
- **Appairage.** Il ajoute un échange ML-KEM et demande de confirmer six mots.
- **Rendez-vous.** Les propriétaires d’emplacement sont signés de façon hybride.
- **Balises de découverte.** Elles utilisent un MAC symétrique.
- **Phrase secrète.** Le coût mémoire par défaut d’Argon2id sur ordinateur passe à 256 MiB.
- **Dépendances.** Un avis de sécurité sur une dépendance a été traité.

## Limites honnêtes

- Les bibliothèques post-quantiques utilisées (RustCrypto ml-kem, ml-dsa et slh-dsa) n’ont pas fait l’objet d’un audit indépendant.
- Varsto lui-même est un logiciel alpha et n’a pas fait l’objet d’un audit indépendant.
- Les connexions HTTPS vers les fournisseurs de stockage dépendent de leurs serveurs, pas de Varsto. Le contenu des fichiers est chiffré avant de quitter votre appareil, mais protéger la connexion elle-même revient au fournisseur.
- Personne ne peut dire ce que les mathématiques trouveront dans dix ans. Ce changement réduit notre dépendance à une hypothèse unique. Ce n’est pas une garantie.

## Ce que vous pouvez faire

1. Mettez à jour vers la version qui contient le format 4.
2. Recréez votre coffre. Les coffres alpha d’un format antérieur ne sont pas migrés.
3. Dites-nous si vous trouvez un problème. Les bogues ordinaires vont sur la [page des tickets](https://github.com/janttsu/varsto/issues). Pour un problème de sécurité, suivez la [politique de sécurité](../../docs/security-policy.html) et n’ouvrez pas de ticket public.

Nous continuerons de suivre l’avis, la relecture des articles et les recommandations du NIST, et nous écrirons de nouveau si le conseil change.
