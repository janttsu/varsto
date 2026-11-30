---
title: Varsto is now open source, under the AGPL
date: 2026-11-30
summary: From today the Varsto code is licensed under the GNU AGPL-3.0, with a few additional terms. Older releases stay under the PolyForm Shield licence they came with.
---
Until now Varsto was source-available. You could read the code, build it and use it, but the PolyForm Shield licence it used is not an open-source licence: it did not let you make a product that competes with Varsto. From today the code is licensed under the [GNU Affero General Public License, version 3](../docs/licence.html) (`AGPL-3.0-only`), with a few additional terms described below.

This applies to the code from this change onwards. Releases published before it, alpha.17 and earlier, stay under the PolyForm Shield License 1.0.0 they were released under.

## Why

Varsto keeps people's files. Software like that should be open: anyone should be able to read it, check it, change it and keep it alive, without asking the project first. An open-source licence says that more clearly than a source-available one.

The AGPL also keeps improvements in the open. Anyone who builds on Varsto and gives the result to others has to give them the source too. That way a fix made in one fork can find its way back to everyone else.

## What the AGPL means for you

- **Using Varsto** is free, for anything, privately or in a company. Nothing changes for you if you just use it.
- **Changing it for yourself** is free as well. You do not have to publish changes you keep to yourself.
- **Giving a modified version to others**, as a download or an app, means you also give them its source, under the same licence.
- **Running a modified version as a network service** for other people, for example a hosted sync or rendezvous service, means you offer those users the source of what you run. This is the part that makes the AGPL different from the ordinary GPL.

## The additional terms

The AGPL allows a project to add a few kinds of terms of its own (section 7). Varsto adds four, in [LICENSE-ADDITIONAL-TERMS.md](../docs/licence-additional-terms.html):

- **A credit line.** A modified version keeps the line "Based on Varsto, https://github.com/janttsu/varsto" among its legal notices, for example in `--version` or an About page. One line of text, no logo.
- **Marked as changed.** A modified version must be marked as different from the original, so nobody mistakes it for Varsto.
- **The App Store.** Apple's App Store terms are hard to square with the GPL family. Following an example set by Signal in 2016, Varsto gives an explicit permission to ship it through the App Store, as long as everything else in the AGPL is followed, the source included. That lets the iOS app ship there, and forks too.
- **No trademark rights.** The licence covers the code, not the name or the logo. The [trademark policy](../docs/trademark.html) says how the name may be used.

These terms were written by the project, not by a lawyer. They have not been reviewed by one yet and may still be refined.

## Contributions

Contributions are welcome, under the AGPL and the additional terms. With a pull request you also agree to a short [contributor licence agreement](../docs/cla.html): you keep the copyright in what you wrote, and you give the project a licence to use it, including under other terms, so that it can, for example, publish the apps on the App Store. Writing "I agree to CLA.md" in the pull request is enough.

## Send it back

The licence asks for the source to be available. It cannot ask you to send your improvements back, so this is a request instead: if you fix something or make Varsto better, please open a pull request or an issue on [GitHub](https://github.com/janttsu/varsto). Everyone who uses Varsto gets the benefit, including you, the next time you update.
