#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Build the static website into website/public.

Sources:
- website/src/pages/*.html   page bodies with a small front matter (title, nav, description)
- website/src/posts/*.md     blog posts (front matter: title, date, summary)
- repository Markdown files  rendered into docs/ with pandoc (GitHub-flavoured Markdown)
- website/public/downloads/SHA256SUMS  if present, becomes the download table; without it the
  live site's list is read, read-only (DOWNLOADS_SOURCE_URL, default https://varsto.net/downloads/,
  empty turns this off)

No inline scripts or styles are emitted (strict CSP). Run from anywhere:
    python3 website/build.py
"""
from __future__ import annotations

import html
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "website" / "src"
OUT = ROOT / "website" / "public"
BRAND = "Varsto"
SITE_URL = "https://varsto.net"
ALPHA = (
    "<strong>Alpha software, not for production data.</strong> Bugs can cause data loss, "
    "formats may change without migration, and the cryptography has not been independently "
    "audited. Keep your own backups and check that you can restore from them."
)
REPO = "https://github.com/janttsu/varsto"
# The last tagged release. Update it when tagging a release: the pages say
# "released" with this value, while {{VERSION}} follows Cargo.toml (main).
RELEASED_VERSION = "0.0.1-alpha.18"
RELEASE_KEY = ROOT / "release-key.pub"
# The daily channel has its own key; it signs only daily/latest/SHA256SUMS.
DAILY_KEY = ROOT / "daily-key.pub"
FOOTER = [
    f'{BRAND} is a working name. Source: <a href="{REPO}">github.com/janttsu/varsto</a>, open source under the GNU AGPL-3.0 with additional terms.',
    "No cookies, no tracking. The web server keeps a standard access log for at most seven days.",
    '<a href="{p}docs/security-policy.html">Security policy</a> · <a href="{p}docs/licence.html">Licence</a> · <a href="{p}docs/trademark.html">Trademark</a>',
]
# The header shows these; the menu (narrow screens) and the footer show all of NAV.
NAV_PRIMARY = ["Features", "How it works", "Compare", "Docs", "Blog"]
FOOT_COLUMNS = [
    ("Product", ["Project", "Features", "Use cases", "Screenshots", "Downloads"]),
    ("Learn", ["How it works", "Compare", "Docs", "Blog"]),
    ("Community", ["Forum", "Contribute", "GitHub"]),
]
UI_I18N = {
    "en": {"Menu": "Menu", "Language": "Language", "Product": "Product", "Learn": "Learn", "Community": "Community", "Download": "Download", "Main": "Main"},
    "fi": {"Menu": "Valikko", "Language": "Kieli", "Product": "Tuote", "Learn": "Opi", "Community": "Yhteisö", "Download": "Lataa", "Main": "Päävalikko"},
    "sv": {"Menu": "Meny", "Language": "Språk", "Product": "Produkt", "Learn": "Lär dig", "Community": "Gemenskap", "Download": "Ladda ned", "Main": "Huvudmeny"},
    "da": {"Menu": "Menu", "Language": "Sprog", "Product": "Produkt", "Learn": "Viden", "Community": "Fællesskab", "Download": "Download", "Main": "Hovedmenu"},
    "fr": {"Menu": "Menu", "Language": "Langue", "Product": "Produit", "Learn": "Découvrir", "Community": "Communauté", "Download": "Télécharger", "Main": "Menu principal"},
    "de": {"Menu": "Menü", "Language": "Sprache", "Product": "Produkt", "Learn": "Mehr erfahren", "Community": "Community", "Download": "Herunterladen", "Main": "Hauptmenü"},
    "es": {"Menu": "Menú", "Language": "Idioma", "Product": "Producto", "Learn": "Aprender", "Community": "Comunidad", "Download": "Descargar", "Main": "Menú principal"},
    "ru": {"Menu": "Меню", "Language": "Язык", "Product": "Продукт", "Learn": "Подробнее", "Community": "Сообщество", "Download": "Скачать", "Main": "Главное меню"},
}
SVG_GH = '<svg class="i" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/></svg>'
SVG_MOON = '<svg class="i moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z"/></svg>'
SVG_SUN = '<svg class="i sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4.5"/><path d="M11 1h2v3h-2zM11 20h2v3h-2zM1 11h3v2H1zM20 11h3v2h-3zM4.2 5.6l1.4-1.4 2.1 2.1-1.4 1.4zM16.3 17.7l1.4-1.4 2.1 2.1-1.4 1.4zM4.2 18.4l2.1-2.1 1.4 1.4-2.1 2.1zM16.3 6.3l2.1-2.1 1.4 1.4-2.1 2.1z"/></svg>'
SVG_MENU = '<svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 6h18v2H3zM3 11h18v2H3zM3 16h18v2H3z"/></svg>'
NAV = [("Project", ""), ("Features", "features/"), ("Use cases", "use-cases/"), ("Compare", "compare/"), ("How it works", "how-it-works/"), ("Screenshots", "screenshots/"), ("Docs", "docs/"), ("Downloads", "downloads/"), ("Blog", "blog/"), ("Forum", "forum/"), ("Contribute", "contribute/"), ("GitHub", REPO)]

# Repository documents rendered under docs/: (source path, slug, title, group)
DOCS = [
    ("README.md", "quick-start", "Overview and quick start", "Start here"),
    ("docs/spec/alpha-0-format.md", "alpha-0-format", "Alpha-0 storage format and sync model", "Specifications"),
    ("docs/spec/format-versions.md", "format-versions", "Storage format versions", "Specifications"),
    ("docs/spec/key-hierarchy.md", "key-hierarchy", "Key hierarchy (draft)", "Specifications"),
    ("docs/spec/ledger-signing-notes.md", "ledger-signing-notes", "Ledger signing: design notes", "Specifications"),
    ("docs/spec/README.md", "specifications", "Specification status", "Specifications"),
    ("docs/architecture/threat-model.md", "threat-model", "Threat model (design stage)", "Security"),
    ("docs/architecture/security-principles.md", "security-principles", "Security principles", "Security"),
    ("docs/architecture/logging.md", "logging", "Logging architecture", "Security"),
    ("docs/release-key-ceremony.md", "release-key-ceremony", "Beta key ceremony on an offline Raspberry Pi", "Security"),
    ("docs/recovery.md", "recovery", "Recovery package", "Start here"),
    ("docs/troubleshooting.md", "troubleshooting", "Troubleshooting: getting the logs when Varsto hangs", "Start here"),
    ("docs/failure-model.md", "failure-model", "Failure model", "Security"),
    ("docs/research/fido2-platform-support.md", "fido2-platform-support", "FIDO2 hmac-secret and PRF platform support", "Security"),
    ("SECURITY.md", "security-policy", "Security policy", "Project"),
    ("TESTING.md", "testing", "Testing", "Project"),
    ("CONTRIBUTING.md", "contributing", "Contributing", "Project"),
    ("LICENSE-ADDITIONAL-TERMS.md", "licence-additional-terms", "Additional licence terms", "Project"),
    ("CLA.md", "cla", "Contributor licence agreement", "Project"),
    ("TRADEMARK.md", "trademark", "Trademark policy (draft)", "Project"),
    ("data/providers/README.md", "provider-price-data", "Provider price data", "Project"),
    ("docs/testing/mobile.md", "mobile-testing", "Mobile testing guide", "Project"),
    ("docs/testing/lab.md", "lab-runbook", "VM lab runbook", "Project"),
    ("docs/testing/benchmarks.md", "benchmarks-howto", "Benchmarks and NAT tests", "Project"),
    ("docs/testing/resilio-vs-varsto-2026-11.md", "resilio-vs-varsto", "Measured against Resilio Sync (November 2026)", "Project"),
    ("BUILDING.md", "building", "Building Varsto", "Project"),
]

# Search snippets. The generic "Varsto documentation: <title>" text was what
# Google showed for these pages. Each description says what the page is.
# mobile-testing is kept for people who have the link and left out of the
# index: it was matching unrelated testing queries.
DOC_DESCRIPTIONS = {
    "resilio-vs-varsto": "Varsto's peer-to-peer sync measured against Resilio Sync on three rented machines in Paris, Amsterdam and Warsaw: eight scenarios, two builds, times, bytes, CPU and memory, the method, its limits and the raw data.",
    "quick-start": "Install the Varsto alpha on Linux, macOS, Windows or Android and create a vault on storage you already have. The first command is varsto init. Source and issues are on GitHub.",
    "alpha-0-format": "The Varsto storage format and sync model: encrypted blocks in packs, the signed ledger, and what a storage is allowed to see.",
    "format-versions": "Which storage format each Varsto release uses, and which older vaults that release can still open.",
    "key-hierarchy": "Draft of how Varsto derives and seals keys, from the vault key to folder keys and device keys.",
    "ledger-signing-notes": "Design notes on how a Varsto device signs its ledger batches, including the hybrid signatures.",
    "specifications": "Which parts of the Varsto specification are written, which are implemented, and which are still only a design.",
    "threat-model": "What the Varsto design is meant to resist, what each party can see, and where the design stops. A design-stage note.",
    "security-principles": "The security rules the Varsto design follows: encryption on the device, no account, and no weaker fast mode.",
    "logging": "What Varsto writes to its logs, and the rule that secrets, keys and file names stay out of them.",
    "recovery": "The recovery kit for a Varsto vault: the words and shares to keep off the devices, and how a new device is restored.",
    "failure-model": "What the Varsto design is meant to survive, and the failures it does not claim to survive.",
    "fido2-platform-support": "FIDO2 hmac-secret and WebAuthn PRF on Windows, macOS, Linux, Android and iOS: which APIs expose them, and which points are not verified. Research for Varsto Strongroom.",
    "security-policy": "How to report a security problem in Varsto, and what the project does with the report.",
    "testing": "How Varsto is tested: the Rust tests, the virtual-machine lab of 59 scenarios, and what a release is expected to run.",
    "contributing": "How to build Varsto from the GitHub repository, run the tests and send a change. Issues and pull requests are welcome.",
    "trademark": "Draft rules for using the Varsto name and mark.",
    "provider-price-data": "How the published storage-provider prices used by Varsto are collected and checked.",
    "mobile-testing": "How the Varsto Android and iOS shells are exercised on emulators and devices. Internal testing notes.",
    "licence": "Varsto is open source under the GNU Affero General Public License, version 3 only, with additional terms (credit line, App Store permission, no trademark grant).",
    "licence-additional-terms": "The additional terms Varsto adds to the AGPL-3.0 under its section 7: the Based on Varsto notice, marking modified versions, an App Store permission and no trademark rights.",
    "cla": "The Varsto contributor licence agreement: you keep your copyright and give the project a licence to use your contribution.",
    "index": "Guides, the storage-format specification and the security notes for Varsto, rendered from the GitHub repository. The contributing guide says how to send a change.",
}
NOINDEX_DOCS = {"mobile-testing"}


def nosnippet_warnings(text: str) -> str:
    """The alpha warning stays on the page for people. Search engines are
    asked not to quote it (the data-nosnippet attribute)."""
    def tag(m: re.Match) -> str:
        inner = m.group(2)
        if re.search(r"production data|data loss|dataförlust|perte de données|hävittää dataa|datatab", inner, re.I):
            return f"<{m.group(1)} data-nosnippet>{inner}</{m.group(1)}>"
        return m.group(0)
    return re.sub(r"<(blockquote|p)>(.*?)</\1>", tag, text, flags=re.S)


def front_matter(text: str) -> tuple[dict, str]:
    meta: dict[str, str] = {}
    if text.startswith("---\n"):
        end = text.index("\n---\n", 4)
        for line in text[4:end].splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = v.strip()
        text = text[end + 5 :]
    return meta, text


def asset_version(rel: str) -> str:
    """Short content hash so browsers fetch a changed stylesheet or script at once
    (the server caches assets for a day)."""
    import hashlib
    f = OUT / rel
    return hashlib.sha256(f.read_bytes()).hexdigest()[:10] if f.exists() else "0"


def dark_first(body: str) -> str:
    """Dark is the default theme: in a theme pair the dark picture loads at
    once and the light one lazily (the hidden one is not fetched)."""
    def swap(m: re.Match) -> str:
        block = m.group(0)
        if m.group(1) == "dark":
            return block.replace(' loading="lazy"', "")
        return block if 'loading="lazy"' in block else block.replace("<img ", '<img loading="lazy" ', 1)
    return re.sub(r'<picture class="theme-(dark|light)">.*?</picture>', swap, body, flags=re.S)


def version_images(body: str) -> str:
    """Add the content hash to every picture under assets/img in a page body, so a
    re-rendered illustration replaces the cached one at once."""
    return re.sub(r'(assets/img/[A-Za-z0-9_/.-]+\.(?:png|webp|jpg|svg))(?=")',
                  lambda m: f"{m.group(1)}?v={asset_version(m.group(1))}", body)


# Website languages: English at the root, the others under /<lang>/ with
# pages translated in website/src/i18n/<lang>/pages/. Blog posts are translated
# in website/src/i18n/<lang>/posts/ (same file names as website/src/posts/).
# Docs and the forum stay English.
LANGS = [("en", "English"), ("fi", "Suomi"), ("sv", "Svenska"), ("da", "Dansk"), ("fr", "Français"),
         ("de", "Deutsch"), ("es", "Español"), ("ru", "Русский")]
NAV_I18N = {
    "fi": {"Project": "Projekti", "Features": "Ominaisuudet", "Use cases": "Käyttötapaukset", "Compare": "Vertailu",
           "How it works": "Miten se toimii", "Screenshots": "Kuvakaappaukset", "Docs": "Dokumentaatio (en)",
           "Downloads": "Lataukset", "Blog": "Blogi", "Forum": "Foorumi (en)", "Contribute": "Osallistu", "GitHub": "GitHub"},
    "sv": {"Project": "Projekt", "Features": "Funktioner", "Use cases": "Användningsfall", "Compare": "Jämförelse",
           "How it works": "Så fungerar det", "Screenshots": "Skärmbilder", "Docs": "Dokumentation (en)",
           "Downloads": "Nedladdningar", "Blog": "Blogg", "Forum": "Forum (en)", "Contribute": "Bidra", "GitHub": "GitHub"},
    "da": {"Project": "Projekt", "Features": "Funktioner", "Use cases": "Anvendelsesmuligheder", "Compare": "Sammenligning",
           "How it works": "Sådan virker det", "Screenshots": "Skærmbilleder", "Docs": "Dokumentation (en)",
           "Downloads": "Downloads", "Blog": "Blog", "Forum": "Forum (en)", "Contribute": "Bidrag", "GitHub": "GitHub"},
    "fr": {"Project": "Projet", "Features": "Fonctionnalités", "Use cases": "Cas d’usage", "Compare": "Comparaison",
           "How it works": "Fonctionnement", "Screenshots": "Captures d’écran", "Docs": "Documentation (en)",
           "Downloads": "Téléchargements", "Blog": "Blog", "Forum": "Forum (en)", "Contribute": "Contribuer", "GitHub": "GitHub"},
    "de": {"Project": "Projekt", "Features": "Funktionen", "Use cases": "Anwendungsfälle", "Compare": "Vergleich",
           "How it works": "So funktioniert es", "Screenshots": "Bildschirmfotos", "Docs": "Dokumentation (en)",
           "Downloads": "Downloads", "Blog": "Blog", "Forum": "Forum (en)", "Contribute": "Mitwirken", "GitHub": "GitHub"},
    "es": {"Project": "Proyecto", "Features": "Funciones", "Use cases": "Casos de uso", "Compare": "Comparación",
           "How it works": "Cómo funciona", "Screenshots": "Capturas", "Docs": "Documentación (en)",
           "Downloads": "Descargas", "Blog": "Blog", "Forum": "Foro (en)", "Contribute": "Contribuir", "GitHub": "GitHub"},
    "ru": {"Project": "Проект", "Features": "Возможности", "Use cases": "Сценарии", "Compare": "Сравнение",
           "How it works": "Как это устроено", "Screenshots": "Снимки экрана", "Docs": "Документация (en)",
           "Downloads": "Загрузки", "Blog": "Блог", "Forum": "Форум (en)", "Contribute": "Участие", "GitHub": "GitHub"},
}
ENGLISH_ONLY = ("docs/", "forum/")
ALPHA_I18N = {
    "fi": "<strong>Alpha-ohjelmisto, ei tuotantodatalle.</strong> Virheet voivat hävittää dataa, tallennusmuoto voi muuttua ilman siirtotyökalua, eikä salausta ole vielä auditoitu. Pidä omat varmuuskopiosi ja varmista, että voit palauttaa niistä.",
    "sv": "<strong>Alfaprogramvara, inte för produktionsdata.</strong> Fel kan leda till dataförlust, formatet kan ändras utan migrering och krypteringen har ännu inte granskats av utomstående. Behåll egna säkerhetskopior och kontrollera att du kan återställa från dem.",
    "da": "<strong>Alfasoftware, ikke til produktionsdata.</strong> Fejl kan føre til datatab, formaterne kan ændre sig uden migrering, og kryptografien er ikke gennemgået af uafhængige. Sørg for at have dine egne sikkerhedskopier, og kontroller, at du kan gendanne fra dem.",
    "fr": "<strong>Logiciel alpha, pas pour des données de production.</strong> Des erreurs peuvent entraîner une perte de données, le format de stockage peut changer sans outil de migration et le chiffrement n'a pas encore été audité. Conservez vos propres sauvegardes et vérifiez que vous pouvez en restaurer.",
    "de": "<strong>Alpha-Software, nicht für Produktionsdaten.</strong> Fehler können Daten zerstören, das Speicherformat kann sich ohne Migrationswerkzeug ändern, und die Verschlüsselung ist noch nicht geprüft. Behalte eigene Sicherungskopien und prüfe, dass du daraus wiederherstellen kannst.",
    "es": "<strong>Software alfa, no para datos de producción.</strong> Los errores pueden destruir datos, el formato de almacenamiento puede cambiar sin una herramienta de migración y el cifrado aún no se ha auditado. Conserva tus propias copias de seguridad y comprueba que puedes restaurar desde ellas.",
    "ru": "<strong>Альфа-версия, не для рабочих данных.</strong> Ошибки могут привести к потере данных, формат хранения может измениться без миграции, а криптография не проходила независимого аудита. Храните собственные резервные копии и убедитесь, что из них можно восстановиться.",
}
FOOTER_I18N = {
    "fi": [
        f'{BRAND} on työnimi. Lähdekoodi: <a href="{REPO}">github.com/janttsu/varsto</a>, avointa lähdekoodia GNU AGPL-3.0 -lisenssillä ja lisäehdoin.',
        "Ei evästeitä, ei seurantaa. Palvelin säilyttää tavallista käyntilokia enintään seitsemän päivää.",
        '<a href="{p}docs/security-policy.html">Tietoturvakäytäntö</a> · <a href="{p}docs/licence.html">Lisenssi</a> · <a href="{p}docs/trademark.html">Tavaramerkki</a> (englanniksi)',
    ],
    "sv": [
        f'{BRAND} är ett arbetsnamn. Källkod: <a href="{REPO}">github.com/janttsu/varsto</a>, öppen källkod under GNU AGPL-3.0 med tilläggsvillkor.',
        "Inga kakor, ingen spårning. Webbservern sparar en vanlig åtkomstlogg i högst sju dagar.",
        '<a href="{p}docs/security-policy.html">Säkerhetspolicy</a> · <a href="{p}docs/licence.html">Licens</a> · <a href="{p}docs/trademark.html">Varumärke</a> (på engelska)',
    ],
    "da": [
        f'{BRAND} er et arbejdsnavn. Kildekode: <a href="{REPO}">github.com/janttsu/varsto</a>, open source under GNU AGPL-3.0 med yderligere vilkår.',
        "Ingen cookies, ingen sporing. Webserveren gemmer en almindelig adgangslog i højst syv dage.",
        '<a href="{p}docs/security-policy.html">Sikkerhedspolitik</a> · <a href="{p}docs/licence.html">Licens</a> · <a href="{p}docs/trademark.html">Varemærke</a> (på engelsk)',
    ],
    "fr": [
        f'{BRAND} est un nom de travail. Code source : <a href="{REPO}">github.com/janttsu/varsto</a>, open source sous licence GNU AGPL-3.0 avec des conditions supplémentaires.',
        "Pas de cookies, pas de suivi. Le serveur web conserve un journal d’accès ordinaire pendant sept jours au plus.",
        '<a href="{p}docs/security-policy.html">Politique de sécurité</a> · <a href="{p}docs/licence.html">Licence</a> · <a href="{p}docs/trademark.html">Marque</a> (en anglais)',
    ],
    "de": [
        f'{BRAND} ist ein Arbeitsname. Quellcode: <a href="{REPO}">github.com/janttsu/varsto</a>, Open Source unter der GNU AGPL-3.0 mit zusätzlichen Bedingungen.',
        "Keine Cookies, kein Tracking. Der Webserver behält ein gewöhnliches Zugriffsprotokoll höchstens sieben Tage.",
        '<a href="{p}docs/security-policy.html">Sicherheitsrichtlinie</a> · <a href="{p}docs/licence.html">Lizenz</a> · <a href="{p}docs/trademark.html">Marke</a> (auf Englisch)',
    ],
    "es": [
        f'{BRAND} es un nombre provisional. Código fuente: <a href="{REPO}">github.com/janttsu/varsto</a>, código abierto bajo la GNU AGPL-3.0 con términos adicionales.',
        "Sin cookies, sin seguimiento. El servidor web conserva un registro de acceso ordinario como máximo siete días.",
        '<a href="{p}docs/security-policy.html">Política de seguridad</a> · <a href="{p}docs/licence.html">Licencia</a> · <a href="{p}docs/trademark.html">Marca</a> (en inglés)',
    ],
    "ru": [
        f'{BRAND} — рабочее название. Исходный код: <a href="{REPO}">github.com/janttsu/varsto</a>, открытый исходный код по лицензии GNU AGPL-3.0 с дополнительными условиями.',
        "Без cookie и без слежения. Веб-сервер хранит обычный журнал доступа не дольше семи дней.",
        '<a href="{p}docs/security-policy.html">Политика безопасности</a> · <a href="{p}docs/licence.html">Лицензия</a> · <a href="{p}docs/trademark.html">Товарный знак</a> (на английском)',
    ],
}
SKIP_I18N = {"en": "Skip to content", "fi": "Siirry sisältöön", "sv": "Hoppa till innehållet", "da": "Gå til indholdet",
             "fr": "Aller au contenu", "de": "Zum Inhalt springen", "es": "Saltar al contenido",
             "ru": "К содержанию"}
# The home page title: what people search for.
TAGLINE = {"en": "encrypted file sync and backup on your own storage",
           "fi": "salattu tiedostojen synkronointi ja varmuuskopiointi omiin tallennuspaikkoihin",
           "sv": "krypterad filsynkronisering och säkerhetskopiering till dina egna lagringsplatser",
           "da": "krypteret filsynkronisering og sikkerhedskopiering til dine egne lagringspladser",
           "fr": "synchronisation et sauvegarde de fichiers chiffrées sur votre propre stockage",
           "de": "verschlüsselte Dateisynchronisierung und Sicherung auf deinem eigenen Speicher",
           "es": "sincronización y copia de seguridad de archivos cifradas en tu propio almacenamiento",
           "ru": "шифрованная синхронизация и резервное копирование файлов в вашем собственном хранилище данных"}


OG_LOCALE = {"en": "en_GB", "fi": "fi_FI", "sv": "sv_SE", "da": "da_DK", "fr": "fr_FR",
             "de": "de_DE", "es": "es_ES", "ru": "ru_RU"}


def absolute(lang: str, page_rel: str) -> str:
    return f"{SITE_URL}/" + ("" if lang == "en" else lang + "/") + page_rel


def json_ld(data: dict) -> str:
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return f'<script type="application/ld+json">{text}</script>\n'


def home_structured_data(lang: str, url: str, description: str) -> str:
    """The home page describes the site, the application and its source code."""
    version = RELEASED_VERSION
    return json_ld({
        "@context": "https://schema.org",
        "@graph": [
            {"@type": "WebSite", "@id": f"{SITE_URL}/#site", "url": f"{SITE_URL}/", "name": BRAND,
             "inLanguage": [code for code, _ in LANGS]},
            {"@type": "SoftwareApplication", "name": BRAND, "url": url, "description": description,
             "applicationCategory": "UtilitiesApplication", "applicationSubCategory": "File synchronisation and backup",
             "operatingSystem": "Linux, Windows, macOS, Android, iOS", "softwareVersion": version,
             "downloadUrl": f"{SITE_URL}/downloads/", "screenshot": f"{SITE_URL}/assets/img/screenshots/desktop-files-light.png",
             "offers": {"@type": "Offer", "price": "0", "priceCurrency": "EUR"}, "isAccessibleForFree": True},
            {"@type": "SoftwareSourceCode", "name": f"{BRAND} source code", "codeRepository": REPO,
             "programmingLanguage": ["Rust", "Swift", "Kotlin", "JavaScript"], "runtimePlatform": "Rust",
             "license": "https://www.gnu.org/licenses/agpl-3.0.html", "version": version,
             "targetProduct": {"@type": "SoftwareApplication", "name": BRAND}},
        ],
    })


def page(title: str, description: str, body: str, nav: str, depth: int, lang: str = "en", rel: str = "",
         extra_head: str = "", robots: str = "") -> str:
    """`depth`: directory levels below the site root; `rel`: the page's path
    relative to its language root (for the switcher, the canonical address and
    the hreflang links), e.g. "features/index.html"; `extra_head`: page-specific
    structured data."""
    p = "../" * depth
    body = version_images(dark_first(body))
    labels = NAV_I18N.get(lang, {})
    lang_root = p if lang == "en" else p + lang + "/"

    def nav_href(href: str) -> str:
        if href.startswith("http"):
            return href
        if lang != "en" and not href.startswith(ENGLISH_ONLY):
            return lang_root + href
        return p + href

    page_rel = rel.removesuffix("index.html")
    alternates, switch = [], []
    for code, label in LANGS:
        if code != "en" and not translated(code, rel):
            continue
        href = (p if code == "en" else p + code + "/") + page_rel
        # Search engines want absolute addresses here.
        alternates.append(f'<link rel="alternate" hreflang="{code}" href="{absolute(code, page_rel)}">')
        if code == "en":
            alternates.append(f'<link rel="alternate" hreflang="x-default" href="{absolute(code, page_rel)}">')
        cur = ' aria-current="true"' if code == lang else ""
        switch.append(f'<a href="{href or "./"}" hreflang="{code}" lang="{code}"{cur}>{label}</a>')
    ui = UI_I18N[lang]
    lang_switch = (
        f'      <details class="pop langs-menu"><summary class="iconbtn" aria-label="{ui["Language"]}">{lang.upper()}</summary>\n'
        f'        <nav class="pop-body langs" aria-label="{ui["Language"]}">' + "".join(switch) + "</nav></details>\n"
    ) if len(switch) > 1 else ""
    if not rel:  # the 404 page and others without a fixed address
        alternates = []
    alternates_html = "\n".join(alternates)
    alpha = ALPHA_I18N.get(lang, ALPHA)
    footer_lines = FOOTER_I18N.get(lang, FOOTER)
    hrefs = dict(NAV)

    def link(name: str) -> str:
        href = hrefs[name]
        cur = ' aria-current="page"' if name == nav else ""
        ext = ' rel="noopener"' if href.startswith("http") else ""
        return f'<a href="{nav_href(href)}"{cur}{ext}>{labels.get(name, name)}</a>'

    nav_html = "\n".join(f"      {link(name)}" for name in NAV_PRIMARY)
    menu_html = "".join(link(name) for name, _ in NAV)
    foot_cols = "\n".join(
        f'    <div><h2>{ui[title]}</h2><nav aria-label="{ui[title]}">' + "".join(link(n) for n in names) + "</nav></div>"
        for title, names in FOOT_COLUMNS
    )
    footer = "\n".join(f"    <span>{line.format(p=p)}</span>" for line in footer_lines)
    home_href = lang_root if (depth or lang != "en") else "./"
    downloads_href = nav_href("downloads/")
    short_version = RELEASED_VERSION.removeprefix("0.0.1-")
    robots_meta = f'<meta name="robots" content="{html.escape(robots)}">\n' if robots else ""
    is_home = nav == "Project" and rel in ("", "index.html")
    scripts = ["platform.js"]
    if rel.startswith("compare/resilio-sync") or rel.startswith("compare/syncthing"):
        scripts.append("pace.js")
    if rel == "compare/index.html":
        scripts.append("qpace.js")
    home_script = "".join(
        f'<script src="{p}assets/js/{js}?v={asset_version("assets/js/" + js)}" defer></script>\n'
        for js in scripts
    )
    if is_home and lang == "fi":
        # "Varsto" alone is also a Finnish company. The title says this is the app.
        full_title = "Varsto-sovellus: salattu synkronointi ja varmuuskopio omiin tallennuspaikkoihin"
    elif is_home:
        full_title = f"{BRAND}: {TAGLINE[lang]}"
    else:
        full_title = title if BRAND in title else f"{title}: {BRAND}"
    social = ""
    if rel:
        url = absolute(lang, page_rel)
        social = "\n".join([
            f'<link rel="canonical" href="{url}">',
            f'<meta property="og:type" content="{"article" if nav == "Blog" and page_rel.endswith(".html") else "website"}">',
            f'<meta property="og:site_name" content="{BRAND}">',
            f'<meta property="og:title" content="{html.escape(full_title)}">',
            f'<meta property="og:description" content="{html.escape(description)}">',
            f'<meta property="og:url" content="{url}">',
            f'<meta property="og:image" content="{SITE_URL}/assets/img/og-card.png">',
            '<meta property="og:image:width" content="1200">',
            '<meta property="og:image:height" content="630">',
            f'<meta property="og:locale" content="{OG_LOCALE[lang]}">',
            '<meta name="twitter:card" content="summary_large_image">',
        ]) + "\n"
        if is_home:
            extra_head += home_structured_data(lang, url, description)
    return f"""<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(full_title)}</title>
<meta name="description" content="{html.escape(description)}">
{robots_meta}<meta name="color-scheme" content="light dark">
<link rel="icon" href="{p}favicon.svg" type="image/svg+xml">
{social}{alternates_html}
{extra_head}<link rel="alternate" type="application/rss+xml" title="{BRAND} blog" href="{nav_href('blog/feed.xml')}">
<link rel="stylesheet" href="{p}assets/css/site.css?v={asset_version("assets/css/site.css")}">
<script src="{p}assets/js/theme.js?v={asset_version("assets/js/theme.js")}"></script>
</head>
<body>
<a class="skip" href="#main">{SKIP_I18N[lang]}</a>
<div class="alpha" role="note" data-nosnippet>
  <div class="wrap">{alpha}</div>
</div>
<header class="site">
  <div class="wrap">
    <a class="brand" href="{home_href}"><img src="{p}assets/img/logo.svg" alt="" width="26" height="26"><span>{BRAND}</span></a>
    <a class="ver" href="{nav_href('blog/')}" title="{RELEASED_VERSION}">{short_version}</a>
    <nav class="main" aria-label="{ui["Main"]}">
{nav_html}
    </nav>
    <div class="tools">
{lang_switch}      <a class="iconbtn gh" href="{REPO}" rel="noopener" aria-label="GitHub">{SVG_GH}<span>GitHub</span></a>
      <button class="iconbtn theme" id="theme-toggle" type="button" aria-label="Theme">{SVG_MOON}{SVG_SUN}</button>
      <a class="button small" href="{downloads_href}">{ui["Download"]}</a>
      <details class="pop menu"><summary class="iconbtn" aria-label="{ui["Menu"]}">{SVG_MENU}</summary><nav class="pop-body" aria-label="{ui["Menu"]}">{menu_html}</nav></details>
    </div>
  </div>
</header>
<main id="main">
  <div class="wrap">
{body}
  </div>
</main>
<footer class="site">
  <div class="wrap foot-grid">
    <div><a class="brand" href="{home_href}"><img src="{p}assets/img/logo.svg" alt="" width="26" height="26"><span>{BRAND}</span></a><p>{TAGLINE[lang].capitalize()}.</p></div>
{foot_cols}
  </div>
  <div class="wrap foot-lines">
{footer}
  </div>
</footer>
{home_script}</body>
</html>
"""


def pandoc(markdown: str) -> str:
    return subprocess.run(
        ["pandoc", "-f", "gfm", "-t", "html5", "--wrap=none"],
        input=markdown,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def rewrite_links(body: str, slug_by_name: dict[str, str], docs_prefix: str = "") -> str:
    """Point links at repository files to the rendered docs; unknown repository
    files fall back to the docs index. External links are left alone."""

    def repl(m: re.Match) -> str:
        target, frag = m.group(1), m.group(2) or ""
        if target.startswith(("http://", "https://", "mailto:")) or target.endswith((".html", ".xml")):
            return m.group(0)
        if docs_prefix and (target.endswith("/") or target.startswith("/")):
            # A post linking to a page of the site (../downloads/): not a repository file.
            return m.group(0)
        name = os.path.basename(target)
        if target.startswith("data/"):
            # Raw data next to a document: the file in the repository.
            return f'href="{REPO}/blob/main/docs/testing/{target}"'
        if name in slug_by_name:
            return f'href="{docs_prefix}{slug_by_name[name]}.html{frag}"'
        return f'href="{docs_prefix}./"'

    return re.sub(r'href="([^"#]+)(#[^"]*)?"', repl, body)


IOS_NOT_YET = "Not downloadable yet: the app shell is in the repository (apps/ios) and needs a Mac with Xcode to build. The unsigned .ipa comes with the next release."

# Download cards are one list on the home page. The downloads page splits them
# into these groups so a phone build is not sitting in the same row as Linux.
# Source stays its own group: the archive is part of the release.
DOWNLOAD_GROUPS = ("desktop", "mobile", "source")
GROUP_COPY = {
    "en": {
        "desktop": ("Desktop", "The service, the interface and the command line in one package."),
        "mobile": ("Phone and tablet", "Android installs as an APK. iOS is an unsigned package you sign with your own Apple ID."),
        "source": ("Source", "The tagged release as a git archive. The repository is the same tree."),
    },
    "fi": {
        "desktop": ("Työpöytä", "Palvelu, käyttöliittymä ja komentorivi samassa paketissa."),
        "mobile": ("Puhelin ja tabletti", "Android asentuu APK:na. iOS on allekirjoittamaton ipa, jonka allekirjoitat omalla Apple ID:llä."),
        "source": ("Lähdekoodi", "Merkitty julkaisu git-arkistona. Koodivarasto on sama puu."),
    },
    "sv": {
        "desktop": ("Skrivbord", "Tjänsten, gränssnittet och kommandoraden i samma paket."),
        "mobile": ("Telefon och surfplatta", "Android installeras som en APK. iOS är en osignerad ipa som du signerar med ditt eget Apple-ID."),
        "source": ("Källkod", "Den taggade utgåvan som ett git-arkiv. Arkivet är samma träd."),
    },
    "da": {
        "desktop": ("Computer", "Baggrundstjenesten, brugerfladen og kommandolinjen i én pakke."),
        "mobile": ("Telefon og tablet", "På Android installeres appen som en APK. Til iOS findes en usigneret ipa, som du selv signerer med dit Apple-id."),
        "source": ("Kildekode", "Den taggede udgivelse som et git-arkiv. Repositoriet indeholder det samme kildetræ."),
    },
    "fr": {
        "desktop": ("Ordinateur", "Le service, l’interface et la ligne de commande dans un même paquet."),
        "mobile": ("Téléphone et tablette", "Android s’installe en APK. iOS est un ipa non signé que vous signez avec votre identifiant Apple."),
        "source": ("Source", "La version étiquetée en archive git. Le dépôt est le même arbre."),
    },
    "de": {
        "desktop": ("Desktop", "Dienst, Oberfläche und Befehlszeile in einem Paket."),
        "mobile": ("Telefon und Tablet", "Android wird als APK installiert. iOS ist ein unsigniertes IPA, das du mit deiner eigenen Apple-ID signierst."),
        "source": ("Quellcode", "Das getaggte Release als Git-Archiv. Das Repository ist derselbe Baum."),
    },
    "es": {
        "desktop": ("Escritorio", "El servicio, la interfaz y la línea de comandos en un mismo paquete."),
        "mobile": ("Teléfono y tableta", "Android se instala como APK. iOS es un IPA sin firmar que firmas con tu propio Apple ID."),
        "source": ("Código fuente", "La versión etiquetada como archivo git. El repositorio es el mismo árbol."),
    },
    "ru": {
        "desktop": ("Компьютер", "Служба, интерфейс и командная строка в одном пакете."),
        "mobile": ("Телефон и планшет", "Android ставится как APK. iOS — неподписанный IPA, который вы подписываете своим Apple ID."),
        "source": ("Исходный код", "Выпуск с тегом в виде git-архива. В репозитории то же самое дерево."),
    },
}

PLATFORMS = [
    # (title, icon, group, matcher for the primary file, matchers for alternatives, status line)
    ("Linux", "linux", "desktop", lambda n: n.endswith("-x86_64-unknown-linux-musl.tar.gz"), [],
     "x86_64, static binary. Unpack and run ./varsto once: it installs itself for your user (varsto on your PATH, the background service as a systemd user unit, the tray at login, Varsto in the application menu; no root). Tray icon, background service, browser interface and command line in one file."),
    ("macOS", "macos", "desktop", lambda n: n.endswith("-macos.dmg") or n.endswith("-macos.zip") or n.endswith("-macos-apple-silicon-lite.zip"),
     [("Command line only (Apple Silicon)", lambda n: n.endswith("-aarch64-apple-darwin.tar.gz"))],
     "Apple Silicon. Open the disk image and drag Varsto to Applications. The app has its own window, a menu-bar item, Finder actions (right-click a file: Download or Free up space with Varsto; double-click a placeholder to download and open it), the background service and the varsto command line inside the bundle. Unsigned: right-click, Open the first time."),
    ("Windows", "windows", "desktop", lambda n: n.endswith("-setup.exe"), [],
     "x86_64 installer. Installs for your user without administrator rights (or for everyone): Start menu and desktop icons, Varsto in its own window, the background service and tray at login, automatic updates. Run it again to upgrade or repair; your data stays. Not code-signed, so SmartScreen may ask you to confirm. Built and smoke-tested on Windows Server 2025 in CI; not yet through the manual checklist on a real machine."),
    ("Android", "android", "mobile", lambda n: n.endswith("-android.apk") or n.endswith("-android-debug.apk"), [],
     "Release-signed APK for sideloading: allow the install when the phone asks. Not a debug build, so an update replaces the previous install. Runs the same core as a foreground service."),
    ("iOS", "ios", "mobile", lambda n: n.endswith("-ios-unsigned.ipa"), [],
     "Unsigned .ipa for iPhone and iPad. It does not install by itself: AltStore, SideStore or Sideloadly sign it with your own Apple ID. A Sideloadly error about signing, an Apple ID limit, an expired install or an untrusted developer comes from that tool or from Apple, not from a broken package. Built by CI on a Mac runner; not yet run on a real device."),
    ("Source", "source", "source", lambda n: n.endswith("-source.tar.gz"), [],
     "Git archive of the tagged release. Build with a stable Rust toolchain: cargo build --release."),
]

ICONS = {
    "linux": '<path d="M12 3c-2.2 0-3.6 1.9-3.6 4.4 0 1.1-.6 2-1.3 3-1 1.4-2.1 3-2.1 5.2 0 .7.1 1.3.4 1.9-.9.3-1.4.8-1.4 1.4 0 .9 1.4 1.4 3.2 1.4 1.1 0 2-.2 2.7-.6.7.2 1.4.3 2.1.3s1.4-.1 2.1-.3c.7.4 1.6.6 2.7.6 1.8 0 3.2-.5 3.2-1.4 0-.6-.5-1.1-1.4-1.4.3-.6.4-1.2.4-1.9 0-2.2-1.1-3.8-2.1-5.2-.7-1-1.3-1.9-1.3-3C15.6 4.9 14.2 3 12 3zm-1.6 4.2c.5 0 .8.5.8 1.1s-.3 1.1-.8 1.1-.8-.5-.8-1.1.3-1.1.8-1.1zm3.2 0c.5 0 .8.5.8 1.1s-.3 1.1-.8 1.1-.8-.5-.8-1.1.3-1.1.8-1.1zM12 10c.9 0 1.8.4 1.8.9S12.9 12 12 12s-1.8-.6-1.8-1.1.9-.9 1.8-.9z"/>',
    "macos": '<path d="M16.4 12.6c0-2.3 1.9-3.4 2-3.5-1.1-1.6-2.8-1.8-3.4-1.8-1.4-.2-2.8.9-3.5.9s-1.8-.8-3-.8c-1.5 0-3 .9-3.8 2.3-1.6 2.8-.4 7 1.2 9.3.8 1.1 1.7 2.4 2.9 2.3 1.2 0 1.6-.8 3-.8s1.8.8 3 .7c1.3 0 2-1.1 2.8-2.3.9-1.3 1.2-2.6 1.3-2.6-.1-.1-2.5-1-2.5-3.7zM14.1 5.8c.6-.8 1.1-1.9.9-3-.9.1-2 .6-2.7 1.4-.6.7-1.1 1.8-1 2.9 1.1.1 2.1-.5 2.8-1.3z"/>',
    "windows": '<path d="M3 5.5 11 4.4v7.1H3zm0 13 8 1.1v-7H3zm9 1.2L22 21v-8.4h-10zm0-15.4V11h10V3z"/>',
    "android": '<path d="M7 9h10v8a2 2 0 0 1-2 2h-1v3h-2v-3h-1v3H9v-3H8a1 1 0 0 1-1-1zm10.6-1H6.4c.3-1.9 1.4-3.5 3-4.4L8.3 2.5l.9-.5 1.2 2.2c.5-.1 1-.2 1.6-.2s1.1.1 1.6.2l1.2-2.2.9.5-1.1 2.1c1.6.9 2.7 2.5 3 4.4zM9.5 6.5a.7.7 0 1 0 0-1.4.7.7 0 0 0 0 1.4zm5 0a.7.7 0 1 0 0-1.4.7.7 0 0 0 0 1.4zM4 10h2v7H4zm14 0h2v7h-2z"/>',
    "ios": '<path d="M8 2h8a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zm0 2v15h8V4zm3 16.5h2v1h-2z"/>',
    "source": '<path d="m8.5 7-5 5 5 5 1.4-1.4L6.3 12l3.6-3.6zm7 0-1.4 1.4 3.6 3.6-3.6 3.6L15.5 17l5-5z"/>',
}


_REMOTE_SET: dict | None = None


def remote_download_set() -> dict | None:
    """The live site's current download set, read-only, for a checkout that has
    none of its own (the binaries and SHA256SUMS are not in the repository).
    DOWNLOADS_SOURCE_URL names the directory (default https://varsto.net/downloads/);
    set it to an empty string to turn the fallback off. Returns
    {"sums": text, "manifest": dict, "sizes": {name: bytes}} or None when it
    cannot be fetched or does not look like a download set."""
    global _REMOTE_SET
    if _REMOTE_SET is not None:
        return _REMOTE_SET or None
    _REMOTE_SET = {}
    base = os.environ.get("DOWNLOADS_SOURCE_URL", f"{SITE_URL}/downloads/")
    if not base:
        return None
    base = base.rstrip("/") + "/"
    import urllib.request

    def fetch(name: str, method: str = "GET"):
        req = urllib.request.Request(base + name, method=method, headers={"User-Agent": "varsto-website-build"})
        return urllib.request.urlopen(req, timeout=20)

    try:
        with fetch("SHA256SUMS") as r:
            sums = r.read(1 << 20).decode()
        try:
            with fetch("manifest.json") as r:
                manifest = json.loads(r.read(1 << 20).decode())
        except Exception:
            manifest = {}
        line = re.compile(r"^[0-9a-f]{64}  \*?[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
        lines = [ln for ln in sums.splitlines() if ln.strip()]
        if not lines or not all(line.match(ln) for ln in lines):
            raise ValueError("SHA256SUMS is not a checksum list")
        sizes = {}
        for ln in lines:
            name = ln.split(maxsplit=1)[1].lstrip("*")
            try:
                with fetch(name, "HEAD") as r:
                    sizes[name] = int(r.headers.get("Content-Length", 0))
            except Exception:
                pass
    except Exception as e:
        print(f"warning: cannot read the live download set from {base}: {e}", file=sys.stderr)
        return None
    print(f"download set read from {base} ({len(lines)} files, read-only)")
    _REMOTE_SET = {"sums": sums, "manifest": manifest if isinstance(manifest, dict) else {}, "sizes": sizes}
    return _REMOTE_SET


def downloads_table(depth: int, lang: str = "en", grouped: bool = False) -> str:
    sums = OUT / "downloads" / "SHA256SUMS"
    manifest = OUT / "downloads" / "manifest.json"
    remote = None if sums.exists() else remote_download_set()
    if not sums.exists() and not remote:
        return '<p class="note">No binaries are published yet. Build from source with <code>cargo build --release</code>.</p>'
    if remote:
        notes, sums_text = remote["manifest"], remote["sums"]
    else:
        notes, sums_text = (json.loads(manifest.read_text()) if manifest.exists() else {}), sums.read_text()
    files = []
    for line in sums_text.splitlines():
        if not line.strip():
            continue
        digest, name = line.split(maxsplit=1)
        name = name.lstrip("*")
        if remote:
            size = remote["sizes"].get(name, 0)
        else:
            size = (OUT / "downloads" / name).stat().st_size if (OUT / "downloads" / name).exists() else 0
        files.append((name, digest, size))
    version = notes.get("_version", "")
    pre = "../" * depth

    def human(n: int) -> str:
        if not n:
            return ""
        return f"{n / 1048576:.1f} MB" if n >= 1048576 else f"{n // 1024} KB"

    cards_by_group: dict[str, list[str]] = {g: [] for g in DOWNLOAD_GROUPS}
    for title, icon, group, primary, alts, status in PLATFORMS:
        candidates = [(n, d, sz) for n, d, sz in files if primary and primary(n)]
        # The Mac-built app before the interim lite apps.
        candidates.sort(key=lambda t: (t[0].endswith("-android-debug.apk"), t[0].endswith("-lite.zip")))
        main = candidates[0] if candidates else None
        icon_svg = f'<svg class="dl-icon" viewBox="0 0 24 24" aria-hidden="true">{ICONS[icon]}</svg>'
        if main:
            name, digest, size = main
            label = "Download the unsigned .ipa" if title == "iOS" else ("Download Varsto.app (Apple Silicon)" if not name.endswith("-lite.zip") else "Download Varsto.app (interim, Apple Silicon)") if title == "macOS" else "Download the Windows installer" if title == "Windows" else f"Download for {html.escape(title)}"
            button = (f'<a class="dl-primary" href="{pre}downloads/{html.escape(name)}">{label}</a>'
                      f'<p class="dl-meta">{html.escape(name)}<br>{human(size)} · <span class="sum" title="{digest}">SHA-256 {digest[:12]}…</span></p>')
        elif title == "Source":
            button = f'<a class="dl-primary" href="{pre}downloads/">Source</a>'
        else:
            button = f'<a class="dl-primary dl-disabled" href="{pre}docs/">Not available yet</a>'
            if title == "iOS":  # a release without an .ipa (the live set before this one is published)
                status = IOS_NOT_YET
        alt_links = []
        for label, matcher in alts:
            hit = next(((n, d, sz) for n, d, sz in files if matcher(n)), None)
            if hit:
                alt_links.append(f'<li><a href="{pre}downloads/{html.escape(hit[0])}">{html.escape(label)}</a> <span class="dl-meta">{human(hit[2])}</span></li>')
        alt_html = f'<ul class="dl-alt">{"".join(alt_links)}</ul>' if alt_links else ""
        card = f'<section class="dl-card"><div class="dl-head">{icon_svg}<h3>{html.escape(title)}</h3></div>{button}{alt_html}<p class="dl-status">{html.escape(status)}</p></section>'
        cards_by_group.setdefault(group, []).append(card)
    rows = "\n".join(
        f'<tr><td><a href="{pre}downloads/{html.escape(n)}">{html.escape(n)}</a></td><td>{html.escape(notes.get(n, {}).get("platform", ""))}</td>'
        f'<td>{human(sz)}</td><td><code class="sum">{d}</code></td></tr>' for n, d, sz in files)
    if grouped:
        copy = GROUP_COPY.get(lang) or GROUP_COPY["en"]
        sections = []
        for group in DOWNLOAD_GROUPS:
            group_cards = cards_by_group.get(group) or []
            if not group_cards:
                continue
            heading, blurb = copy[group]
            gid = f"dl-{group}"
            sections.append(
                f'<section class="dl-group dl-group-{group}" aria-labelledby="{gid}">'
                f'<h2 id="{gid}">{html.escape(heading)}</h2>'
                f'<p class="dl-group-lead">{html.escape(blurb)}</p>'
                f'<div class="dl-grid">{"".join(group_cards)}</div>'
                f'</section>'
            )
        cards_html = f'<div class="dl-groups">{"".join(sections)}</div>'
    else:
        flat = [card for group in DOWNLOAD_GROUPS for card in cards_by_group.get(group, [])]
        cards_html = f'<div class="dl-grid">{"".join(flat)}</div>'
    return (
        f'<p class="dl-release">Release <strong>{html.escape(version)}</strong> · <a href="{pre}downloads/SHA256SUMS">SHA256SUMS</a> · <a href="{pre}downloads/manifest.json">manifest.json</a></p>'
        f'{cards_html}'
        f'<details class="dl-all"><summary>All files and checksums</summary><table class="downloads"><thead><tr><th>File</th><th>Platform</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>{rows}</tbody></table></details>'
        + verify_section(pre, version)
    )


def verify_section(pre: str, version: str) -> str:
    """How to check a download against the signed checksum list."""
    key_lines = RELEASE_KEY.read_text().splitlines() if RELEASE_KEY.exists() else []
    if len(key_lines) < 2:
        return ""
    key = html.escape(key_lines[1].strip())
    key_id = html.escape(key_lines[0].rsplit(" ", 1)[-1])
    ver = html.escape(version or "<version>")
    return (
        '<details class="dl-all dl-verify"><summary>Verify your download</summary>'
        f'<p><a href="{pre}downloads/SHA256SUMS">SHA256SUMS</a> is signed with the Varsto release key '
        f'(<a href="{pre}downloads/SHA256SUMS.sig">SHA256SUMS.sig</a>, minisign format). During the alpha the key is held on the maintainer\'s build machine, not offline. It is '
        f'built into every <code>varsto</code> binary and published in the <a href="{REPO}/blob/main/release-key.pub">repository</a> '
        f'and <a href="{pre}release-key.pub">here</a>; key ID <code>{key_id}</code>:</p>'
        f'<pre><code>{key}</code></pre>'
        '<p>With Varsto already installed, put SHA256SUMS and SHA256SUMS.sig next to the download (or leave them out to fetch them) and run</p>'
        f'<pre><code>varsto verify-release varsto-{ver}-x86_64-unknown-linux-musl.tar.gz --github</code></pre>'
        '<p><code>--github</code> also compares the checksum with the list attached to the GitHub release, a second channel. '
        'Without Varsto, use <a href="https://jedisct1.github.io/minisign/">minisign</a> and then check the hash:</p>'
        f'<pre><code>minisign -Vm SHA256SUMS -x SHA256SUMS.sig -P {key}\nsha256sum -c --ignore-missing SHA256SUMS</code></pre>'
        '<p><code>varsto update</code> does all of this by itself and refuses an update whose signature or checksum does not match.</p>'
        '</details>'
    )


_TRANSLATED: dict[str, set[str]] = {}


def translated(lang: str, rel: str) -> bool:
    """Whether page `rel` (relative to the language root) has a translation."""
    if rel.startswith("blog/") and rel.endswith(".html"):
        posts = SRC / "i18n" / lang / "posts"
        if rel == "blog/index.html":
            return any(posts.glob("*.md"))
        return (posts / (rel.removeprefix("blog/").removesuffix(".html") + ".md")).is_file()
    if lang not in _TRANSLATED:
        outs = set()
        for src in (SRC / "i18n" / lang / "pages").glob("*.html"):
            meta, _ = front_matter(src.read_text())
            outs.add(meta.get("output", f"{src.stem}.html"))
        _TRANSLATED[lang] = outs
    return rel in _TRANSLATED[lang]


def build_translated_pages() -> None:
    for lang, _ in LANGS[1:]:
        for src in sorted((SRC / "i18n" / lang / "pages").glob("*.html")):
            meta, body = front_matter(src.read_text())
            rel = meta.get("output", f"{src.stem}.html")
            out_rel = f"{lang}/{rel}"
            depth = out_rel.count("/")
            body = fill(body, depth, lang)
            # {{L}}: this language's root (links between translated pages);
            # {{P}}: the site root (assets, docs, blog).
            body = body.replace("{{L}}", "../" * (depth - 1)).replace("{{P}}", "../" * depth)
            (OUT / out_rel).parent.mkdir(parents=True, exist_ok=True)
            (OUT / out_rel).write_text(page(meta["title"], meta.get("description", ""), body, meta["nav"], depth, lang, rel))


def cargo_version() -> str:
    m = re.search(r'^version = "([^"]+)"', (ROOT / "Cargo.toml").read_text(), re.M)
    return m.group(1) if m else ""


def tree_counts() -> dict[str, str]:
    """Figures for the status section, counted from the tree: lines of Rust
    (rounded to a thousand), test functions and lab scenarios."""
    rust = tests = 0
    for f in ROOT.rglob("*.rs"):
        if "target" in f.parts or ".git" in f.parts:
            continue
        text = f.read_text(errors="ignore")
        rust += text.count("\n")
        tests += len(re.findall(r"^\s*#\[(?:tokio::)?test", text, re.M))
    lab = ROOT / "scripts" / "test" / "lab" / "scenarios.py"
    scenarios = len(re.findall(r'^@scenario\("', lab.read_text(), re.M)) if lab.exists() else 0
    return {"RUST_LINES": f"{round(rust, -3):,}".replace(",", " "), "TESTS": str(tests), "LAB_SCENARIOS": str(scenarios)}


# The daily build channel. The page is static: the platform rows, the stable
# links and the known gaps are generated from src/data/daily.json, and the
# numbers that change with every build (build id, date, version, commit, size
# and SHA-256 per file, the list of previous builds) are filled in by
# assets/js/daily.js from /daily/latest.json, which the server writes
# (ops/site/daily-sync.py), so a new daily build needs no site deploy. The
# files themselves live on the server under daily/ and are not part of the
# generated site.
DAILY_JSON = SRC / "data" / "daily.json"
DAILY_I18N = {
    "en": {
        "build": 'Latest build <strong data-f="id"></strong>, <span data-f="date"></span>; version string <span data-f="version"></span>. <a href="{pre}daily/latest.json">latest.json</a> · <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> · <a href="{pre}daily/latest/SHA256SUMS.sig">SHA256SUMS.sig</a>',
        "noscript": 'The links in the table always point to the newest build. The build id, sizes and checksums are filled in by a small script; without it read <a href="{pre}daily/latest.json">latest.json</a> and <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> directly.',
        "unavailable": "The build details could not be loaded right now. The links in the table still point to the newest build.",
        "cols": ("Platform", "Download", "Size", "Built from", "SHA-256"),
        "main": 'The main line at commit <a data-f="commit"></a>.',
        "ci": 'CI run: <a data-f="ci_run"></a>',
        "gaps": {},
    },
    "fi": {
        "build": 'Uusin koontiversio <strong data-f="id"></strong>, <span data-f="date"></span>; versiotunnus <span data-f="version"></span>. <a href="{pre}daily/latest.json">latest.json</a> · <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> · <a href="{pre}daily/latest/SHA256SUMS.sig">SHA256SUMS.sig</a>',
        "noscript": 'Taulukon linkit osoittavat aina uusimpaan versioon. Version tunnuksen, koot ja tarkistussummat täyttää pieni skripti; ilman sitä lue <a href="{pre}daily/latest.json">latest.json</a> ja <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> suoraan.',
        "unavailable": "Version tietoja ei voitu ladata juuri nyt. Taulukon linkit osoittavat silti uusimpaan versioon.",
        "cols": ("Alusta", "Lataus", "Koko", "Rakennettu commitista", "SHA-256"),
        "main": 'Päähaara commitissa <a data-f="commit"></a>.',
        "ci": 'CI-ajo: <a data-f="ci_run"></a>',
        "gaps": {
            "unsigned": "Versioissa ei ole julkaisuallekirjoitusta eikä Applen tai Microsoftin koodinallekirjoitusta. Tarkistussummaluettelo on allekirjoitettu erillisellä päivittäisellä avaimella kahdella allekirjoituksella, Ed25519 ja SLH-DSA (varsto update --daily vaatii molemmat), mikä osoittaa version tulleen projektin CI:stä, ei sitä, että se olisi testattu.",
            "os-warnings": "macOS, Windows ja iOS varoittavat allekirjoittamattomasta ohjelmistosta; macOS:ssä avaus onnistuu hiiren oikealla painikkeella ja Avaa, Windowsissa SmartScreen pyytää vahvistusta.",
            "windows-ci-only": "Windows-asennusohjelma on savutestattu vain CI:ssä (asennus, päivitys, korjaus, vanhempaan versioon palaamisen esto, poisto), ei oikealla koneella.",
            "ios-untested": "iOS-ipa:a ei ole ajettu oikealla laitteella. Asenna se AltStorella, SideStorella tai Sideloadlyllä.",
            "ui-strings": "Osa sovelluksen käyttöliittymän teksteistä on vielä kääntämättä; ne kirjataan lokiin.",
            "format3": "Nämä versiot kirjoittavat tietueiden muotoa 4 (tallennusasettelu 3: ML-DSA-87 + Ed25519 -allekirjoitukset, ML-KEM-1024 + X25519 -avaintenvaihto). Version 0.0.1-alpha.17 tai sitä vanhemman tekemä holvi hylätään: luo uusi holvi (varsto reset --yes, varsto init, lisää kansiot uudelleen; tallennustilojen tiedostoihin ei kosketa); päivitystä ei ole. Liittyvällä laitteella ei ole yhtään kansiota, ennen kuin omistaja hyväksyy sen pyynnön.",
            "windows-ios-previous": "Windows ja iOS ovat edelleen edellisestä versiosta 20261016-316c579; niitä ei rakennettu tällä kierroksella.",
            "grace-default": "Määräaika, jonka kuluttua jälkeen jäänyt tallennuspaikka hylätään (paketti E), on oletuksena 30 päivää.",
            "devices-unverified": "Kotlin-, Swift- ja Windows-kokoruutukoodia sekä parituskorjausta ei ole tarkistettu oikeilla laitteilla.",
            "first-daily-update": "Ensimmäinen --daily-päivitys vaatii ohjelman, jossa ominaisuus jo on, joten asenna tämä versio kerran käsin; sen jälkeen varsto update --daily hoitaa loput.",
        },
    },
    "sv": {
        "build": 'Senaste bygget <strong data-f="id"></strong>, <span data-f="date"></span>; versionssträng <span data-f="version"></span>. <a href="{pre}daily/latest.json">latest.json</a> · <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> · <a href="{pre}daily/latest/SHA256SUMS.sig">SHA256SUMS.sig</a>',
        "noscript": 'Länkarna i tabellen pekar alltid på det nyaste bygget. Bygg-id, storlekar och kontrollsummor fylls i av ett litet skript; utan det kan du läsa <a href="{pre}daily/latest.json">latest.json</a> och <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> direkt.',
        "unavailable": "Uppgifterna om bygget kunde inte hämtas just nu. Länkarna i tabellen pekar ändå på det nyaste bygget.",
        "cols": ("Plattform", "Nedladdning", "Storlek", "Byggd från", "SHA-256"),
        "main": 'Huvudgrenen vid commit <a data-f="commit"></a>.',
        "ci": 'CI-körning: <a data-f="ci_run"></a>',
        "gaps": {
            "unsigned": "Byggena har ingen releasesignatur och ingen kodsignering från Apple eller Microsoft. Kontrollsummelistan är signerad med den separata dagliga nyckeln med två signaturer, Ed25519 och SLH-DSA (varsto update --daily kräver båda), vilket visar att ett bygge kommer från projektets CI, inte att det har testats.",
            "os-warnings": "macOS, Windows och iOS varnar för osignerad programvara; på macOS öppnar du med högerklick och Öppna, på Windows ber SmartScreen om bekräftelse.",
            "windows-ci-only": "Windows-installationsprogrammet har bara röktestats i CI (installation, uppgradering, reparation, nekad nedgradering, avinstallation), inte på en riktig dator.",
            "ios-untested": "iOS-ipa:n har inte körts på en riktig enhet. Installera den med AltStore, SideStore eller Sideloadly.",
            "ui-strings": "Vissa texter i appens gränssnitt är ännu inte översatta; de loggas.",
            "format3": "De här byggena skriver postformat 4 (lagringslayout 3: signaturer med ML-DSA-87 + Ed25519, nyckelväxling med ML-KEM-1024 + X25519). Ett valv som skapats med 0.0.1-alpha.17 eller äldre avvisas: skapa ett nytt valv (varsto reset --yes, varsto init, lägg till mapparna igen; filerna i dina lagringar rörs inte); det finns ingen uppgradering. En enhet som ansluter har ingen mapp förrän en ägare godkänner dess förfrågan.",
            "windows-ios-previous": "Windows och iOS kommer fortfarande från det föregående bygget 20261016-316c579; de byggdes inte om den här omgången.",
            "grace-default": "Respitiden innan en lagringsplats som har halkat efter ges upp (paket E) är som standard 30 dagar.",
            "devices-unverified": "Kotlin-, Swift- och Windows-helskärmskoden samt parkopplingsrättningen har inte verifierats på riktiga enheter.",
            "first-daily-update": "Den första uppdateringen med --daily kräver en binär som redan har funktionen, så installera det här bygget för hand en gång; därefter kan varsto update --daily ta över.",
        },
    },
    "da": {
        "build": 'Seneste build <strong data-f="id"></strong>, <span data-f="date"></span>; versionsbetegnelse <span data-f="version"></span>. <a href="{pre}daily/latest.json">latest.json</a> · <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> · <a href="{pre}daily/latest/SHA256SUMS.sig">SHA256SUMS.sig</a>',
        "noscript": 'Linkene i tabellen peger altid på den nyeste build. Build-id, størrelser og kontrolsummer indsættes af et lille script. Uden det kan du læse <a href="{pre}daily/latest.json">latest.json</a> og <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> direkte.',
        "unavailable": "Oplysningerne om builden kunne ikke hentes lige nu. Linkene i tabellen peger stadig på den nyeste build.",
        "cols": ("Platform", "Download", "Størrelse", "Bygget fra", "SHA-256"),
        "main": 'Hovedgrenen ved commit <a data-f="commit"></a>.',
        "ci": 'CI-kørsel: <a data-f="ci_run"></a>',
        "gaps": {
            "unsigned": "Disse builds har ingen udgivelsessignatur og ingen kodesignering fra Apple eller Microsoft. Kontrolsumlisten er signeret to gange med den særskilte nøgle til daglige builds, med Ed25519 og SLH-DSA (varsto update --daily kræver begge). Det viser, at en build kommer fra projektets CI, ikke at den er testet.",
            "os-warnings": "macOS, Windows og iOS advarer om usigneret software. Regn med at skulle højreklikke og vælge Åbn på macOS og med en advarsel fra SmartScreen på Windows.",
            "windows-ci-only": "Windows-installationsprogrammet er kun røgtestet i CI (installation, opgradering, reparation, afvist nedgradering, afinstallation), ikke på en rigtig maskine.",
            "ios-untested": "iOS-ipa'en er ikke kørt på en rigtig enhed. Installer den med AltStore, SideStore eller Sideloadly.",
            "ui-strings": "Nogle tekster i appens brugerflade er endnu ikke oversat. De bliver logget.",
            "format3": "Disse builds skriver postformat 4 (lagringslayout 3: signaturer med ML-DSA-87 + Ed25519, nøgleudveksling med ML-KEM-1024 + X25519). En boks, der er oprettet med 0.0.1-alpha.17 eller ældre, afvises. Opret en ny boks (varsto reset --yes, varsto init, tilføj mapperne igen; filerne på dine lagringspladser bliver ikke rørt). Der findes ingen opgradering. En enhed, der sluttes til boksen, har ingen mapper, før en ejer godkender dens anmodning.",
            "windows-ios-previous": "Filerne til Windows og iOS stammer stadig fra den forrige build 20261016-316c579. De blev ikke bygget igen i denne omgang.",
            "grace-default": "En lagringsplads, der er sakket bagud, opgives som standard først efter en frist på 30 dage (pakke E).",
            "devices-unverified": "Kotlin-, Swift- og Windows-fuldskærmskoden og rettelsen af parringen er ikke verificeret på rigtige enheder.",
            "first-daily-update": "Den første opdatering med --daily kræver et program, der allerede har funktionen, så installer denne build manuelt én gang. Derefter kan varsto update --daily tage over.",
        },
    },
    "fr": {
        "build": 'Dernière version <strong data-f="id"></strong>, <span data-f="date"></span> ; chaîne de version <span data-f="version"></span>. <a href="{pre}daily/latest.json">latest.json</a> · <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> · <a href="{pre}daily/latest/SHA256SUMS.sig">SHA256SUMS.sig</a>',
        "noscript": 'Les liens du tableau pointent toujours vers la version la plus récente. L’identifiant, les tailles et les sommes de contrôle sont ajoutés par un petit script ; sans lui, lisez directement <a href="{pre}daily/latest.json">latest.json</a> et <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a>.',
        "unavailable": "Les détails de la version n’ont pas pu être chargés pour le moment. Les liens du tableau pointent toujours vers la version la plus récente.",
        "cols": ("Plateforme", "Téléchargement", "Taille", "Construit depuis", "SHA-256"),
        "main": 'La branche principale au commit <a data-f="commit"></a>.',
        "ci": 'Exécution CI : <a data-f="ci_run"></a>',
        "gaps": {
            "unsigned": "Les versions n’ont ni signature de publication ni signature de code Apple ou Microsoft. La liste des sommes de contrôle est signée avec la clé quotidienne distincte par deux signatures, Ed25519 et SLH-DSA (varsto update --daily exige les deux), ce qui montre qu’une version provient de la CI du projet, pas qu’elle a été testée.",
            "os-warnings": "macOS, Windows et iOS avertissent à propos des logiciels non signés ; sous macOS, ouvrez par clic droit puis Ouvrir, sous Windows SmartScreen demande une confirmation.",
            "windows-ci-only": "Le programme d’installation Windows n’a subi qu’un test de fumée en CI (installation, mise à jour, réparation, refus de rétrogradation, désinstallation), pas sur une vraie machine.",
            "ios-untested": "L’ipa iOS n’a pas été exécuté sur un vrai appareil. Installez-le avec AltStore, SideStore ou Sideloadly.",
            "ui-strings": "Certains textes de l’interface de l’application ne sont pas encore traduits ; ils sont consignés dans les journaux.",
            "format3": "Ces versions écrivent le format 4 des enregistrements (disposition de stockage 3 : signatures ML-DSA-87 + Ed25519, échange de clés ML-KEM-1024 + X25519). Un coffre créé par 0.0.1-alpha.17 ou plus ancien est refusé : créez un nouveau coffre (varsto reset --yes, varsto init, ajoutez de nouveau les dossiers ; les fichiers de vos stockages ne sont pas touchés) ; il n’y a pas de mise à niveau. Un appareil qui rejoint ne détient aucun dossier tant qu’un propriétaire n’a pas approuvé sa demande.",
            "windows-ios-previous": "Windows et iOS viennent toujours de la version précédente 20261016-316c579 ; ils n’ont pas été reconstruits cette fois.",
            "grace-default": "Le délai de grâce avant d’abandonner un stockage en retard (paquet E) est de 30 jours par défaut.",
            "devices-unverified": "Le code plein écran Kotlin, Swift et Windows et le correctif d’appairage n’ont pas été vérifiés sur de vrais appareils.",
            "first-daily-update": "La première mise à jour avec --daily exige un binaire qui contient déjà la fonction : installez cette version à la main une fois, ensuite varsto update --daily prend le relais.",
        },
    },
    "de": {
        "build": 'Neuester Build <strong data-f="id"></strong>, <span data-f="date"></span>; Versionskennung <span data-f="version"></span>. <a href="{pre}daily/latest.json">latest.json</a> · <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> · <a href="{pre}daily/latest/SHA256SUMS.sig">SHA256SUMS.sig</a>',
        "noscript": 'Die Links in der Tabelle zeigen immer auf den neuesten Build. Build-Kennung, Größen und Prüfsummen setzt ein kleines Skript; ohne es liest du <a href="{pre}daily/latest.json">latest.json</a> und <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> direkt.',
        "unavailable": "Die Angaben zum Build konnten gerade nicht geladen werden. Die Links in der Tabelle zeigen trotzdem auf den neuesten Build.",
        "cols": ("Plattform", "Download", "Größe", "Gebaut aus", "SHA-256"),
        "main": 'Der Hauptzweig bei Commit <a data-f="commit"></a>.',
        "ci": 'CI-Lauf: <a data-f="ci_run"></a>',
        "gaps": {
            "unsigned": "Die Builds haben keine Release-Signatur und keine Codesignatur von Apple oder Microsoft. Die Prüfsummenliste ist mit dem separaten Daily-Schlüssel doppelt signiert, mit Ed25519 und SLH-DSA (varsto update --daily verlangt beide). Das zeigt, dass ein Build aus der CI des Projekts kommt, nicht dass er getestet wurde.",
            "os-warnings": "macOS, Windows und iOS warnen vor unsignierter Software; unter macOS Rechtsklick und Öffnen, unter Windows fragt SmartScreen nach.",
            "windows-ci-only": "Das Windows-Installationsprogramm hat nur in der CI einen Smoke-Test durchlaufen (Installation, Upgrade, Reparatur, verweigerte Rückstufung, Deinstallation), nicht auf einem echten Rechner.",
            "ios-untested": "Das iOS-IPA lief nicht auf einem echten Gerät. Installiere es mit AltStore, SideStore oder Sideloadly.",
            "ui-strings": "Einige Texte der Oberfläche sind noch nicht übersetzt; sie werden protokolliert.",
            "format3": "Diese Builds schreiben das Datensatzformat 4 (Speicherlayout 3: Signaturen mit ML-DSA-87 + Ed25519, Schlüsselaustausch mit ML-KEM-1024 + X25519). Ein Tresor von 0.0.1-alpha.17 oder älter wird abgelehnt: Legen Sie einen neuen Tresor an (varsto reset --yes, varsto init, Ordner erneut hinzufügen; die Dateien in Ihren Speichern bleiben unberührt); ein Upgrade gibt es nicht. Ein beitretendes Gerät hat keinen Ordner, bis ein Eigentümer die Anfrage annimmt.",
            "windows-ios-previous": "Windows und iOS stammen noch vom vorherigen Build 20261016-316c579; sie wurden in dieser Runde nicht neu gebaut.",
            "grace-default": "Die Frist, nach der ein zurückgefallener Speicher aufgegeben wird (Paket E), ist standardmäßig 30 Tage.",
            "devices-unverified": "Der Vollbild-Code für Kotlin, Swift und Windows und die Kopplungskorrektur sind auf echten Geräten nicht geprüft.",
            "first-daily-update": "Das erste Update mit --daily braucht eine Binary, die die Funktion schon enthält. Installiere diesen Build einmal von Hand; danach übernimmt varsto update --daily.",
        },
    },
    "es": {
        "build": 'Última compilación <strong data-f="id"></strong>, <span data-f="date"></span>; cadena de versión <span data-f="version"></span>. <a href="{pre}daily/latest.json">latest.json</a> · <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> · <a href="{pre}daily/latest/SHA256SUMS.sig">SHA256SUMS.sig</a>',
        "noscript": 'Los enlaces de la tabla apuntan siempre a la compilación más reciente. El identificador, los tamaños y las sumas de comprobación los rellena un script pequeño; sin él, lee <a href="{pre}daily/latest.json">latest.json</a> y <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> directamente.',
        "unavailable": "Los datos de la compilación no se han podido cargar ahora. Los enlaces de la tabla siguen apuntando a la compilación más reciente.",
        "cols": ("Plataforma", "Descarga", "Tamaño", "Construido desde", "SHA-256"),
        "main": 'La rama principal en el commit <a data-f="commit"></a>.',
        "ci": 'Ejecución de CI: <a data-f="ci_run"></a>',
        "gaps": {
            "unsigned": "Las compilaciones no llevan firma de versión ni firma de código de Apple o Microsoft. La lista de sumas está firmada con la clave diaria aparte con dos firmas, Ed25519 y SLH-DSA (varsto update --daily exige ambas), lo que muestra que una compilación sale de la CI del proyecto, no que se haya probado.",
            "os-warnings": "macOS, Windows e iOS avisan del software sin firmar; en macOS, clic derecho y Abrir, y en Windows SmartScreen pide confirmación.",
            "windows-ci-only": "El instalador de Windows solo ha pasado una prueba de humo en CI (instalación, actualización, reparación, rechazo de bajar de versión, desinstalación), no en una máquina real.",
            "ios-untested": "El IPA de iOS no se ha ejecutado en un dispositivo real. Instálalo con AltStore, SideStore o Sideloadly.",
            "ui-strings": "Algunos textos de la interfaz aún no están traducidos; se anotan en el registro.",
            "format3": "Estas compilaciones escriben el formato 4 de registros (disposición de almacenamiento 3: firmas ML-DSA-87 + Ed25519, intercambio de claves ML-KEM-1024 + X25519). Una bóveda hecha con 0.0.1-alpha.17 o anterior se rechaza: crea una bóveda nueva (varsto reset --yes, varsto init, añade las carpetas otra vez; los archivos de tus almacenamientos no se tocan); no hay actualización. Un dispositivo que se une no tiene ninguna carpeta hasta que un propietario aprueba su solicitud.",
            "windows-ios-previous": "Windows e iOS siguen saliendo de la compilación anterior 20261016-316c579; no se reconstruyeron en esta ronda.",
            "grace-default": "El plazo antes de abandonar un almacenamiento que se ha quedado atrás (paquete E) es de 30 días por defecto.",
            "devices-unverified": "El código a pantalla completa de Kotlin, Swift y Windows y la corrección del emparejamiento no se han comprobado en dispositivos reales.",
            "first-daily-update": "La primera actualización con --daily necesita un binario que ya tenga la función, así que instala esta compilación a mano una vez; después varsto update --daily se encarga.",
        },
    },
    "ru": {
        "build": 'Последняя сборка <strong data-f="id"></strong>, <span data-f="date"></span>; строка версии <span data-f="version"></span>. <a href="{pre}daily/latest.json">latest.json</a> · <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> · <a href="{pre}daily/latest/SHA256SUMS.sig">SHA256SUMS.sig</a>',
        "noscript": 'Ссылки в таблице всегда ведут на самую новую сборку. Идентификатор, размеры и контрольные суммы подставляет небольшой скрипт; без него читайте <a href="{pre}daily/latest.json">latest.json</a> и <a href="{pre}daily/latest/SHA256SUMS">SHA256SUMS</a> напрямую.',
        "unavailable": "Сведения о сборке сейчас не загрузились. Ссылки в таблице всё равно ведут на самую новую сборку.",
        "cols": ("Платформа", "Загрузка", "Размер", "Собрано из", "SHA-256"),
        "main": 'Основная ветка на коммите <a data-f="commit"></a>.',
        "ci": 'Запуск CI: <a data-f="ci_run"></a>',
        "gaps": {
            "unsigned": "У сборок нет подписи выпуска и подписи кода Apple или Microsoft. Список контрольных сумм подписан отдельным ежедневным ключом двумя подписями, Ed25519 и SLH-DSA (varsto update --daily требует обе). Это показывает, что сборка пришла из CI проекта, а не то, что её тестировали.",
            "os-warnings": "macOS, Windows и iOS предупреждают о неподписанном ПО; на macOS это правый клик и «Открыть», на Windows — запрос SmartScreen.",
            "windows-ci-only": "Установщик Windows прошёл смоук-тест только в CI (установка, обновление, исправление, отказ от понижения версии, удаление), а не на реальном компьютере.",
            "ios-untested": "IPA для iOS не запускали на настоящем устройстве. Установите его через AltStore, SideStore или Sideloadly.",
            "ui-strings": "Часть строк интерфейса ещё не переведена; такие строки записываются в журнал.",
            "format3": "Эти сборки пишут формат записей 4 (раскладка хранилища 3: подписи ML-DSA-87 + Ed25519, обмен ключами ML-KEM-1024 + X25519). Хранилище, созданное версией 0.0.1-alpha.17 или старше, отклоняется: создайте новое (varsto reset --yes, varsto init, добавьте папки снова; файлы в ваших хранилищах не затрагиваются); перенести его нельзя. У присоединившегося устройства нет папок, пока владелец не примет запрос.",
            "windows-ios-previous": "Windows и iOS всё ещё из предыдущей сборки 20261016-316c579; в этот раз их не пересобирали.",
            "grace-default": "Льготный срок, после которого отставшее хранилище данных перестают ждать (этап E), по умолчанию составляет 30 дней.",
            "devices-unverified": "Полноэкранный код Kotlin, Swift и Windows и исправление сопряжения на настоящих устройствах не проверяли.",
            "first-daily-update": "Первое обновление через --daily требует программу, в которой эта возможность уже есть, поэтому установите эту сборку один раз вручную; дальше это делает varsto update --daily.",
        },
    },
}


def daily_blocks(lang: str, depth: int) -> dict[str, str]:
    """The pieces of the daily page: BUILD, TABLE, INCLUDED, GAPS, HISTORY.
    Static HTML with the stable links; daily.js fills the data-f cells."""
    t = DAILY_I18N[lang]
    pre = "../" * depth
    data = json.loads(DAILY_JSON.read_text())
    e = html.escape
    rows = "\n".join(
        f'<tr data-file="{e(p["latest"])}"><th scope="row">{e(p["label"])}</th>'
        f'<td><a href="{pre}daily/latest/{e(p["latest"])}">{e(p["latest"])}</a></td>'
        '<td data-f="size">–</td><td data-f="commit">–</td><td><code class="sum" data-f="sha256">–</code></td></tr>'
        for p in data["platforms"]
    )
    head = "".join(f"<th>{e(c)}</th>" for c in t["cols"])
    gaps = [t["gaps"].get(g["id"], g["text"]) for g in data["known_gaps"]]
    script = f'<script src="{pre}assets/js/daily.js?v={asset_version("assets/js/daily.js")}" defer></script>'
    return {
        "BUILD": (
            f'<p class="lead" id="daily-build" data-pre="{pre}" data-unavailable="{e(t["unavailable"])}" hidden>'
            + t["build"].format(pre=pre) + "</p>\n    "
            + f'<noscript><p class="lead">{t["noscript"].format(pre=pre)}</p></noscript>'
        ),
        "TABLE": f'<table class="downloads" id="daily-table"><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>',
        "INCLUDED": f'<ul id="daily-included" hidden><li>{t["main"]}</li><li>{t["ci"]}</li></ul>',
        "GAPS": "<ul>" + "".join(f"<li>{e(x)}</li>" for x in gaps) + "</ul>",
        "HISTORY": f'<ul id="daily-history"></ul>\n    {script}',
    }


def fill(body: str, depth: int, lang: str = "en") -> str:
    """The placeholders every page body may use."""
    body = body.replace("{{DOWNLOADS}}", downloads_table(depth, lang)).replace("{{DOWNLOADS_GROUPED}}", downloads_table(depth, lang, grouped=True)).replace("{{POSTS}}", posts_list(depth, lang))
    if "{{DAILY_" in body:
        for key, value in daily_blocks(lang, depth).items():
            body = body.replace("{{DAILY_" + key + "}}", value)
    body = body.replace("{{VERSION}}", cargo_version()).replace("{{RELEASED}}", RELEASED_VERSION)
    for key, value in COUNTS.items():
        body = body.replace("{{" + key + "}}", value)
    return body


def build_pages(slug_by_name: dict[str, str]) -> None:
    for src in sorted((SRC / "pages").glob("*.html")):
        meta, body = front_matter(src.read_text())
        out_rel = meta.get("output", f"{src.stem}.html")
        depth = out_rel.count("/")
        body = fill(body, depth)
        body = body.replace("{{P}}", "../" * depth)
        (OUT / out_rel).parent.mkdir(parents=True, exist_ok=True)
        (OUT / out_rel).write_text(page(meta["title"], meta.get("description", ""), body, meta["nav"], depth, "en", out_rel))


def build_docs() -> dict[str, str]:
    slug_by_name = {os.path.basename(path): slug for path, slug, _, _ in DOCS}
    slug_by_name["LICENSE"] = "licence"
    groups: dict[str, list[tuple[str, str]]] = {}
    for path, slug, title, group in DOCS:
        source = ROOT / path
        if not source.exists():
            print(f"skip missing {path}", file=sys.stderr)
            continue
        text = source.read_text()
        if path == "LICENSE":
            body = f"<pre class=\"licence\">{html.escape(text)}</pre>"
        else:
            lines = text.splitlines()
            if lines and lines[0].startswith("# "):
                lines = lines[1:]
            body = rewrite_links(pandoc("\n".join(lines)), slug_by_name)
        body = nosnippet_warnings(body)
        body = (f"<article class=\"prose\">\n<h1>{html.escape(title)}</h1>\n<p class=\"note\">From <code>{html.escape(path)}</code> in the repository, rendered {datetime.now(timezone.utc).date()}. "
                f"These documents describe the main branch; the released version is {RELEASED_VERSION}. Sections marked 'after {RELEASED_VERSION}' are not in a release yet.</p>\n{body}\n</article>")
        (OUT / "docs").mkdir(parents=True, exist_ok=True)
        robots = "noindex, follow" if slug in NOINDEX_DOCS else ""
        (OUT / "docs" / f"{slug}.html").write_text(page(title, DOC_DESCRIPTIONS.get(slug, title), body, "Docs", 1, rel=f"docs/{slug}.html", robots=robots))
        groups.setdefault(group, []).append((slug, title))
    # Licence page from the plain-text LICENSE.
    licence = (ROOT / "LICENSE").read_text()
    body = f"<article class=\"prose\"><h1>Licence</h1><p class=\"note\">GNU Affero General Public License, version 3 (AGPL-3.0-only), verbatim from <code>LICENSE</code>. Varsto adds <a href=\"licence-additional-terms.html\">additional terms</a> under its section 7. Releases before 30 November 2026 (up to 0.0.1-alpha.17) remain under the PolyForm Shield License 1.0.0 they were released under.</p><pre class=\"licence\">{html.escape(licence)}</pre></article>"
    (OUT / "docs" / "licence.html").write_text(page("Licence", DOC_DESCRIPTIONS["licence"], body, "Docs", 1, rel="docs/licence.html"))
    groups.setdefault("Project", []).append(("licence", "Licence (AGPL-3.0-only)"))
    # Index.
    sections = []
    for group in ["Start here", "Specifications", "Security", "Project"]:
        items = groups.get(group, [])
        if not items:
            continue
        lis = "\n".join(f'      <li><a href="{slug}.html">{html.escape(title)}</a></li>' for slug, title in items)
        sections.append(f"    <h2>{group}</h2>\n    <ul class=\"doclist\">\n{lis}\n    </ul>")
    body = (
        "    <h1>Docs</h1>\n"
        "    <p class=\"lead\">The documents below are rendered from the repository. They describe what the current alpha does and what the full design intends; every design document says which parts exist. The source and the issue tracker are on <a href=\"https://github.com/janttsu/varsto\" rel=\"noopener\">GitHub</a>. <a href=\"contributing.html\">How to build Varsto and send a change</a>.</p>\n"
        + "\n".join(sections)
    )
    (OUT / "docs" / "index.html").write_text(page("Docs", DOC_DESCRIPTIONS["index"], body, "Docs", 1, rel="docs/index.html"))
    return slug_by_name


# Chrome of a translated blog index. The English index is website/src/pages/blog.html.
BLOG_CHROME = {
    "fi": {"h1": "Blogi", "lead": "Julkaisutiedot, tietoturvamuistiinpanot ja tekniset kirjoitukset.", "rss": "RSS-syöte",
           "feed_title": "Varston blogi", "feed_desc": "Julkaisutiedot ja tekniset kirjoitukset"},
    "sv": {"h1": "Blogg", "lead": "Versionsanteckningar, säkerhetsanteckningar och tekniska artiklar.", "rss": "RSS-flöde",
           "feed_title": "Varstos blogg", "feed_desc": "Versionsanteckningar och tekniska artiklar"},
    "da": {"h1": "Blog", "lead": "Udgivelsesnoter, sikkerhedsnoter og tekniske artikler.", "rss": "RSS-feed",
           "feed_title": "Varstos blog", "feed_desc": "Udgivelsesnoter og tekniske artikler"},
    "fr": {"h1": "Blog", "lead": "Notes de version, notes de sécurité et articles techniques.", "rss": "Flux RSS",
           "feed_title": "Blog Varsto", "feed_desc": "Notes de version et articles techniques"},
    "de": {"h1": "Blog", "lead": "Versionshinweise, Sicherheitshinweise und technische Artikel.", "rss": "RSS-Feed",
           "feed_title": "Varsto-Blog", "feed_desc": "Versionshinweise und technische Artikel"},
    "es": {"h1": "Blog", "lead": "Notas de versión, notas de seguridad y artículos técnicos.", "rss": "Canal RSS",
           "feed_title": "Blog de Varsto", "feed_desc": "Notas de versión y artículos técnicos"},
    "ru": {"h1": "Блог", "lead": "Заметки о выпусках, заметки о безопасности и технические статьи.", "rss": "RSS-лента",
           "feed_title": "Блог Varsto", "feed_desc": "Заметки о выпусках и технические статьи"},
}


def blog_href(depth: int, lang: str, name: str) -> str:
    """Address of a blog file from a page at `depth`, inside that language."""
    up = depth if lang == "en" else max(depth - 1, 0)
    return "../" * up + "blog/" + name


def load_posts(lang: str = "en") -> list[dict]:
    directory = SRC / "posts" if lang == "en" else SRC / "i18n" / lang / "posts"
    if not directory.is_dir():
        return []
    posts = []
    for src in sorted(directory.glob("*.md"), reverse=True):
        meta, body = front_matter(src.read_text())
        posts.append({"slug": src.stem, "title": meta["title"], "date": meta["date"], "summary": meta.get("summary", ""), "body": body})
    return posts


def posts_list(depth: int, lang: str = "en") -> str:
    posts = load_posts(lang)
    items = []
    for post in posts:
        items.append(
            f'<li><time datetime="{post["date"]}">{post["date"]}</time> <a href="{blog_href(depth, lang, post["slug"] + ".html")}">{html.escape(post["title"])}</a><br><span class="note">{html.escape(post["summary"])}</span></li>'
        )
    return '<ul class="posts">' + "\n".join(items) + "</ul>" if items else '<p class="note">No posts yet.</p>'


def build_blog(slug_by_name: dict[str, str]) -> None:
    for lang, _label in LANGS:
        posts = load_posts(lang)
        if not posts:
            continue
        depth = 1 if lang == "en" else 2
        out = OUT / "blog" if lang == "en" else OUT / lang / "blog"
        out.mkdir(parents=True, exist_ok=True)
        root = "" if lang == "en" else lang + "/"
        for post in posts:
            body = rewrite_links(pandoc(post["body"]), slug_by_name, "../" * depth + "docs/")
            if depth != 1:
                body = body.replace("../assets/", "../" * depth + "assets/")
            if lang != "en":
                body = body.replace("https://varsto.net/blog/", f"https://varsto.net/{lang}/blog/")
                body = body.replace("https://varsto.net/downloads/", f"https://varsto.net/{lang}/downloads/")
            body = f'<article class="prose"><h1>{html.escape(post["title"])}</h1><p class="note"><time datetime="{post["date"]}">{post["date"]}</time></p>\n{body}\n</article>'
            url = f"{SITE_URL}/{root}blog/{post['slug']}.html"
            (out / f'{post["slug"]}.html').write_text(page(
                post["title"], post["summary"], body, "Blog", depth, lang, rel=f'blog/{post["slug"]}.html',
                extra_head=json_ld({"@context": "https://schema.org", "@type": "BlogPosting", "headline": post["title"],
                                     "description": post["summary"], "datePublished": post["date"],
                                     "url": url, "inLanguage": lang,
                                     "author": {"@type": "Organization", "name": f"The {BRAND} Authors"},
                                     "image": f"{SITE_URL}/assets/img/og-card.png"})))
        if lang != "en":
            chrome = BLOG_CHROME[lang]
            index = (
                f'    <h1>{chrome["h1"]}</h1>\n'
                f'    <p class="lead">{chrome["lead"]} <a href="feed.xml">{chrome["rss"]}</a>.</p>\n'
                f'    {posts_list(depth, lang)}'
            )
            (out / "index.html").write_text(page(chrome["h1"], chrome["feed_desc"], index, "Blog", depth, lang, rel="blog/index.html"))
        chrome = BLOG_CHROME.get(lang, {"feed_title": f"{BRAND} blog", "feed_desc": "Release notes and technical articles"})
        items = "\n".join(
            f"  <item><title>{html.escape(p['title'])}</title><link>{SITE_URL}/{root}blog/{p['slug']}.html</link>"
            f"<guid>{SITE_URL}/{root}blog/{p['slug']}.html</guid><pubDate>{datetime.strptime(p['date'], '%Y-%m-%d').strftime('%a, %d %b %Y 00:00:00 +0000')}</pubDate>"
            f"<description>{html.escape(p['summary'])}</description></item>"
            for p in posts
        )
        feed = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<rss version="2.0"><channel><title>{html.escape(chrome["feed_title"])}</title>'
            f'<link>{SITE_URL}/{root}blog/</link><language>{lang}</language>'
            f'<description>{html.escape(chrome["feed_desc"])}</description>\n{items}\n</channel></rss>\n'
        )
        (out / "feed.xml").write_text(feed)


def build_404() -> None:
    body = '    <h1>Page not found</h1>\n    <p class="lead">That page does not exist. Go back to the <a href="/">project page</a>.</p>'
    text = page("Page not found", "", body, "", 0)
    # The 404 page is served from any path: use absolute asset links.
    text = text.replace('href="favicon.svg"', 'href="/favicon.svg"').replace('href="assets/', 'href="/assets/').replace('src="assets/', 'src="/assets/').replace('href="blog/feed.xml"', 'href="/blog/feed.xml"')
    text = re.sub(r'<a href="([a-z-]+/)"', r'<a href="/\1"', text)
    text = text.replace('<a href="./"', '<a href="/"').replace('href=""', 'href="/"')
    (OUT / "404.html").write_text(text)


# Pages that moved: old output path -> new path relative to the site root. The old
# URL keeps working as a small page that sends the browser on (meta refresh, no
# script, so the strict CSP holds) and names the new address as canonical.
REDIRECTS = {
    "encryption/index.html": ("how-it-works/", "How it works"),
}


def build_redirects() -> None:
    for old, (new, title) in REDIRECTS.items():
        p = "../" * old.count("/")
        target = f"{p}{new}"
        text = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}: {BRAND}</title>
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<meta http-equiv="refresh" content="0; url={target}">
<link rel="canonical" href="{SITE_URL}/{new}">
<link rel="icon" href="{p}favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="{p}assets/css/site.css?v={asset_version("assets/css/site.css")}">
</head>
<body>
<main id="main">
  <div class="wrap">
    <p class="lead">This page has moved to <a href="{target}">{html.escape(title)}</a>.</p>
  </div>
</main>
</body>
</html>
"""
        (OUT / old).parent.mkdir(parents=True, exist_ok=True)
        (OUT / old).write_text(text)


def copy_data() -> None:
    """Data files pages link to (benchmark results) are published as they are."""
    for src in sorted((SRC / "data").glob("*.json")):
        if src.name == "daily.json":  # input of the daily page, not published as it is
            continue
        (OUT / "data").mkdir(parents=True, exist_ok=True)
        (OUT / "data" / src.name).write_bytes(src.read_bytes())


COUNTS = tree_counts()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    if RELEASE_KEY.exists():
        shutil.copyfile(RELEASE_KEY, OUT / "release-key.pub")
    if DAILY_KEY.exists():
        shutil.copyfile(DAILY_KEY, OUT / "daily-key.pub")
    # The SLH-DSA-SHAKE-256s halves of the two keys (release and daily; the updater needs both halves).
    for name in ("release-key-slh.pub", "daily-key-slh.pub"):
        if (ROOT / name).exists():
            shutil.copyfile(ROOT / name, OUT / name)
    slugs = build_docs()
    build_blog(slugs)
    build_pages(slugs)
    build_translated_pages()
    copy_data()
    build_404()
    build_redirects()
    build_sitemap()
    print(f"built into {OUT}")


def build_sitemap() -> None:
    """sitemap.xml with every page (redirect stubs and the 404 page left
    out), and robots.txt that allows crawling and names the sitemap."""
    pages = []
    for f in sorted(OUT.rglob("*.html")):
        rel = f.relative_to(OUT).as_posix()
        if rel == "404.html" or rel.startswith("downloads/"):
            continue
        text = f.read_text(errors="ignore")
        if 'http-equiv="refresh"' in text or re.search(r'<meta name="robots" content="[^"]*noindex', text):
            continue
        loc = rel.removesuffix("index.html")
        pages.append((loc, f.stat().st_mtime))
    from datetime import datetime, timezone as tz
    rows = "".join(
        f"  <url><loc>{SITE_URL}/{loc}</loc><lastmod>{datetime.fromtimestamp(m, tz.utc).date()}</lastmod></url>\n"
        for loc, m in pages
    )
    (OUT / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + rows + "</urlset>\n"
    )
    (OUT / "robots.txt").write_text(f"User-agent: *\nAllow: /\n\nSitemap: {SITE_URL}/sitemap.xml\n")


if __name__ == "__main__":
    main()
