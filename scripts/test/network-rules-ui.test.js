// SPDX-License-Identifier: AGPL-3.0-only
// Tests of the folder settings' network rule (crates/varsto-cli/ui/app.js): how the
// dialog's values become the API body, when nothing needs saving, and the one-tap
// "add the connected Wi-Fi". Plain node, no packages:
//
//     node scripts/test/network-rules-ui.test.js
//
// The page script needs a page; the functions are taken out of it by name.
"use strict";
const assert = require("assert");
const fs = require("fs");
const path = require("path");

const ui = path.join(__dirname, "..", "..", "crates", "varsto-cli", "ui");
const src = fs.readFileSync(path.join(ui, "app.js"), "utf8");

function take(name) {
  const start = src.indexOf("function " + name + "(");
  assert(start >= 0, "app.js has " + name);
  let i = src.indexOf("{", start), depth = 0;
  for (; i < src.length; i++) {
    if (src[i] === "{") { depth++; }
    if (src[i] === "}") { depth--; if (depth === 0) { break; } }
  }
  return src.slice(start, i + 1);
}
const fns = new Function(["ssidLines", "networkBody", "networkSame", "addSsid"].map(take).join("\n") +
  "\nreturn { ssidLines, networkBody, networkSame, addSsid };")();

// Names: one per line, trimmed, without blanks and repeats; a comma is part of a name.
assert.deepStrictEqual(fns.ssidLines("HomeNet\r\n  Cabin  \n\nHomeNet\nHotel, 2nd floor\n"), ["HomeNet", "Cabin", "Hotel, 2nd floor"]);
assert.deepStrictEqual(fns.ssidLines(""), []);
assert.deepStrictEqual(fns.ssidLines(undefined), []);

// The body of POST /api/folder/network.
assert.deepStrictEqual(fns.networkBody("docs", { mobile: "yes", wifi: "any", ssids: "ignored" }),
  { folder: "docs", mobile: true, wifi: "any", ssids: [] }, "any Wi-Fi sends no names");
assert.deepStrictEqual(fns.networkBody("docs", { mobile: "no", wifi: "only", ssids: "HomeNet\nCabin" }),
  { folder: "docs", mobile: false, wifi: "only", ssids: ["HomeNet", "Cabin"] });
assert.deepStrictEqual(fns.networkBody("docs", { mobile: "yes", wifi: "except", ssids: "Hotel" }),
  { folder: "docs", mobile: true, wifi: "except", ssids: ["Hotel"] });
assert.strictEqual(fns.networkBody("docs", { mobile: "no", wifi: "bogus", ssids: "x" }).wifi, "any", "an unknown mode is any Wi-Fi");

// Nothing to save while the dialog shows what the folder has.
const folder = { network_mobile: false, network_wifi: "only", network_ssids: ["HomeNet"] };
assert(fns.networkSame(folder, fns.networkBody("docs", { mobile: "no", wifi: "only", ssids: "HomeNet" })));
assert(!fns.networkSame(folder, fns.networkBody("docs", { mobile: "yes", wifi: "only", ssids: "HomeNet" })));
assert(!fns.networkSame(folder, fns.networkBody("docs", { mobile: "no", wifi: "except", ssids: "HomeNet" })));
assert(!fns.networkSame(folder, fns.networkBody("docs", { mobile: "no", wifi: "only", ssids: "HomeNet\nCabin" })));
assert(fns.networkSame({}, { mobile: false, wifi: "any", ssids: [] }), "a status without the parts is Wi-Fi only, any network");

// The one-tap add: once, at the end.
assert.strictEqual(fns.addSsid("", "HomeNet"), "HomeNet");
assert.strictEqual(fns.addSsid("Cabin", "HomeNet"), "Cabin\nHomeNet");
assert.strictEqual(fns.addSsid("Cabin\nHomeNet", "HomeNet"), "Cabin\nHomeNet");

// The page wiring.
const html = fs.readFileSync(path.join(ui, "index.html"), "utf8");
for (const k of ["\"/api/folder/network\"", "\"/api/device/conditions\"", "hasWifiNameAccess", "requestWifiNameAccess", "varstoWifiNameAccess",
  "name: \"mobile\"", "name: \"wifi\"", "name: \"ssids\"", "network_mobile", "network_wifi", "network_ssids"]) {
  assert(src.includes(k), "script uses " + k);
}
assert(html.includes("modal-fields"), "the dialog's fields are there");
// Every language the page has carries the new words.
for (const l of ["fi", "sv", "da", "de", "es", "ru"]) {
  const d = JSON.parse(fs.readFileSync(path.join(ui, "i18n", l + ".json"), "utf8")).strings;
  for (const k of ["Sync over mobile data", "Wi-Fi networks", "Any Wi-Fi network", "Only these Wi-Fi networks", "Every Wi-Fi network except these",
    "Wi-Fi network names (one per line)", "Connected Wi-Fi:", "Add to the list", "Allow reading the Wi-Fi name", "Waiting for a Wi-Fi network the folder allows"]) {
    assert(d[k], l + " has " + k);
  }
}
console.log("ok");
