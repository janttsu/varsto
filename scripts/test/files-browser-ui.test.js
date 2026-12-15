// SPDX-License-Identifier: AGPL-3.0-only
// Tests of the Files tab's folder navigation and sorting (crates/varsto-cli/ui/app.js): the
// directory tree made from the flat file list, the order of rows (folders first) and the
// breadcrumb. Plain node, no packages:
//
//     node scripts/test/files-browser-ui.test.js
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
const names = ["buildFileIndex", "nameCmp", "stateRank", "fileBase", "fileKeyOf", "sortFiles", "sortDirs", "pathCrumbs", "nearestDir"];
const fns = new Function(
  "var fileCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });\n" +
  names.map(take).join("\n") + "\nreturn { " + names.join(", ") + " };")();

const f = (p, size, mod, extra) => Object.assign({ path: p, size: size, modified_utc: mod, state: "local" }, extra || {});
const rows = [
  f("holiday.jpg", 300, 50),
  f("report.pdf", 100, 10),
  f("Projects/Alpha/plan.docx", 40, 90),
  f("Projects/Alpha/Specs/spec-10.md", 5, 20),
  f("Projects/Alpha/Specs/spec-2.md", 6, 30),
  f("Projects/Beta/notes.txt", 7, 70, { state: "placeholder" }),
  f("Invoices/2025/inv-01.pdf", 11, 5),
];

// The tree: files at their level, totals over everything below.
const nodes = fns.buildFileIndex(rows, ["Projects/Gamma", "Archive/Old"]);
assert.deepStrictEqual(nodes[""].files.map(x => x.path), ["holiday.jpg", "report.pdf"]);
assert.deepStrictEqual(nodes[""].dirs.map(d => d.name).sort(), ["Archive", "Invoices", "Projects"]);
assert.strictEqual(nodes[""].count, 7);
assert.strictEqual(nodes["Projects"].count, 4);
assert.strictEqual(nodes["Projects"].bytes, 40 + 5 + 6 + 7);
assert.strictEqual(nodes["Projects"].mtime, 90);
assert.strictEqual(nodes["Projects/Alpha/Specs"].files.length, 2);
// Empty directories known only from this session stay, with their parents.
assert.strictEqual(nodes["Projects/Gamma"].count, 0);
assert(nodes["Archive"].dirs.some(d => d.name === "Old"));
// A folder called like an Object.prototype member is just a folder.
const odd = fns.buildFileIndex([f("constructor/x.txt", 1, 1), f("__proto__/y.txt", 1, 1)], []);
assert.strictEqual(odd["constructor"].files.length, 1);
assert.strictEqual(odd["__proto__"].files.length, 1);
assert.strictEqual(fns.buildFileIndex([], [])[""].count, 0);

// Names sort naturally and ignore case; size and date can go either way, ties by name.
const top = nodes[""].files;
assert.deepStrictEqual(fns.sortFiles(nodes["Projects/Alpha/Specs"].files, "name", "asc", false).map(x => x.path), ["Projects/Alpha/Specs/spec-2.md", "Projects/Alpha/Specs/spec-10.md"]);
assert.deepStrictEqual(fns.sortFiles(top, "size", "desc", false).map(x => x.path), ["holiday.jpg", "report.pdf"]);
assert.deepStrictEqual(fns.sortFiles(top, "modified", "asc", false).map(x => x.path), ["report.pdf", "holiday.jpg"]);
assert.deepStrictEqual(fns.sortFiles(top, "name", "desc", false).map(x => x.path), ["report.pdf", "holiday.jpg"]);
// By state the files that need a look come first.
const mixed = [f("a.txt", 1, 1), f("b.txt", 1, 1, { state: "placeholder" }), f("c.txt", 1, 1, { state: "missing" }), f("d.txt", 1, 1, { pinned: true })];
assert.deepStrictEqual(fns.sortFiles(mixed, "state", "asc", false).map(x => x.path), ["c.txt", "b.txt", "a.txt", "d.txt"]);
// Searching all levels sorts by the whole path.
assert.deepStrictEqual(fns.sortFiles([f("z/a.txt", 1, 1), f("a/z.txt", 1, 1)], "name", "asc", true).map(x => x.path), ["a/z.txt", "z/a.txt"]);
// Folders: by name, and by their totals for size and date; other keys fall back to the name.
const dirs = nodes[""].dirs;
assert.deepStrictEqual(fns.sortDirs(dirs, "name", "asc").map(d => d.name), ["Archive", "Invoices", "Projects"]);
assert.deepStrictEqual(fns.sortDirs(dirs, "size", "desc").map(d => d.name), ["Projects", "Invoices", "Archive"]);
assert.deepStrictEqual(fns.sortDirs(dirs, "modified", "desc").map(d => d.name), ["Projects", "Invoices", "Archive"]);
assert.deepStrictEqual(fns.sortDirs(dirs, "state", "desc").map(d => d.name), ["Archive", "Invoices", "Projects"]);
// The input is never reordered in place.
assert.deepStrictEqual(top.map(x => x.path), ["holiday.jpg", "report.pdf"]);

// Breadcrumbs and the way back when a folder vanished.
assert.deepStrictEqual(fns.pathCrumbs(""), []);
assert.deepStrictEqual(fns.pathCrumbs("Projects/Alpha"), [{ name: "Projects", path: "Projects" }, { name: "Alpha", path: "Projects/Alpha" }]);
assert.strictEqual(fns.nearestDir(nodes, "Projects/Alpha/Specs"), "Projects/Alpha/Specs");
assert.strictEqual(fns.nearestDir(nodes, "Projects/Alpha/Gone/Deeper"), "Projects/Alpha");
assert.strictEqual(fns.nearestDir(nodes, "Gone"), "");

// A big list is indexed and sorted at once.
const big = [];
for (let i = 0; i < 50000; i++) { big.push(f("d" + (i % 200) + "/s" + (i % 7) + "/file-" + i + ".txt", i, i)); }
const t0 = Date.now();
const bn = fns.buildFileIndex(big, []);
fns.sortFiles(bn["d1/s1"].files, "name", "asc", false);
assert(Date.now() - t0 < 3000, "50 000 files indexed and sorted in " + (Date.now() - t0) + " ms");
assert.strictEqual(bn[""].count, 50000);
console.log("files-browser-ui: ok");
