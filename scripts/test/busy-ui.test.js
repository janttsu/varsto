// SPDX-License-Identifier: AGPL-3.0-only
// A "busy" answer (a sync has the engine) must never render as an empty
// state ("No folders yet"): the page shows a loading placeholder and asks
// again. Plain node, no packages:
//
//     node scripts/test/busy-ui.test.js
"use strict";
const assert = require("assert");
const fs = require("fs");
const path = require("path");

const ui = path.join(__dirname, "..", "..", "crates", "varsto-cli", "ui");
const src = fs.readFileSync(path.join(ui, "app.js"), "utf8");
const html = fs.readFileSync(path.join(ui, "index.html"), "utf8");
const css = fs.readFileSync(path.join(ui, "app.css"), "utf8");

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

function make(lastStatus) {
  const timers = [], asked = [];
  const document = { body: { dataset: {} } };
  const env = {
    lastStatus,
    document,
    setTimeout: (f, ms) => { timers.push([f, ms]); return timers.length; },
    refreshStatus: () => { asked.push(1); return Promise.resolve(); },
  };
  const f = new Function("env",
    "var lastStatus = env.lastStatus, document = env.document, setTimeout = env.setTimeout, refreshStatus = env.refreshStatus;\n" +
    "var statusRetryTimer = null;\n" + take("pageLoading") + take("isBusyError") + take("statusFailed") +
    "\nreturn { statusFailed: statusFailed, pageLoading: pageLoading };");
  return { api: f(env), document, timers, asked };
}

const busy = Object.assign(new Error("Varsto is busy (sync)"), { body: { busy: "sync" } });

// Nothing on the page yet: the placeholder, and a retry.
{
  const t = make(null);
  assert.strictEqual(t.api.statusFailed(busy), true, "a busy answer is handled, not thrown");
  assert.strictEqual(t.document.body.dataset.loading, "1");
  assert.strictEqual(t.timers.length, 1);
  assert.strictEqual(t.api.statusFailed(busy), true);
  assert.strictEqual(t.timers.length, 1, "one retry at a time");
  t.timers[0][0]();
  assert.strictEqual(t.asked.length, 1, "the summary is asked for again");
  t.api.pageLoading(false);
  assert.strictEqual(t.document.body.dataset.loading, "");
}
// Something is already shown: the page stays as it is; other errors are not hidden.
{
  const t = make({ folders: [] });
  assert.strictEqual(t.api.statusFailed(busy), false);
  const u = make(null);
  assert.strictEqual(u.api.statusFailed(new Error("boom")), false);
  assert.strictEqual(u.document.body.dataset.loading, undefined);
}
// The page: a placeholder next to each empty state, and the stylesheet hides the empty states meanwhile.
const holders = (html.match(/class="empty-state busy-placeholder"/g) || []).length;
assert(holders >= 5, "placeholders for Overview, Files, Storages, Policies, Letters");
assert(/body\[data-loading="1"\] \.empty-state:not\(\.busy-placeholder\)\s*\{\s*display:\s*none/.test(css));
assert(/\.busy-placeholder\s*\{\s*display:\s*none/.test(css));
assert(src.includes('"Varsto is busy fetching changes; the list appears in a moment."') || src.includes("Varsto is busy fetching changes; the list appears in a moment."));
console.log("busy-ui: ok");
