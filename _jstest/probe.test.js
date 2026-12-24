// The browser-side web probes (script.js), loaded unchanged into a page-shaped jsdom window
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { JSDOM } from "jsdom";

// run as a <script> tag would, under its file name, so coverage tools can map it back to the file
const FILE = fileURLToPath(new URL("../script.js", import.meta.url));
const SCRIPT = new vm.Script(readFileSync(FILE, "utf8"), { filename: FILE });

/** One row of the check table as the admin screen prints it */
function row(id, { bad = "error", note = true } = {}) {
    return `<tr class="status_info" data-probe="https://wiki.example.com/${id}" data-probe-bad="${bad}" data-probe-note="Fix ${id}">
<td>${id}${note ? '<div class="note">server could not tell</div>' : ""}</td>
<td class="current"><code>none</code></td><td></td><td><span class="badge">Info</span></td><td></td></tr>`;
}

/**
 * A page with the script run in it
 *
 * @param rows     table rows (HTML)
 * @param answers  URL suffix => a response, or an Error to reject with
 */
function page(rows, answers) {
    const dom = new JSDOM(
        `<!DOCTYPE html><body><div class="plugin_security_check"><table>${rows}</table></div>
<table class="other"><tr data-probe="https://wiki.example.com/outside"><td class="current">x</td></tr></table></body>`,
        { runScripts: "outside-only", url: "https://wiki.example.com/start" }
    );
    const w = dom.window;
    const requests = [];
    w.fetch = (url, options) => {
        requests.push({ url, options });
        for (const [suffix, answer] of Object.entries(answers)) {
            if (url.endsWith(suffix)) {
                return answer instanceof Error ? Promise.reject(answer) : Promise.resolve(answer);
            }
        }
        return Promise.reject(new Error("no answer"));
    };
    w.jQuery = (fn) => fn(); // DOM ready: now
    w.LANG = {
        plugins: {
            security: {
                probe_browser: "browser",
                status_ok: "OK",
                status_warn: "Warning",
                status_error: "Problem",
            },
        },
    };
    // under mutation testing (Stryker), the script looks up the active mutant on its own global, and
    // reads its id from process.env, which a window doesn't have: give the window Node's state
    const stryker = globalThis.__stryker__;
    if (stryker) {
        stryker.activeMutant ??= process.env.__STRYKER_ACTIVE_MUTANT__;
        w.__stryker__ = stryker;
    }
    SCRIPT.runInContext(dom.getInternalVMContext());
    return { w, doc: w.document, requests };
}

const settle = (w) => new Promise((resolve) => w.setTimeout(resolve, 0));
const response = (status, type = "basic") => ({ status, type });

test("asks for each probe URL with HEAD, same origin, no redirects, no cache", () => {
    const { requests } = page(row("a") + row("b"), { a: response(403), b: response(403) });
    assert.deepEqual(
        requests.map((r) => r.url),
        ["https://wiki.example.com/a", "https://wiki.example.com/b"],
        "only rows of the check table"
    );
    assert.deepEqual(
        { ...requests[0].options },
        {
            method: "HEAD",
            credentials: "same-origin",
            redirect: "manual",
            cache: "no-store",
        }
    );
});

test("a refused file is fine: row, status, badge say so and the server's note goes", async () => {
    const { w, doc } = page(row("a"), { a: response(403) });
    await settle(w);
    const tr = doc.querySelector("tr[data-probe]");
    assert.equal(tr.className, "status_ok");
    assert.equal(tr.querySelector("td.current code").textContent, "403");
    assert.equal(tr.querySelector("td.current .probe").textContent, "(browser)");
    assert.equal(tr.querySelector(".badge").textContent, "OK");
    assert.equal(tr.querySelector(".note"), null);
});

test("a served file is bad, with the explanation", async () => {
    const { w, doc } = page(row("a"), { a: response(200) });
    await settle(w);
    const tr = doc.querySelector("tr[data-probe]");
    assert.equal(tr.className, "status_error");
    assert.equal(tr.querySelector("td.current code").textContent, "200");
    assert.equal(tr.querySelector(".badge").textContent, "Problem");
    const notes = tr.querySelectorAll(".note");
    assert.equal(notes.length, 1, "the existing note is reused, not doubled");
    assert.equal(notes[0].textContent, "Fix a");
});

test("a served file on a row that only warns, and a note added where there was none", async () => {
    const { w, doc } = page(row("a", { bad: "warn", note: false }), { a: response(200) });
    await settle(w);
    const tr = doc.querySelector("tr[data-probe]");
    assert.equal(tr.className, "status_warn");
    assert.equal(tr.querySelector(".badge").textContent, "Warning");
    assert.equal(tr.cells[0].querySelector(".note").textContent, "Fix a");
});

test("a redirect (something stands in the way) counts as not served", async () => {
    const { w, doc } = page(row("a"), { a: response(0, "opaqueredirect") });
    await settle(w);
    const tr = doc.querySelector("tr[data-probe]");
    assert.equal(tr.className, "status_ok");
    assert.equal(tr.querySelector("td.current code").textContent, "redirect");
});

test("a failed request leaves the server's answer alone", async () => {
    const { w, doc } = page(row("a"), { a: new Error("offline") });
    await settle(w);
    const tr = doc.querySelector("tr[data-probe]");
    assert.equal(tr.className, "status_info");
    assert.equal(tr.querySelector("td.current code").textContent, "none");
    assert.equal(tr.querySelector(".note").textContent, "server could not tell");
});

test("rows are independent", async () => {
    const { w, doc } = page(row("a") + row("b"), { a: response(200), b: response(404) });
    await settle(w);
    const [a, b] = doc.querySelectorAll("tr[data-probe]");
    assert.equal(a.className, "status_error");
    assert.equal(b.className, "status_ok");
    assert.equal(b.querySelector("td.current code").textContent, "404");
});
