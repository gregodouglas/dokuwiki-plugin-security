/**
 * Security check: repeat the "reachable over the web" probes from the browser
 *
 * The server often can't tell (a front door such as Cloudflare Access redirects its own
 * request); the browser goes through it like any visitor. HEAD only: nothing is downloaded.
 */
jQuery(function () {
    const rows = document.querySelectorAll(".plugin_security_check tr[data-probe]");
    rows.forEach(function (row) {
        const url = row.dataset.probe;
        fetch(url, {
            method: "HEAD",
            credentials: "same-origin",
            redirect: "manual",
            cache: "no-store",
        })
            .then(function (response) {
                // an opaque redirect (status 0) means something stood in the way: not served
                const status =
                    response.type === "opaqueredirect" ? "redirect" : String(response.status);
                const served = response.status === 200;
                const state = served ? row.dataset.probeBad : "ok";
                row.className = "status_" + state;
                const cell = row.querySelector("td.current");
                if (cell) cell.innerHTML = '<code></code> <span class="probe"></span>';
                cell.querySelector("code").textContent = status;
                cell.querySelector(".probe").textContent =
                    "(" + LANG.plugins.security.probe_browser + ")";
                const badge = row.querySelector(".badge");
                if (badge) badge.textContent = LANG.plugins.security["status_" + state];
                // the server's "couldn't tell" note no longer applies: explain the real answer
                let note = row.querySelector(".note");
                if (!served) {
                    if (note) note.remove();
                } else {
                    if (!note) {
                        note = document.createElement("div");
                        note.className = "note";
                        row.cells[0].appendChild(note);
                    }
                    note.textContent = row.dataset.probeNote;
                }
            })
            .catch(function () {
                /* leave the server's answer */
            });
    });
});
