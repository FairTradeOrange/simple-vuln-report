// Read the current DOM order at click time. Include only data columns, never link targets.
function csvField(cell) {
  // Separate stacked labels (e.g. asset and IP, CVSS and VPR) without layout-dependent innerText.
  let value = cell.children.length
    ? Array.from(cell.children, child => child.textContent.trim()).filter(Boolean).join(" | ")
    : cell.textContent.trim();

  // CSV quoting alone does not stop spreadsheets from evaluating formula-like text.
  if (/^[\s\p{Cf}\p{Cc}]*[=+@\-＝＋＠－]/u.test(value)) value = "'" + value;
  return '"' + value.replaceAll('"', '""') + '"';
}

function visibleCSV(table, delimiter) {
  const header = table.tHead.rows[0];
  const columns = Array.from(header.cells).filter(cell => !cell.hasAttribute("data-csv-skip"));
  const formatRow = row => columns.map(column => csvField(row.cells[column.cellIndex])).join(delimiter);
  const lines = [formatRow(header)];
  // Folded technology groups still export every matching product across all bodies.
  for (const row of table.querySelectorAll("tbody > tr")) {
    if (!row.hidden && row.querySelector("th")) lines.push(formatRow(row));
  }
  return { text: lines.join("\r\n") + "\r\n", count: lines.length - 1 };
}

function downloadCSV(text, name) {
  // The byte order mark helps spreadsheet applications recognize UTF-8.
  const blob = new Blob(["\uFEFF", text], { type: "text/csv;charset=utf-8" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

const csvDialog = document.getElementById("csv-dialog");
const csvPreview = csvDialog.querySelector("textarea");
csvDialog.querySelector("button").addEventListener("click", () => csvDialog.close());
csvDialog.addEventListener("close", () => { csvPreview.value = ""; });

function updateExportControls(controls, hasRows) {
  controls.querySelector(".csv-status").textContent = "";
  for (const button of controls.querySelectorAll("button")) button.disabled = !hasRows;
}

// Install controls only for panes the reader visits, even in reports with thousands of hosts.
function setupTableExports(pane) {
  if (csvDialog.open) csvDialog.close();
  for (const table of pane.querySelectorAll(".table-wrap table")) {
    if (table.hasAttribute("data-export-ready") || !table.querySelector("tbody th")) continue;
    table.setAttribute("data-export-ready", "");
    const controls = document.getElementById("csv-controls").content.firstElementChild.cloneNode(true);
    table.closest(".table-wrap").before(controls);
    updateExportControls(controls, Boolean(table.querySelector("tbody tr:not([hidden]) th")));
    const status = controls.querySelector(".csv-status");
    const delimiter = controls.querySelector("select");
    delimiter.addEventListener("change", () => { status.textContent = ""; });

    controls.addEventListener("click", async event => {
      const button = event.target.closest("button");
      if (!button) return;
      const { text, count } = visibleCSV(table, delimiter.value);
      if (!count) return;
      const rows = count === 1 ? "1 row" : count + " rows";
      if (button.hasAttribute("data-download")) {
        downloadCSV(text, "nessus-" + pane.id + ".csv");
        status.textContent = "Download started · " + rows;
        return;
      }
      try {
        await navigator.clipboard.writeText(text);
        status.textContent = "Copied " + rows;
      } catch {
        if (!controls.getClientRects().length) return;
        csvPreview.value = text;
        csvDialog.showModal();
        csvPreview.focus();
        csvPreview.select();
      }
    });
  }
}
