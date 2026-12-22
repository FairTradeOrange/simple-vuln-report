const navigation = document.querySelectorAll("[data-nav]");

function updateNav() {
  const pane = document.getElementById(location.hash.slice(1))?.closest(".pane") || document.getElementById("overview");
  const section = pane.dataset.pane;
  setupTableExports(pane);
  for (const link of navigation) {
    if (link.hash === "#" + section) {
      link.setAttribute("aria-current", "page");
    } else {
      link.removeAttribute("aria-current");
    }
  }
}

updateNav();
window.addEventListener("hashchange", updateNav);

for (const list of document.querySelectorAll("[data-list]")) {
  const form = list.querySelector("[data-filter]");
  if (!form) continue;

  const search = form.querySelector("[data-search]");
  const selects = Array.from(form.querySelectorAll("[data-select]"));
  const result = form.querySelector("[data-result]");
  const empty = list.querySelector("[data-empty]");
  const rows = Array.from(list.querySelectorAll("[data-row]"), (element) => ({
    element,
    text: (element.textContent + " " + element.dataset.extraSearch)
      .replace(/\s+/g, " ").toLowerCase(),
    levels: element.dataset.levels.split(" "),
  }));

  function applyFilters() {
    const terms = search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const row of rows) {
      const match = terms.every((term) => row.text.includes(term))
        && selects.every(select => !select.value || row.levels.includes(select.value));
      row.element.hidden = !match;
      shown += Number(match);
    }
    empty.hidden = shown > 0;
    for (const controls of list.querySelectorAll(".csv-controls")) {
      updateExportControls(controls, shown > 0);
    }
    result.value = shown + " of " + rows.length + " shown";
  }

  form.addEventListener("input", applyFilters);
  form.addEventListener("change", applyFilters);
  form.addEventListener("submit", (event) => event.preventDefault());
  form.addEventListener("reset", () => requestAnimationFrame(applyFilters));
  form.hidden = false;
  applyFilters();
}
