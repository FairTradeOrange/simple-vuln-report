const navigation = document.querySelectorAll("[data-nav]");

function updateNav() {
  const pane = document.getElementById(location.hash.slice(1))?.closest(".pane") || document.getElementById("overview");
  const section = pane.dataset.pane;
  setupTableExports(pane);
  // Build the search index only when a potentially large evidence table is visited.
  for (const form of pane.querySelectorAll("[data-filter][hidden]")) setupFilters(form);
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

for (const toggle of document.querySelectorAll(".tech-toggle")) {
  toggle.addEventListener("click", () => {
    toggle.setAttribute("aria-expanded", toggle.getAttribute("aria-expanded") !== "true");
  });
}

function setupFilters(form) {
  const list = form.closest("[data-list]");
  const search = form.querySelector("[data-search]");
  const selects = Array.from(form.querySelectorAll("[data-select]"));
  const result = form.querySelector("[data-result]");
  const empty = list.querySelector("[data-empty]");
  const rows = Array.from(list.querySelectorAll("[data-row]"), (element) => ({
    element,
    text: (element.textContent + " " + (element.dataset.extraSearch || ""))
      .replace(/\s+/g, " ").toLowerCase(),
    levels: (element.dataset.levels || "").split(" "),
  }));

  function applyFilters() {
    const terms = search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    // Filtering always reveals matching products, including those in folded groups.
    if (list.id === "technologies") {
      list.classList.toggle("grouped", !terms.length && !selects.some(select => select.value));
    }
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
    result.value = shown + " of " + rows.length + (list.id === "technologies" ? " products" : " shown");
  }

  form.addEventListener("input", applyFilters);
  form.addEventListener("change", applyFilters);
  form.addEventListener("submit", (event) => event.preventDefault());
  form.addEventListener("reset", () => requestAnimationFrame(applyFilters));
  form.hidden = false;
  applyFilters();
}
