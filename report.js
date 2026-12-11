const panes = Array.from(document.querySelectorAll("[data-pane]"));
const navigation = document.querySelectorAll("[data-nav]");

function showPane(focusHeading) {
  const target = document.getElementById(location.hash.slice(1));
  const active = panes.includes(target) ? target : panes[0];

  for (const pane of panes) {
    pane.hidden = pane !== active;
  }
  for (const link of navigation) {
    if (link.hash === "#" + active.dataset.pane) {
      link.setAttribute("aria-current", "page");
    } else {
      link.removeAttribute("aria-current");
    }
  }
  if (focusHeading) {
    active.querySelector("h1").focus({preventScroll: true});
    window.scrollTo(0, 0);
  }
}

for (const list of document.querySelectorAll("[data-list]")) {
  const form = list.querySelector("[data-filter]");
  if (!form) continue;

  const search = form.querySelector("[data-search]");
  const select = form.querySelector("[data-select]");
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
        && (!select.value || row.levels.includes(select.value));
      row.element.hidden = !match;
      shown += Number(match);
    }
    empty.hidden = shown > 0;
    result.value = shown + " of " + rows.length + " shown";
  }

  form.addEventListener("input", applyFilters);
  form.addEventListener("change", applyFilters);
  form.addEventListener("submit", (event) => event.preventDefault());
  form.addEventListener("reset", () => requestAnimationFrame(applyFilters));
  form.hidden = false;
  applyFilters();
}

showPane(false);
window.addEventListener("hashchange", () => showPane(true));
