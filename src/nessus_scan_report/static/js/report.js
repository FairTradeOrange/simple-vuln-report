const navigation = document.querySelectorAll("[data-nav]");

function updateNav() {
  const pane = document.getElementById(location.hash.slice(1))?.closest(".pane") || document.getElementById("overview");
  const section = pane.dataset.pane;
  setupTables(pane);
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
