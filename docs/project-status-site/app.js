(() => {
  "use strict";

  const root = document.documentElement;
  const themeButtons = [...document.querySelectorAll("[data-theme-choice]")];
  const themeKey = "pqcscan-project-atlas-theme-v1";
  const preferred = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  let saved = null;
  try { saved = window.localStorage.getItem(themeKey); } catch (_) { /* local storage can be disabled */ }

  function setTheme(choice, persist) {
    const theme = choice === "dark" ? "dark" : "light";
    root.dataset.theme = theme;
    themeButtons.forEach(button => button.setAttribute("aria-pressed", String(button.dataset.themeChoice === theme)));
    if (persist) {
      try { window.localStorage.setItem(themeKey, theme); } catch (_) { /* still usable without persistence */ }
    }
  }
  setTheme(saved === "dark" || saved === "light" ? saved : preferred, false);
  themeButtons.forEach(button => button.addEventListener("click", () => setTheme(button.dataset.themeChoice, true)));

  const navLinks = [...document.querySelectorAll("[data-nav]")];
  const sections = [...document.querySelectorAll("main > section[id]")];
  function markSection(id) {
    navLinks.forEach(link => {
      const active = link.dataset.nav === id;
      link.classList.toggle("active", active);
      if (active) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    });
  }
  markSection(location.hash ? location.hash.slice(1) : "overview");
  window.addEventListener("hashchange", () => markSection(location.hash.slice(1) || "overview"));
  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver(entries => {
      const visible = entries.filter(entry => entry.isIntersecting).sort((a, b) => b.intersectionRatio - a.intersectionRatio);
      if (visible.length) markSection(visible[0].target.id);
    }, { rootMargin: "-24% 0px -60% 0px", threshold: [0, 0.15, 0.4] });
    sections.forEach(section => observer.observe(section));
  }

  const search = document.getElementById("risk-search");
  const filterButtons = [...document.querySelectorAll("[data-risk-filter]")];
  const cards = [...document.querySelectorAll(".risk-card")];
  const result = document.getElementById("risk-result");
  const empty = document.getElementById("risk-empty");
  let category = "all";

  function updateRisks() {
    const query = search.value.trim().toLocaleLowerCase();
    let shown = 0;
    cards.forEach(card => {
      const tags = (card.dataset.risk || "").split(/\s+/);
      const corpus = `${card.dataset.search || ""} ${card.textContent}`.toLocaleLowerCase();
      const match = (category === "all" || tags.includes(category)) && (!query || corpus.includes(query));
      card.hidden = !match;
      if (match) shown++;
    });
    result.textContent = `Showing ${shown} of ${cards.length} concerns`;
    empty.hidden = shown !== 0;
  }
  filterButtons.forEach(button => button.addEventListener("click", () => {
    category = button.dataset.riskFilter;
    filterButtons.forEach(candidate => candidate.setAttribute("aria-pressed", String(candidate === button)));
    updateRisks();
  }));
  search.addEventListener("input", updateRisks);
  search.addEventListener("keydown", event => {
    if (event.key === "Escape" && search.value) { search.value = ""; updateRisks(); }
  });
  updateRisks();
})();
