/* Interactive tabs, copy buttons, and tool filter for Roshi's Google Chat MCP docs */
document.addEventListener("DOMContentLoaded", () => {
  const filterInput = document.getElementById("tool-filter");
  if (filterInput) {
    const rows = Array.from(document.querySelectorAll("[data-tool-row]"));
    filterInput.addEventListener("input", () => {
      const q = filterInput.value.trim().toLowerCase();
      rows.forEach((row) => {
        row.hidden = q.length > 0 && !row.textContent.toLowerCase().includes(q);
      });
    });
  }

  const tabButtons = Array.from(document.querySelectorAll("[data-install-tab]"));
  const tabPanels = Array.from(document.querySelectorAll("[data-install-panel]"));
  if (tabButtons.length && tabPanels.length) {
    tabButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-install-tab");
        tabButtons.forEach((b) => b.setAttribute("aria-selected", b === btn ? "true" : "false"));
        tabPanels.forEach((panel) => {
          panel.hidden = panel.getAttribute("data-install-panel") !== target;
        });
      });
    });
  }

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const sel = btn.getAttribute("data-copy-target");
      const target = sel ? document.querySelector(sel) : null;
      if (!target) return;
      const text = target.textContent.trim();
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = orig; }, 1400);
      } catch (_) {}
    });
  });
});
