// The History page: row and batch selection, and the buttons that act on the selection.
document.addEventListener("DOMContentLoaded", () => {
  const selectAll = document.getElementById("selectAll");
  const rowChecks = document.querySelectorAll(".row-check");
  const exportBtn = document.getElementById("exportBtn");
  const deleteBtn = document.getElementById("deleteBtn");
  const countEl = document.getElementById("selectedCount");

  const updateState = () => {
    // An empty History has no table, and none of these controls.
    if (!countEl || !exportBtn || !deleteBtn) return;
    const checked = document.querySelectorAll(".row-check:checked").length;
    countEl.textContent = `${checked} selected`;
    exportBtn.disabled = checked === 0;
    const combinedBtn = document.getElementById("combinedBtn");
    if (combinedBtn) combinedBtn.disabled = checked === 0;
    deleteBtn.disabled = checked === 0;
    // A batch's own checkbox reflects whether ALL of its files are picked,
    // same idea as "Select all" reflecting the whole table.
    document.querySelectorAll(".batch-select-all").forEach((box) => {
      const kids = document.querySelectorAll(`.batch-child-check[data-batch-of="${box.dataset.batchTarget}"]`);
      box.checked = kids.length > 0 && Array.from(kids).every((k) => k.checked);
    });
  };

  if (selectAll) {
    selectAll.addEventListener("change", () => {
      rowChecks.forEach((c) => { c.checked = selectAll.checked; });
      updateState();
    });
  }
  rowChecks.forEach((c) => c.addEventListener("change", updateState));

  // One click selects (or clears) every file inside that batch.
  document.querySelectorAll(".batch-select-all").forEach((box) => {
    box.addEventListener("change", () => {
      document.querySelectorAll(`.batch-child-check[data-batch-of="${box.dataset.batchTarget}"]`)
        .forEach((k) => { k.checked = box.checked; });
      updateState();
    });
  });

  // Toggles a batch's file rows: sibling <tr>s, so their columns share the
  // table's layout with the batch row above.
  document.querySelectorAll(".batch-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      const expanded = btn.getAttribute("aria-expanded") === "true";
      btn.setAttribute("aria-expanded", String(!expanded));
      document.querySelectorAll(`tr.batch-child-row[data-batch-of="${btn.dataset.batchToggle}"]`)
        .forEach((row) => { row.hidden = expanded; });
    });
  });

  updateState();
});
