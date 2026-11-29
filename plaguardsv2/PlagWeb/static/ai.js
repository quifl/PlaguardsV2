// The AI assistant's two screens: the profile list in Settings (test a profile, list its models) and the panel on a result
// page (preview what would be sent, confirm, ask, wait for the answer). Everything the model says is written with
// textContent, never as markup.
(function () {
  "use strict";

  const csrf = () => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.content : "";
  };

  const post = (url, fields) => {
    const body = new URLSearchParams(fields || {});
    return fetch(url, {
      method: "POST",
      headers: { "X-CSRF-Token": csrf(), "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString(),
      credentials: "same-origin",
    }).then((response) => response.json().then((data) => ({ status: response.status, data })));
  };

  const get = (url) =>
    fetch(url, { credentials: "same-origin" }).then((response) => response.json().then((data) => ({ status: response.status, data })));

  // ---- Settings: Test and Models ------------------------------------------------------------------------
  const showResult = (id, text, ok) => {
    const target = document.querySelector('[data-ai-result="' + id + '"]');
    if (!target) return;
    target.textContent = text;
    target.classList.toggle("ai-bad", ok === false);
  };

  document.querySelectorAll("[data-ai-test]").forEach((button) => {
    button.addEventListener("click", () => {
      const id = button.dataset.aiTest;
      showResult(id, "Asking the model one question…", true);
      button.disabled = true;
      post(button.dataset.url)
        .then(({ data }) => showResult(id, data.message || "No answer.", data.ok))
        .catch(() => showResult(id, "The dashboard could not be reached.", false))
        .finally(() => { button.disabled = false; });
    });
  });

  document.querySelectorAll("[data-ai-models]").forEach((button) => {
    button.addEventListener("click", () => {
      const id = button.dataset.aiModels;
      showResult(id, "Asking for the model list…", true);
      button.disabled = true;
      post(button.dataset.url)
        .then(({ data }) => {
          if (!data.ok) return showResult(id, data.message || "No list.", false);
          const shown = (data.models || []).slice(0, 12).join(", ");
          return showResult(id, data.message + (shown ? " " + shown + ((data.models || []).length > 12 ? ", …" : "") : ""), true);
        })
        .catch(() => showResult(id, "The dashboard could not be reached.", false))
        .finally(() => { button.disabled = false; });
    });
  });

  // ---- Result page: the panel ------------------------------------------------------------------------------
  const panel = document.getElementById("aiPanel");
  if (!panel) return;
  const analysisId = panel.dataset.analysisId;
  const base = "/analysis/" + analysisId + "/ai";
  const profileSelect = document.getElementById("aiProfile");
  const question = document.getElementById("aiQuestion");
  const status = document.getElementById("aiStatus");
  const notes = document.getElementById("aiNotes");
  const preview = document.getElementById("aiPreview");
  const previewText = document.getElementById("aiPreviewText");
  const previewWhere = document.getElementById("aiPreviewWhere");
  const previewParts = document.getElementById("aiPreviewParts");
  let pending = null;

  const say = (text, bad) => {
    if (!status) return;
    status.textContent = text || "";
    status.classList.toggle("ai-bad", Boolean(bad));
  };

  const element = (tag, className, text) => {
    const made = document.createElement(tag);
    if (className) made.className = className;
    if (text !== undefined) made.textContent = text;
    return made;
  };

  const drawNote = (note, target) => {
    const holder = target || element("article", "ai-note");
    holder.dataset.noteId = note.id;
    holder.replaceChildren();
    const kind = note.mode === "ask" ? "Question" : note.mode === "review" ? "Review of the findings" : "Explanation";
    const meta = element("div", "ai-meta muted", kind + " · " + note.profile + (note.model ? " (" + note.model + ")" : "") +
      " · " + note.when + " · " + note.sent_chars.toLocaleString() + " characters sent to " + note.destination +
      (note.seconds ? " · " + note.seconds + " s" : ""));
    holder.appendChild(meta);
    if (note.question) holder.appendChild(element("p", "ai-question", note.question));
    if (note.status === "running") {
      holder.appendChild(element("p", "muted", "Waiting for the model…"));
    } else if (note.status === "error") {
      holder.appendChild(element("p", "ai-bad", note.error || "The request failed."));
    } else {
      holder.appendChild(element("pre", "ai-answer", note.answer));
    }
    const remove = element("button", "tbtn", "Remove");
    remove.type = "button";
    remove.addEventListener("click", () => {
      post(base + "/" + note.id + "/delete").then(() => holder.remove());
    });
    holder.appendChild(remove);
    return holder;
  };

  const poll = (noteId, holder, started) => {
    get(base + "/" + noteId).then(({ data }) => {
      if (!data.ok) return say(data.message || "The note is gone.", true);
      drawNote(data.note, holder);
      if (data.note.status === "running" && Date.now() - started < 20 * 60 * 1000) {
        setTimeout(() => poll(noteId, holder, started), 2000);
      } else {
        say("", false);
      }
      return null;
    }).catch(() => say("The dashboard could not be reached.", true));
  };

  const start = (fields) => {
    say("Sending…", false);
    post(base, fields).then(({ data }) => {
      if (!data.ok) return say(data.message || "The question was not accepted.", true);
      say("", false);
      const holder = element("article", "ai-note");
      notes.appendChild(holder);
      drawNote({ id: data.note_id, status: "running", mode: fields.mode, question: fields.question || "", profile: "", model: "",
        when: "", sent_chars: 0, destination: "", seconds: 0 }, holder);
      poll(data.note_id, holder, Date.now());
      return null;
    }).catch(() => say("The dashboard could not be reached.", true));
  };

  const hidePreview = () => { pending = null; if (preview) preview.hidden = true; };

  const ask = (mode) => {
    const fields = { profile: profileSelect ? profileSelect.value : "", mode, question: question ? question.value : "" };
    if (mode === "ask" && !fields.question.trim()) return say("Type a question first.", true);
    say("Working out what would be sent…", false);
    post(base + "/preview", fields).then(({ data }) => {
      if (!data.ok) return say(data.message || "Nothing to send.", true);
      if (data.local) { say("", false); return start(fields); }
      pending = fields;
      previewWhere.textContent = data.sent_chars.toLocaleString() + " characters of this analysis, to " + data.destination +
        ", model " + (data.model || "unnamed") + ". " + data.share_text + (data.truncated ? " The script is cut to fit." : "");
      previewParts.textContent = (data.parts || []).map((part) => part.name + " (" + part.chars.toLocaleString() + ")").join(", ");
      previewText.textContent = data.text;
      preview.hidden = false;
      say("", false);
      return null;
    }).catch(() => say("The dashboard could not be reached.", true));
  };

  panel.querySelectorAll("[data-ai-mode]").forEach((button) => button.addEventListener("click", () => ask(button.dataset.aiMode)));
  const send = document.getElementById("aiSend");
  if (send) send.addEventListener("click", () => { if (pending) { const fields = Object.assign({ confirm: "1" }, pending); hidePreview(); start(fields); } });
  const cancel = document.getElementById("aiCancel");
  if (cancel) cancel.addEventListener("click", hidePreview);

  // The notes already kept for this analysis arrive as data and are drawn here, so there is one way to draw a note.
  let kept = [];
  try { kept = JSON.parse(notes.dataset.notes || "[]"); } catch (error) { kept = []; }
  kept.forEach((note) => {
    const holder = drawNote(note);
    notes.appendChild(holder);
    if (note.status === "running") poll(note.id, holder, Date.now());
  });
})();
