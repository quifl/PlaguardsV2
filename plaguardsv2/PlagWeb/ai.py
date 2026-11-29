"""The dashboard's side of the AI assistant (AI-6): the settings page, and the questions asked on a result page.

Nothing here is asked until a button is pressed, and a model on the internet is not asked until what would be sent, and
where, has been shown and confirmed. The model's answer is stored as a note, shown as plain text and labelled as not
verified; it is never part of the findings, the score or the exports. Every route that changes something is a POST and so
goes through the dashboard's CSRF and origin checks.
"""
from __future__ import annotations

import re
import time

from flask import flash, jsonify, redirect, render_template, request, url_for

from ..GuardModules import PlagAi, PlagAiClient, PlagAiNotes, PlagAiProfiles

MAX_FIELD = 4_000
_HEADER_LINE_RE = re.compile(r"^\s*([A-Za-z0-9-]{1,60})\s*:\s*(.*?)\s*$")


def _profile_summary(conn, profile: PlagAiProfiles.Profile) -> dict:
    source = PlagAiProfiles.key_source(conn, profile)
    return {"id": profile.id, "label": profile.label, "kind": profile.kind, "model": profile.model, "share": profile.share,
            "destination": PlagAiProfiles.destination(profile), "local": PlagAiProfiles.is_local(profile.base_url),
            "key_source": source, "key_hint": PlagAiProfiles.mask(PlagAiProfiles.api_key(conn, profile)) if source else "",
            "base_url": profile.base_url, "preset": profile.preset}


def panel(conn, analysis_id: int) -> dict:
    """What the result page needs to show the assistant: the profiles that can be asked, and the notes so far."""
    profiles = PlagAiProfiles.load(conn)
    default = PlagAiProfiles.default_id(conn)
    return {"profiles": [_profile_summary(conn, p) for p in profiles], "default": default,
            "notes": notes_for_page(conn, analysis_id)}


def _headers_from(text: str) -> dict:
    found = {}
    for line in (text or "").splitlines()[:12]:
        match = _HEADER_LINE_RE.match(line)
        if match:
            found[match.group(1)] = match.group(2)[:400]
    return found


def _profile_from_form(conn, existing: PlagAiProfiles.Profile | None) -> PlagAiProfiles.Profile:
    form = request.form
    base = existing.public() if existing else {}
    taken = {p.id for p in PlagAiProfiles.load(conn)}
    label = (form.get("label") or base.get("label") or "").strip()[:80]
    data = {**base, "label": label, "kind": form.get("kind", base.get("kind", "openai")),
            "base_url": form.get("base_url", base.get("base_url", "")), "model": form.get("model", base.get("model", "")),
            "preset": form.get("preset", base.get("preset", "")), "key_env": form.get("key_env", base.get("key_env", "")),
            "auth_header": form.get("auth_header", base.get("auth_header", "")), "share": form.get("share", base.get("share", "redacted")),
            "context_chars": form.get("context_chars", base.get("context_chars", 48_000)),
            "max_tokens": form.get("max_tokens", base.get("max_tokens", 1_200)),
            "temperature": form.get("temperature", base.get("temperature", 0.2)),
            "timeout": form.get("timeout", base.get("timeout", 120)),
            "headers": _headers_from(form.get("headers", "")) if "headers" in form else base.get("headers", {}),
            "instruction": (form.get("instruction", base.get("instruction", "")) or "")[:2_000],
            "id": existing.id if existing else PlagAiProfiles.slug(form.get("preset") or label, taken)}
    return PlagAiProfiles.from_dict({k: (str(v)[:MAX_FIELD] if isinstance(v, str) else v) for k, v in data.items()})


def register(app, get_db) -> None:
    @app.route("/settings/ai")
    def ai_settings():
        conn = get_db()
        profiles = PlagAiProfiles.load(conn)
        edit_id = request.args.get("edit", "")
        preset_id = request.args.get("preset", "")
        form_profile, creating = None, False
        if edit_id:
            form_profile = next((p for p in profiles if p.id == edit_id), None)
        elif preset_id in PlagAiProfiles.PRESET_BY_ID:
            form_profile, creating = PlagAiProfiles.from_preset(preset_id, {p.id for p in profiles}), True
        return render_template(
            "ai_settings.html", profiles=[_profile_summary(conn, p) for p in profiles], default=PlagAiProfiles.default_id(conn),
            categories=PlagAiProfiles.CATEGORIES, presets=PlagAiProfiles.PRESETS, shares=PlagAiProfiles.SHARES,
            kinds=PlagAiProfiles.KINDS, form=form_profile, creating=creating,
            preset=PlagAiProfiles.PRESET_BY_ID.get(form_profile.preset) if form_profile else None,
            key_source=PlagAiProfiles.key_source(conn, form_profile) if form_profile and not creating else None,
            headers_text="\n".join(f"{k}: {v}" for k, v in (form_profile.headers.items() if form_profile else ())))

    @app.route("/settings/ai/profile", methods=["POST"])
    def ai_save_profile():
        conn = get_db()
        existing = PlagAiProfiles.get(conn, request.form.get("id", "")) if request.form.get("id") else None
        profile = _profile_from_form(conn, existing)
        found = PlagAiProfiles.upsert(conn, profile)
        if found:
            for problem in found:
                flash(problem, "error")
            return redirect(url_for("ai_settings", edit=profile.id) if existing else url_for("ai_settings", preset=profile.preset or "custom-openai"))
        key = request.form.get("api_key", "").strip()
        if request.form.get("clear_key") == "1":
            PlagAiProfiles.set_api_key(conn, profile.id, "")
        elif key:
            PlagAiProfiles.set_api_key(conn, profile.id, key)
        flash(f"Saved the profile {profile.label}.", "success")
        return redirect(url_for("ai_settings"))

    @app.route("/settings/ai/profile/<profile_id>/delete", methods=["POST"])
    def ai_delete_profile(profile_id):
        if PlagAiProfiles.remove(get_db(), profile_id):
            flash("The profile and its saved key were removed.", "success")
        return redirect(url_for("ai_settings"))

    @app.route("/settings/ai/default", methods=["POST"])
    def ai_default_profile():
        conn = get_db()
        profile_id = request.form.get("id", "")
        if PlagAiProfiles.get(conn, profile_id):
            PlagAiProfiles.set_default(conn, profile_id)
            flash("That profile is now the one used first.", "success")
        return redirect(url_for("ai_settings"))

    @app.route("/settings/ai/profile/<profile_id>/test", methods=["POST"])
    def ai_test_profile(profile_id):
        """The smallest question there is, to see that the address, the key and the model work together. No analysis text
        is anywhere near it."""
        conn = get_db()
        profile = PlagAiProfiles.get(conn, profile_id)
        if profile is None:
            return jsonify({"ok": False, "message": "No such profile."}), 404
        try:
            reply = PlagAiClient.ping(profile, PlagAiProfiles.api_key(conn, profile))
        except PlagAiClient.AiError as exc:
            return jsonify({"ok": False, "kind": exc.kind, "message": exc.message})
        return jsonify({"ok": True, "message": f"{reply.model or profile.model} answered in {reply.seconds:g} s: "
                                               f"{' '.join(reply.text.split())[:80]}"})

    @app.route("/settings/ai/profile/<profile_id>/models", methods=["POST"])
    def ai_list_models(profile_id):
        conn = get_db()
        profile = PlagAiProfiles.get(conn, profile_id)
        if profile is None:
            return jsonify({"ok": False, "message": "No such profile."}), 404
        try:
            names = PlagAiClient.list_models(profile, PlagAiProfiles.api_key(conn, profile))
        except PlagAiClient.AiError as exc:
            return jsonify({"ok": False, "kind": exc.kind, "message": exc.message})
        return jsonify({"ok": True, "models": names[:200], "message": f"{len(names)} model(s) offered."})

    def _known_analysis(conn, analysis_id: int) -> bool:
        return conn.execute("SELECT 1 FROM analyses WHERE id = ?", (analysis_id,)).fetchone() is not None

    @app.route("/analysis/<int:analysis_id>/ai/preview", methods=["POST"])
    def ai_preview(analysis_id):
        """What would be sent, and where, without sending anything."""
        conn = get_db()
        if not _known_analysis(conn, analysis_id):
            return jsonify({"ok": False, "message": "No such analysis."}), 404
        try:
            profile, _key, prompt = PlagAi.prepare(conn, analysis_id, request.form.get("profile"), request.form.get("mode", "explain"),
                                                   request.form.get("question", ""), confirmed=True)
        except PlagAi.RequestError as exc:
            return jsonify({"ok": False, "message": exc.message}), 400
        return jsonify({"ok": True, "destination": prompt.destination, "local": prompt.local, "share": prompt.share,
                        "share_text": PlagAiProfiles.SHARES[prompt.share], "sent_chars": prompt.sent_chars,
                        "truncated": prompt.truncated, "parts": prompt.parts, "model": profile.model, "text": prompt.text})

    @app.route("/analysis/<int:analysis_id>/ai", methods=["POST"])
    def ai_ask(analysis_id):
        conn = get_db()
        if not _known_analysis(conn, analysis_id):
            return jsonify({"ok": False, "message": "No such analysis."}), 404
        if PlagAiNotes.running(conn, analysis_id) >= 2:
            return jsonify({"ok": False, "message": "Two questions are still being answered. Wait for one to finish."}), 429
        try:
            note_id = PlagAi.start(conn, app.config["DB_PATH"], analysis_id, request.form.get("profile"), request.form.get("mode", "explain"),
                                   request.form.get("question", ""), confirmed=request.form.get("confirm") == "1")
        except PlagAi.RequestError as exc:
            return jsonify({"ok": False, "message": exc.message, "needs_confirmation": exc.needs_confirmation}), 409 if exc.needs_confirmation else 400
        return jsonify({"ok": True, "note_id": note_id}), 202

    @app.route("/analysis/<int:analysis_id>/ai/<int:note_id>")
    def ai_note(analysis_id, note_id):
        note = PlagAiNotes.get(get_db(), analysis_id, note_id)
        if note is None:
            return jsonify({"ok": False, "message": "No such note."}), 404
        return jsonify({"ok": True, "note": _public_note(note)})

    @app.route("/analysis/<int:analysis_id>/ai/<int:note_id>/delete", methods=["POST"])
    def ai_delete_note(analysis_id, note_id):
        return jsonify({"ok": PlagAiNotes.delete(get_db(), analysis_id, note_id)})


def _public_note(note: dict) -> dict:
    """A note as the page shows it: the text of the answer is plain text, never markup."""
    return {"id": note["id"], "status": note["status"], "mode": note["mode"], "question": note["question"], "answer": note["answer"],
            "error": note["error"], "error_kind": note["error_kind"], "profile": note["profile_label"], "model": note["model"],
            "destination": note["destination"], "share": note["share"], "sent_chars": note["sent_chars"],
            "seconds": note["seconds"], "when": time.strftime("%Y-%m-%d %H:%M", time.localtime(note["created_at"]))}


def notes_for_page(conn, analysis_id: int) -> list[dict]:
    return [_public_note(n) for n in PlagAiNotes.for_analysis(conn, analysis_id)]
