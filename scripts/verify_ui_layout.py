#!/usr/bin/env python3
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "templates" / "index.html"
CSS = ROOT / "static" / "css" / "dashboard.css"
APP_INIT = ROOT / "static" / "js" / "app-init.js"
STATE = ROOT / "static" / "js" / "modules" / "state.js"
UI = ROOT / "static" / "js" / "modules" / "ui.js"


def must_contain(text: str, needle: str, ctx: str):
    if needle not in text:
        raise RuntimeError(f"missing '{needle}' in {ctx}")


def main():
    idx = INDEX.read_text(encoding="utf-8")
    css = CSS.read_text(encoding="utf-8")
    app_init = APP_INIT.read_text(encoding="utf-8")
    state = STATE.read_text(encoding="utf-8")
    ui = UI.read_text(encoding="utf-8")

    # Layout structure in HTML
    must_contain(idx, '<div class="dashboard">', "index.html")
    must_contain(idx, '<div id="map-wrapper">', "index.html")
    must_contain(idx, '<div id="log-panel">', "index.html")
    must_contain(idx, '<div id="log-drawer">', "index.html")
    must_contain(idx, 'id="diagram-subview"', "index.html")

    # Expected desktop grid layout: left column 2 rows + right panel
    must_contain(css, "grid-template-areas", "dashboard.css")
    must_contain(css, '"map panel"', "dashboard.css")
    must_contain(css, '"drawer panel"', "dashboard.css")

    # localStorage-related keys/state persistence remains defined
    for k in [
        "PANEL_PREFS_KEY",
        "UI_PREFS_KEY",
        "THREAT_INTEL_PREFS_KEY",
        "LOG_TAB_PREFS_KEY",
        "VIEW_MODE_PREFS_KEY",
        "DIAGRAM_SUBVIEW_PREFS_KEY",
        "LOG_DRAWER_COLLAPSED_KEY",
    ]:
        must_contain(state, k, "modules/state.js")

    # Toggle/persistence functions still present
    for fn in [
        "setPanelVisible(",
        "restorePanelPrefs(",
        "setLogDrawerCollapsed(",
        "restoreLogDrawerState(",
        "setLogTab(",
        "restoreLogTab(",
        "loadUISettings(",
        "persistUISettings(",
    ]:
        must_contain(ui, fn, "modules/ui.js")

    # Entry-point script ordering includes state/ui/replay/agent/analytics/dashboard/socket
    for module_path in [
        "modules/state.js",
        "modules/ui.js",
        "modules/replay.js",
        "modules/agent.js",
        "modules/analytics.js",
        "dashboard.js",
        "modules/socket.js",
    ]:
        must_contain(app_init, module_path, "app-init.js")

    print("UI layout/state checks passed.")


if __name__ == "__main__":
    main()
