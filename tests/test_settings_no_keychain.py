"""Opening Settings must not read the OS keychain.

On macOS each Wyrm update is a newly signed app, and the Keychain asks for the login password the first time the
new build reads an item. Settings used to read every saved AI key, the extra headers and the MCP token just to
show them hidden, so every update made Settings ask for the password. Secrets are now read only when a feature
needs them (Test connection, Copy MCP config, an AI request). A full MainWindow needs its own process."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_opening_and_saving_settings_reads_no_secrets(tmp_path):
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "PYTHONIOENCODING": "utf-8", "HOME": str(tmp_path),
           "WYRM_NO_UPDATE": "1"}
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "--run"],
                       capture_output=True, text=True, timeout=120, env=env)
    assert r.returncode == 0, (r.stdout or "") + "\n" + (r.stderr or "")[-2000:]
    assert "OK" in r.stdout, (r.stdout or "") + "\n" + (r.stderr or "")[-2000:]


def _run():
    from PySide6.QtWidgets import QApplication
    from wyrm import secretstore

    class Counting:
        def __init__(self):
            self.store, self.reads, self.writes = {}, 0, 0

        def get_password(self, svc, user):
            self.reads += 1
            return self.store.get((svc, user))

        def set_password(self, svc, user, pw):
            self.writes += 1
            self.store[(svc, user)] = pw

        def delete_password(self, svc, user):
            self.store.pop((svc, user), None)

    kr = Counting()
    kr.store[("Wyrm", "ai_api_key")] = "sk-saved"
    kr.store[("Wyrm", "mcp_token")] = "tok-saved"
    secretstore._backend_override = kr
    from wyrm.scheme import register_scheme
    register_scheme()
    app = QApplication.instance() or QApplication([])
    assert app is not None
    from wyrm.dialogs import SettingsDialog
    from wyrm.mainwindow.window import MainWindow
    w = MainWindow(private=True)
    w.settings.setValue(secretstore.SAVED_PREFIX + "ai/api_key", True)
    w.settings.setValue("ai/provider", "anthropic")
    base = kr.reads
    d = SettingsDialog(w)
    assert kr.reads == base, f"opening Settings read the keychain {kr.reads - base}x"
    assert d.ai_key.text() == ""
    assert "saved" in d.ai_key.placeholderText()
    d._save()
    assert kr.reads == base, "saving untouched Settings touched the keychain"
    assert kr.writes == 0, "saving untouched Settings touched the keychain"
    assert kr.store[("Wyrm", "ai_api_key")] == "sk-saved"      # untouched key kept
    d2 = SettingsDialog(w)
    d2.ai_key.textEdited.emit("sk-new")                        # typing a new key → written on Save
    d2._save()
    assert kr.store[("Wyrm", "ai_api_key")] == "sk-new"
    assert kr.reads == base
    d3 = SettingsDialog(w)
    d3._mcp_copy("json")                                       # the token is read only when you ask for it
    assert "tok-saved" in QApplication.clipboard().text() or kr.reads == base + 1
    print("OK", flush=True)
    os._exit(0)


if __name__ == "__main__":
    if "--run" in sys.argv:
        try:
            _run()
        except BaseException:   # noqa: BLE001 - report and exit: Qt's threads would otherwise keep us alive
            import traceback
            traceback.print_exc()
            sys.stderr.flush()
            os._exit(1)
