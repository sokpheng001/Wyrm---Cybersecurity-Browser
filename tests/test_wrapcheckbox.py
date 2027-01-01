#------------------------------------------------------------------------------
# Wyrm — tests/test_wrapcheckbox.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""WrapCheckBox must wrap a long caption instead of forcing its container wide — the fix for the Settings dialog
where long checkboxes pushed the controls on the right off the edge. A full MainWindow isn't needed; just a
QApplication. Run in its own process because Qt keeps threads alive."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _run():
    from PySide6.QtWidgets import QApplication, QCheckBox
    from wyrm.widgets import WrapCheckBox

    app = QApplication.instance() or QApplication([])
    assert app is not None

    long_text = ("Don't verify upstream TLS certificates when using an intercepting proxy "
                 "(dangerous — only for an authorized test you control end to end)")
    cb = WrapCheckBox(long_text)

    # it IS a real checkbox: isinstance, checked state and the caption all work
    assert isinstance(cb, QCheckBox), "must remain a QCheckBox (isinstance powers the Settings search filter)"
    assert cb.text() == long_text
    cb.setChecked(True)
    assert cb.isChecked() is True
    cb.setChecked(False)
    assert cb.isChecked() is False

    # the caption does NOT dictate the container width: a plain QCheckBox would need the full text width
    plain = QCheckBox(long_text)
    assert cb.minimumSizeHint().width() < 260, cb.minimumSizeHint().width()
    assert cb.minimumSizeHint().width() < plain.minimumSizeHint().width()

    # and it grows taller when narrow (text wraps onto more than one line)
    tall = cb.heightForWidth(240)
    wide = cb.heightForWidth(1200)
    assert tall > wide, f"narrow should wrap taller: narrow={tall} wide={wide}"

    # setText updates the caption
    cb.setText("Short")
    assert cb.text() == "Short"

    print("OK", flush=True)
    os._exit(0)


if __name__ == "__main__":
    if "--run" in sys.argv:
        try:
            _run()
        except BaseException:
            import traceback
            traceback.print_exc()
            sys.stderr.flush()
            os._exit(1)


def test_wrapcheckbox_wraps_without_forcing_width():
    import subprocess
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "PYTHONIOENCODING": "utf-8"}
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "--run"],
                       capture_output=True, text=True, timeout=120, env=env)
    assert "OK" in r.stdout, (r.stdout or "") + "\n" + (r.stderr or "")[-2000:]
