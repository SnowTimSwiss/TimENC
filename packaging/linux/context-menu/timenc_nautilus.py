"""Nautilus (GNOME Files) extension: right-click > "Encrypt with TimENC".

Needs nautilus-python (Debian/Ubuntu: python3-nautilus, Fedora:
nautilus-python). Installed to share/nautilus-python/extensions; Nautilus picks
it up after a restart (`nautilus -q`).
"""

import os
import subprocess

import gi

try:
    gi.require_version("Nautilus", "4.0")
except ValueError:
    gi.require_version("Nautilus", "3.0")

from gi.repository import GObject, Nautilus  # noqa: E402


def _label():
    for var in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        value = os.environ.get(var)
        if value:
            return "Mit TimENC verschlüsseln" if value.startswith("de") else "Encrypt with TimENC"
    return "Encrypt with TimENC"


class TimencMenuProvider(GObject.GObject, Nautilus.MenuProvider):
    # Nautilus 43+ (API 4.0) calls get_file_items(files); older versions
    # call get_file_items(window, files).
    def get_file_items(self, *args):
        files = args[-1]
        if len(files) != 1 or files[0].get_uri_scheme() != "file":
            return []
        path = files[0].get_location().get_path()
        if not path:
            return []

        item = Nautilus.MenuItem(
            name="TimencMenuProvider::Encrypt",
            label=_label(),
        )
        item.connect("activate", self._encrypt, path)
        return [item]

    def _encrypt(self, _item, path):
        subprocess.Popen(
            ["timenc-gui", "--encrypt", path],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
