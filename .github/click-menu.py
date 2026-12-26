"""On Linux the menu is served over D-Bus: read and click it there, as a panel does."""

import ast
import re
import subprocess
import sys


def call(to, path, method, *args):
    command = ["gdbus", "call", "--session", "--dest", to, "--object-path", path, "--method", method]
    return subprocess.run(command + ["--", *args], capture_output=True, text=True, check=True).stdout


names = call("org.freedesktop.DBus", "/", "org.freedesktop.DBus.ListNames")
icon = re.search(r"org\.kde\.StatusNotifierItem-[0-9-]+", names)
if not icon:
    sys.exit("warren has no icon here")


def menu(method, *args):
    return call(icon[0], "/MenuBar", "com.canonical.dbusmenu." + method, *args)


layout = menu("GetLayout", "0", "-1", "[]")
layout = re.sub(r"@\S+ |\b(uint32|int32) |[<>]", "", layout)
layout = layout.replace("true", "True").replace("false", "False")
_, (_, _, items) = ast.literal_eval(layout)

for step, label in enumerate(sys.argv[1:], 1):
    found = [item for item in items if item[1].get("label") == label]
    if not found:
        sys.exit(f"no {label!r} among {[item[1].get('label') for item in items]}")
    number, _, items = found[0]
    if step == len(sys.argv) - 1:
        menu("Event", str(number), "clicked", "<''>", "0")
