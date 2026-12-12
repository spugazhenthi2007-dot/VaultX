"""Launch the local VaultX desktop password vault."""

from tkinter import TclError, Tk

from vaultx.core.instance_lock import acquire, release
from vaultx.interfaces.app import VaultXApp


def main():
    if not acquire():
        raise SystemExit("VaultX is already running.")
    try:
        root = Tk()
    except TclError as exc:
        release()
        raise RuntimeError(
            "VaultX requires an interactive desktop with Tkinter available."
        ) from exc
    try:
        root.title("VaultX")
        root.minsize(760, 560)
        VaultXApp(root)
        root.mainloop()
    finally:
        release()


if __name__ == "__main__":
    main()
