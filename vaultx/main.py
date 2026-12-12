"""Launch the local VaultX desktop password vault."""

from tkinter import Tk, TclError

from vaultx.interfaces.app import VaultXApp


def main():
    try:
        root = Tk()
    except TclError as exc:
        raise RuntimeError(
            "VaultX requires an interactive desktop with Tkinter available."
        ) from exc
    root.title("VaultX")
    root.minsize(760, 560)
    VaultXApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
