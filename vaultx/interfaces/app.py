"""Tkinter desktop interface for the local VaultX password vault."""

import time
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

from vaultx.core.audit import configure_logging, tk_report_callback_exception
from vaultx.core.autolock import should_autolock, workstation_is_locked
from vaultx.core.clipboard import (
    ClipboardUnavailableError,
    clear_current_clipboard_if_unchanged,
    copy_secret,
)
from vaultx.core.credential import Credential
from vaultx.core.generator import generate_passphrase, generate_password
from vaultx.core.search import search_credentials
from vaultx.core.settings import load_settings
from vaultx.core.window_protect import set_capture_excluded, top_level_handle
from vaultx.errors import ThrottledError
from vaultx.interfaces.controller import VaultController
from vaultx.interfaces.errors import UiError
from vaultx.interfaces.widgets.strength_meter import StrengthMeter
from vaultx.storage import database
from vaultx.storage.database import initialize_database


class VaultXApp:
    """Local-first GUI: generate, name, copy, save and retrieve passwords."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.controller = VaultController()
        self.session = None
        self.settings = load_settings()
        self._status_text = tk.StringVar(value="")
        self._reveal_windows: list[tuple[tk.Toplevel, ttk.Entry]] = []
        self._last_motion = 0.0
        self._generated_password = ""  # nosec B105
        initialize_database()
        configure_logging(database.DATABASE_PATH.parent)
        self.root.report_callback_exception = tk_report_callback_exception
        self._apply_capture_protection(self.root)
        self.root.protocol("WM_DELETE_WINDOW", self._close)
        self.root.bind_all("<Key>", self._activity)
        self.root.bind_all("<Button>", self._activity)
        self.root.bind_all("<Motion>", self._activity)
        self.root.bind("<Unmap>", self._minimized)
        self._tick()
        self.root.after(2000, self._check_workstation)
        self._show_start_screen()

    def _apply_capture_protection(self, window):
        if not self.settings.block_screen_capture:
            return
        handle = top_level_handle(window.winfo_id())
        if handle is not None:
            set_capture_excluded(handle, True)

    def _activity(self, event=None):
        if self.session is None or not self.session.is_active:
            return
        if event is not None and event.type == tk.EventType.Motion:
            now = time.monotonic()
            if now - self._last_motion < 1:
                return
            self._last_motion = now
        self.session.touch()

    def _minimized(self, _event=None):
        if (
            self.settings.lock_on_minimize
            and self.session is not None
            and self.session.is_active
            and self.root.state() == "iconic"
        ):
            self._lock("Locked when minimized")

    def _tick(self):
        if self.session is not None and self.session.is_active:
            limit = self.settings.auto_lock_minutes * 60
            idle = self.session.idle_seconds()
            if should_autolock(idle, limit):
                self._lock("Locked after inactivity")
                return
            remaining = int(max(0, limit - idle))
            self._status_text.set(
                f"Locking in {remaining} s" if remaining <= 30 else ""
            )
        self.root.after(1000, self._tick)

    def _check_workstation(self):
        if (
            self.session is not None
            and self.session.is_active
            and workstation_is_locked()
        ):
            self._lock("Locked when workstation was locked")
            return
        self.root.after(2000, self._check_workstation)

    def _clear(self):
        for child in self.root.winfo_children():
            child.destroy()

    def _show_start_screen(self):
        self._clear()
        existing_vault = self.controller.vault_state() != "none"
        frame = ttk.Frame(self.root, padding=28)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="VaultX", font=("Segoe UI", 24, "bold")).pack(anchor="w")
        ttk.Label(
            frame,
            text="Your passwords stay encrypted on this device.",
        ).pack(anchor="w", pady=(4, 22))

        if existing_vault:
            ttk.Label(frame, text="Master password").pack(anchor="w")
            self.master_entry = ttk.Entry(frame, show="*", width=42)
            self.master_entry.pack(anchor="w", pady=6)
            ttk.Button(frame, text="Unlock vault", command=self._unlock).pack(anchor="w", pady=8)
            ttk.Button(
                frame,
                text="Forgot password? Use recovery key",
                command=self._unlock_recovery,
            ).pack(anchor="w")
            self.master_entry.bind("<Return>", lambda _event: self._unlock())
            self.master_entry.focus_set()
        else:
            ttk.Label(frame, text="Create master password").pack(anchor="w")
            self.create_entry = ttk.Entry(frame, show="*", width=42)
            self.create_entry.pack(anchor="w", pady=6)
            ttk.Label(frame, text="Confirm master password").pack(anchor="w", pady=(8, 0))
            self.confirm_entry = ttk.Entry(frame, show="*", width=42)
            self.confirm_entry.pack(anchor="w", pady=6)
            self.create_meter = StrengthMeter(frame)
            self.create_meter.pack(anchor="w")
            self.create_entry.bind(
                "<KeyRelease>",
                lambda _event: self.create_meter.update_password(
                    self.create_entry.get()
                ),
            )
            ttk.Button(
                frame,
                text="Suggest passphrase",
                command=self._suggest_passphrase,
            ).pack(anchor="w")
            ttk.Button(
                frame, text="Create local vault", command=self._create_vault
            ).pack(anchor="w", pady=8)
            self.confirm_entry.bind("<Return>", lambda _event: self._create_vault())

        ttk.Label(
            frame,
            text="VaultX does not sync passwords to a cloud service.",
            foreground="#666666",
        ).pack(anchor="w", pady=(20, 0))

    def _create_vault(self):
        password = self.create_entry.get()
        confirmation = self.confirm_entry.get()
        if not password:
            messagebox.showwarning("VaultX", "Enter a master password.")
            return
        if password != confirmation:
            messagebox.showerror("VaultX", "The passwords do not match.")
            return
        try:
            recovery_key = self.controller.create_vault(password)
            self.session = self.controller.session
            self._show_dashboard()
            if recovery_key:
                messagebox.showinfo(
                    "VaultX recovery key",
                    "Store this recovery key somewhere safe. It is shown once:\n\n"
                    f"{recovery_key}",
                )
        except (UiError, ValueError, TypeError) as exc:
            messagebox.showerror("VaultX", str(exc))
        finally:
            self.create_entry.delete(0, "end")
            self.confirm_entry.delete(0, "end")

    def _suggest_passphrase(self):
        try:
            suggested = generate_passphrase()
        except (FileNotFoundError, ValueError) as exc:
            messagebox.showerror("VaultX", str(exc))
            return
        self.create_entry.delete(0, "end")
        self.create_entry.insert(0, suggested)
        self.confirm_entry.delete(0, "end")
        self.confirm_entry.insert(0, suggested)
        self.create_meter.update_password(suggested)

    def _unlock(self):
        password = self.master_entry.get()
        try:
            self.controller.unlock(password)
            self.session = self.controller.session
            self._show_dashboard()
            if self.session.rollback_warning:
                messagebox.showwarning(
                    "VaultX warning",
                    "This vault is older than the last one you opened. It may "
                    "have been restored from a backup or tampered with.",
                )
        except ThrottledError as exc:
            messagebox.showerror(
                "VaultX",
                f"Too many attempts. Try again in {int(exc.retry_after)} seconds.",
            )
        except UiError as exc:
            messagebox.showerror(
                "VaultX", str(exc),
            )
        finally:
            self.master_entry.delete(0, "end")

    def _show_dashboard(self):
        self._clear()
        header = ttk.Frame(self.root, padding=(18, 14))
        header.pack(fill="x")
        ttk.Label(header, text="VaultX", font=("Segoe UI", 20, "bold")).pack(side="left")
        ttk.Button(header, text="Lock vault", command=self._lock).pack(side="right")

        body = ttk.Frame(self.root, padding=(18, 0, 18, 18))
        body.pack(fill="both", expand=True)
        ttk.Label(body, textvariable=self._status_text).pack(anchor="w")

        generator = ttk.LabelFrame(body, text="Generate and save a password", padding=12)
        generator.pack(fill="x", pady=(0, 14))

        form = ttk.Frame(generator)
        form.pack(fill="x")
        ttk.Label(form, text="Name / website *").grid(row=0, column=0, sticky="w")
        self.service_entry = ttk.Entry(form, width=28)
        self.service_entry.grid(row=1, column=0, sticky="ew", padx=(0, 10), pady=4)
        ttk.Label(form, text="Username (optional)").grid(row=0, column=1, sticky="w")
        self.username_entry = ttk.Entry(form, width=28)
        self.username_entry.grid(row=1, column=1, sticky="ew", padx=(0, 10), pady=4)
        ttk.Label(form, text="Category (optional)").grid(row=0, column=2, sticky="w")
        self.category_entry = ttk.Entry(form, width=20)
        self.category_entry.grid(row=1, column=2, sticky="ew", pady=4)
        form.columnconfigure((0, 1, 2), weight=1)

        options = ttk.Frame(generator)
        options.pack(fill="x", pady=(5, 0))
        ttk.Label(options, text="Length").pack(side="left")
        self.length_var = tk.IntVar(value=24)
        ttk.Spinbox(
            options, from_=8, to=128, textvariable=self.length_var, width=5
        ).pack(side="left", padx=(5, 14))
        self.upper_var = tk.BooleanVar(value=True)
        self.lower_var = tk.BooleanVar(value=True)
        self.digits_var = tk.BooleanVar(value=True)
        self.symbols_var = tk.BooleanVar(value=True)
        for label, variable in (
            ("A-Z", self.upper_var), ("a-z", self.lower_var),
            ("0-9", self.digits_var), ("Symbols", self.symbols_var),
        ):
            ttk.Checkbutton(options, text=label, variable=variable).pack(side="left", padx=5)
        ttk.Button(options, text="Generate", command=self._generate).pack(side="right")

        password_row = ttk.Frame(generator)
        password_row.pack(fill="x", pady=(9, 0))
        self.generated_entry = ttk.Entry(password_row, show="*")
        self.generated_entry.pack(side="left", fill="x", expand=True)
        ttk.Button(
            password_row, text="Show", command=self._toggle_generated
        ).pack(side="left", padx=5)
        ttk.Button(password_row, text="Copy", command=self._copy_generated).pack(side="left")
        ttk.Button(
            password_row, text="Save", command=self._save_generated
        ).pack(side="left", padx=(5, 0))

        saved = ttk.LabelFrame(body, text="Saved passwords", padding=10)
        saved.pack(fill="both", expand=True)
        search_row = ttk.Frame(saved)
        search_row.pack(fill="x", pady=(0, 8))
        self.search_entry = ttk.Entry(search_row)
        self.search_entry.pack(side="left", fill="x", expand=True)
        self.search_entry.bind("<Return>", lambda _event: self._refresh_credentials())
        ttk.Button(
            search_row, text="Search", command=self._refresh_credentials
        ).pack(side="left", padx=5)
        ttk.Button(search_row, text="Clear", command=self._clear_search).pack(side="left")

        columns = ("service", "username", "category", "created")
        self.tree = ttk.Treeview(saved, columns=columns, show="headings", height=12)
        for column, label, width in (
            ("service", "Name / Website", 190),
            ("username", "Username", 190),
            ("category", "Category", 140),
            ("created", "Created", 150),
        ):
            self.tree.heading(column, text=label)
            self.tree.column(column, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True)

        actions = ttk.Frame(saved)
        actions.pack(fill="x", pady=(8, 0))
        ttk.Button(actions, text="Reveal password", command=self._reveal_selected).pack(side="left")
        ttk.Button(
            actions, text="Copy password", command=self._copy_saved
        ).pack(side="left", padx=6)
        ttk.Button(actions, text="Delete", command=self._delete_selected).pack(side="left")
        ttk.Label(
            actions,
            text="Passwords are hidden until re-authentication.",
            foreground="#666666",
        ).pack(side="right")

        self._refresh_credentials()

    def _unlock_recovery(self):
        recovery_key = simpledialog.askstring(
            "Recovery key",
            "Enter your recovery key:",
            parent=self.root,
        )
        if not recovery_key:
            return
        try:
            self.controller.unlock_recovery(recovery_key)
            self.session = self.controller.session
            replacement = simpledialog.askstring(
                "Set a new master password",
                "Enter a new master password:",
                show="*",
                parent=self.root,
            )
            if not replacement:
                self.controller.lock()
                return
            new_recovery = self.controller.reset_with_recovery(replacement)
            self._show_dashboard()
            messagebox.showinfo(
                "New recovery key",
                "Your old recovery key was replaced. Store this new key safely:\n\n"
                + new_recovery,
            )
        except UiError as exc:
            messagebox.showerror("VaultX", str(exc))

    def _generate(self):
        try:
            self._generated_password = generate_password(
                length=self.length_var.get(),
                use_upper=self.upper_var.get(),
                use_lower=self.lower_var.get(),
                use_digits=self.digits_var.get(),
                use_symbols=self.symbols_var.get(),
            )
            self.generated_entry.configure(show="*")
            self.generated_entry.delete(0, "end")
            self.generated_entry.insert(0, self._generated_password)
        except (UiError, ValueError, TypeError) as exc:
            messagebox.showerror("Password generation", str(exc))

    def _toggle_generated(self):
        self.generated_entry.configure(show="" if self.generated_entry.cget("show") else "*")

    def _copy_generated(self):
        if not self._generated_password:
            messagebox.showinfo("VaultX", "Generate a password first.")
            return
        self._copy(self._generated_password)

    def _save_generated(self):
        service = self.service_entry.get().strip()
        if not service:
            messagebox.showwarning("VaultX", "Enter a name or website first.")
            return
        if not self._generated_password:
            messagebox.showwarning("VaultX", "Generate a password first.")
            return
        try:
            credential = Credential(
                service=service,
                username=self.username_entry.get().strip() or None,
                password=self._generated_password,
                category=self.category_entry.get().strip() or None,
            )
            self.controller.save(credential)
            self._generated_password = ""  # nosec B105
            self.generated_entry.delete(0, "end")
            self.service_entry.delete(0, "end")
            self.username_entry.delete(0, "end")
            self.category_entry.delete(0, "end")
            self._refresh_credentials()
            messagebox.showinfo("VaultX", "Password encrypted and saved locally.")
        except (UiError, ValueError, TypeError) as exc:
            messagebox.showerror("VaultX", str(exc))

    def _refresh_credentials(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        try:
            records = self.controller.list()
            query = self.search_entry.get().strip() if hasattr(self, "search_entry") else ""
            if query:
                records = search_credentials(records, query)
            for record in records:
                data = record["data"]
                self.tree.insert(
                    "",
                    "end",
                    iid=str(record["id"]),
                    values=(
                        data.get("service", ""),
                        data.get("username") or "",
                        data.get("category") or "",
                        record.get("created_at") or "",
                    ),
                )
        except (UiError, ValueError, TypeError) as exc:
            messagebox.showerror("VaultX", f"Unable to load saved passwords: {exc}")

    def _selected_id(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("VaultX", "Select a saved password first.")
            return None
        return int(selected[0])

    def _authenticate_for_reveal(self):
        password = simpledialog.askstring(
            "Verify master password",
            "Enter your master password to reveal this password:",
            show="*",
            parent=self.root,
        )
        return password

    def _reveal_selected(self):
        credential_id = self._selected_id()
        if credential_id is None:
            return
        master_password = self._authenticate_for_reveal()
        if master_password is None:
            return
        try:
            secret = self.controller.reveal(
                credential_id, master_password
            )["password"]
            self._show_secret_window(secret)
        except ThrottledError as exc:
            messagebox.showerror(
                "VaultX",
                f"Too many attempts. Try again in {int(exc.retry_after)} seconds.",
            )
        except UiError as exc:
            messagebox.showerror(
                "VaultX",
                str(exc),
            )

    def _copy_saved(self):
        credential_id = self._selected_id()
        if credential_id is None:
            return
        master_password = self._authenticate_for_reveal()
        if master_password is None:
            return
        try:
            self.controller.copy_password(credential_id, master_password)
        except ThrottledError as exc:
            messagebox.showerror(
                "VaultX",
                f"Too many attempts. Try again in {int(exc.retry_after)} seconds.",
            )
        except UiError as exc:
            messagebox.showerror(
                "VaultX",
                str(exc),
            )

    def _show_secret_window(self, secret):
        window = tk.Toplevel(self.root)
        window.title("VaultX — Password")
        window.transient(self.root)
        window.grab_set()
        window.geometry("440x130")
        self._apply_capture_protection(window)
        ttk.Label(
            window, text="Password (hidden by default)"
        ).pack(anchor="w", padx=14, pady=(14, 4))
        entry = ttk.Entry(window, show="*", width=54)
        entry.pack(fill="x", padx=14)
        entry.insert(0, secret)
        self._reveal_windows.append((window, entry))
        row = ttk.Frame(window)
        row.pack(fill="x", padx=14, pady=10)
        def toggle():
            entry.configure(show="" if entry.cget("show") else "*")
        ttk.Button(row, text="Show / hide", command=toggle).pack(side="left")
        ttk.Button(
            row, text="Copy", command=lambda: self._copy(entry.get())
        ).pack(side="left", padx=6)
        ttk.Label(
            row,
            text=f"Closes automatically in {self.settings.clipboard_clear_seconds} seconds.",
        ).pack(side="right")

        def close():
            entry.delete(0, "end")
            if (window, entry) in self._reveal_windows:
                self._reveal_windows.remove((window, entry))
            window.destroy()

        window.after(self.settings.clipboard_clear_seconds * 1000, close)
        window.protocol("WM_DELETE_WINDOW", close)

    def _copy(self, secret):
        try:
            copy_secret(secret, timeout_seconds=30)
            messagebox.showinfo("VaultX", "Copied. Clipboard clearing is scheduled when possible.")
        except ClipboardUnavailableError as exc:
            messagebox.showerror("VaultX", str(exc))

    def _delete_selected(self):
        credential_id = self._selected_id()
        if credential_id is None:
            return
        if not messagebox.askyesno("Delete password", "Permanently delete this saved credential?"):
            return
        try:
            self.controller.delete(credential_id)
            self._refresh_credentials()
        except (UiError, ValueError, TypeError) as exc:
            messagebox.showerror("VaultX", str(exc))

    def _clear_search(self):
        self.search_entry.delete(0, "end")
        self._refresh_credentials()

    def _lock(self, reason="Locked"):
        clear_current_clipboard_if_unchanged()
        self._generated_password = ""  # nosec B105
        for window, entry in list(self._reveal_windows):
            try:
                entry.delete(0, "end")
                window.destroy()
            except tk.TclError:
                pass
        self._reveal_windows.clear()
        self.controller.lock()
        self.session = None
        self._status_text.set(reason)
        self._show_start_screen()

    def _close(self):
        clear_current_clipboard_if_unchanged()
        self._generated_password = ""  # nosec B105
        self.controller.lock()
        self.session = None
        self.root.destroy()
