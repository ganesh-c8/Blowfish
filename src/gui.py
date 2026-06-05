"""
gui.py  –  Tkinter GUI for Blowfish File Encryption Tool
=========================================================
Author  : [Your Name] | Roll No: [Your Roll No]
Course  : Information Security (3rd Year CSE, Sem 2)
College : Vardhaman College of Engineering, Hyderabad

How to run:
    python gui.py

Requirements: Only Python's built-in libraries (tkinter, os, threading).

Layout:
  ┌─────────────────────────────────────────────┐
  │  🔒 Blowfish File Encryption Tool           │
  ├─────────────────────────────────────────────┤
  │  Input File   : [_______________] [Browse]  │
  │  Output Dir   : [_______________] [Browse]  │
  │  Password     : [***************]           │
  │  Confirm Pass : [***************]           │
  │  Mode         : (•) CBC  ( ) ECB            │
  │  Operation    : (•) Encrypt  ( ) Decrypt    │
  │                                             │
  │  [████████████░░░░░░░░░░] 60%              │
  │                                             │
  │  [      START      ]   [    CLEAR    ]      │
  │                                             │
  │  Status: Ready                              │
  └─────────────────────────────────────────────┘
"""

import os
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

# Import our Blowfish implementation (same directory)
import sys
sys.path.insert(0, os.path.dirname(__file__))
from blowfish import encrypt_file, decrypt_file


# ─────────────────────────────────────────────────────────────────────────────
# COLOUR PALETTE  (dark, professional theme)
# ─────────────────────────────────────────────────────────────────────────────
BG       = "#1E1E2E"   # deep navy background
CARD     = "#2A2A3D"   # slightly lighter panels
ACCENT   = "#7C3AED"   # purple accent
BTN_FG   = "#FFFFFF"
LABEL_FG = "#CDD6F4"   # soft white
ENTRY_BG = "#313244"
ENTRY_FG = "#CDD6F4"
SUCCESS  = "#A6E3A1"   # green
ERROR    = "#F38BA8"   # red
INFO     = "#89DCEB"   # cyan


class BlowfishApp(tk.Tk):
    """Main application window – subclasses Tk for cleaner structure."""

    def __init__(self):
        super().__init__()

        # ── Window Setup ───────────────────────────────────────────────────
        self.title("🔒 Blowfish Encryption Tool – Information Security Project")
        self.geometry("680x560")
        self.resizable(False, False)
        self.configure(bg=BG)

        # ── StringVars (tkinter observable variables) ──────────────────────
        self.input_path  = tk.StringVar()
        self.output_dir  = tk.StringVar()
        self.password    = tk.StringVar()
        self.confirm_pwd = tk.StringVar()
        self.mode        = tk.StringVar(value="CBC")        # CBC or ECB
        self.operation   = tk.StringVar(value="Encrypt")   # Encrypt or Decrypt
        self.status_text = tk.StringVar(value="Ready – select a file and enter your password.")
        self.progress_var = tk.DoubleVar(value=0.0)

        self._build_ui()

    # ── UI CONSTRUCTION ────────────────────────────────────────────────────

    def _build_ui(self):
        """Build all widgets and layout."""
        pad = {"padx": 20, "pady": 6}

        # ── Title Bar ──────────────────────────────────────────────────────
        title_frame = tk.Frame(self, bg=ACCENT, pady=12)
        title_frame.pack(fill="x")
        tk.Label(
            title_frame,
            text="🔒  Blowfish File Encryption Tool",
            font=("Segoe UI", 16, "bold"),
            bg=ACCENT, fg=BTN_FG
        ).pack()
        tk.Label(
            title_frame,
            text="Information Security Course Project  |  Vardhaman College of Engineering",
            font=("Segoe UI", 9),
            bg=ACCENT, fg="#D0C0FF"
        ).pack()

        # ── Main Content Card ──────────────────────────────────────────────
        card = tk.Frame(self, bg=CARD, padx=30, pady=20)
        card.pack(fill="both", expand=True, padx=20, pady=15)

        # Helper: build a labelled row with a text entry + optional button
        def labeled_row(parent, label, var, show="", button_text=None, button_cmd=None):
            row = tk.Frame(parent, bg=CARD)
            row.pack(fill="x", pady=5)
            tk.Label(row, text=label, width=16, anchor="w",
                     font=("Segoe UI", 10), bg=CARD, fg=LABEL_FG).pack(side="left")
            entry = tk.Entry(row, textvariable=var, show=show,
                             font=("Consolas", 10), bg=ENTRY_BG, fg=ENTRY_FG,
                             insertbackground=ENTRY_FG, relief="flat",
                             highlightthickness=1, highlightcolor=ACCENT)
            entry.pack(side="left", expand=True, fill="x", ipady=4)
            if button_text:
                tk.Button(
                    row, text=button_text, command=button_cmd,
                    font=("Segoe UI", 9), bg=ACCENT, fg=BTN_FG,
                    relief="flat", padx=8, pady=3, cursor="hand2"
                ).pack(side="left", padx=(8, 0))
            return entry

        # Input File
        labeled_row(card, "Input File :", self.input_path,
                    button_text="Browse…", button_cmd=self._browse_input)

        # Output Directory
        labeled_row(card, "Output Dir :", self.output_dir,
                    button_text="Browse…", button_cmd=self._browse_output)

        # Password
        labeled_row(card, "Password :", self.password, show="●")

        # Confirm Password (only relevant when encrypting)
        self.confirm_entry_row = tk.Frame(card, bg=CARD)
        self.confirm_entry_row.pack(fill="x", pady=5)
        tk.Label(self.confirm_entry_row, text="Confirm Pass :", width=16, anchor="w",
                 font=("Segoe UI", 10), bg=CARD, fg=LABEL_FG).pack(side="left")
        tk.Entry(self.confirm_entry_row, textvariable=self.confirm_pwd, show="●",
                 font=("Consolas", 10), bg=ENTRY_BG, fg=ENTRY_FG,
                 insertbackground=ENTRY_FG, relief="flat",
                 highlightthickness=1, highlightcolor=ACCENT
                 ).pack(side="left", expand=True, fill="x", ipady=4)

        # Separator
        ttk.Separator(card, orient="horizontal").pack(fill="x", pady=10)

        # Mode Selection (CBC / ECB) and Operation (Encrypt / Decrypt)
        options_frame = tk.Frame(card, bg=CARD)
        options_frame.pack(fill="x")

        # Left: Mode
        mode_frame = tk.LabelFrame(options_frame, text=" Cipher Mode ",
                                   font=("Segoe UI", 9), bg=CARD, fg=INFO,
                                   relief="ridge", padx=10, pady=5)
        mode_frame.pack(side="left", expand=True, fill="x", padx=(0, 10))
        for m in ("CBC", "ECB"):
            tk.Radiobutton(
                mode_frame, text=m, variable=self.mode, value=m,
                font=("Segoe UI", 10), bg=CARD, fg=LABEL_FG,
                selectcolor=CARD, activebackground=CARD
            ).pack(side="left", padx=8)
        tk.Label(mode_frame, text="(CBC recommended)",
                 font=("Segoe UI", 8, "italic"), bg=CARD, fg="#888899"
                 ).pack(side="left")

        # Right: Operation
        op_frame = tk.LabelFrame(options_frame, text=" Operation ",
                                 font=("Segoe UI", 9), bg=CARD, fg=INFO,
                                 relief="ridge", padx=10, pady=5)
        op_frame.pack(side="left", expand=True, fill="x")
        for op in ("Encrypt", "Decrypt"):
            tk.Radiobutton(
                op_frame, text=op, variable=self.operation, value=op,
                font=("Segoe UI", 10), bg=CARD, fg=LABEL_FG,
                selectcolor=CARD, activebackground=CARD,
                command=self._toggle_confirm_field
            ).pack(side="left", padx=8)

        ttk.Separator(card, orient="horizontal").pack(fill="x", pady=10)

        # Progress Bar
        progress_label = tk.Label(card, text="Progress :", font=("Segoe UI", 10),
                                  bg=CARD, fg=LABEL_FG)
        progress_label.pack(anchor="w")
        self.progress_bar = ttk.Progressbar(
            card, variable=self.progress_var, maximum=100,
            length=580, mode="determinate"
        )
        self.progress_bar.pack(fill="x", pady=(2, 10))

        # Buttons Row
        btn_frame = tk.Frame(card, bg=CARD)
        btn_frame.pack(fill="x")
        self.start_btn = tk.Button(
            btn_frame, text="▶  START",
            font=("Segoe UI", 11, "bold"), bg=ACCENT, fg=BTN_FG,
            relief="flat", padx=20, pady=8, cursor="hand2",
            command=self._start_operation
        )
        self.start_btn.pack(side="left", expand=True, padx=(0, 5))
        tk.Button(
            btn_frame, text="✕  CLEAR",
            font=("Segoe UI", 11), bg="#44475A", fg=BTN_FG,
            relief="flat", padx=20, pady=8, cursor="hand2",
            command=self._clear_fields
        ).pack(side="left", expand=True, padx=(5, 0))

        # Status Bar
        status_frame = tk.Frame(self, bg="#13131F", pady=6)
        status_frame.pack(fill="x", side="bottom")
        tk.Label(
            status_frame, textvariable=self.status_text,
            font=("Consolas", 9), bg="#13131F", fg=INFO
        ).pack()

    # ── BROWSE DIALOGS ─────────────────────────────────────────────────────

    def _browse_input(self):
        """Open a file picker for the input file."""
        op = self.operation.get()
        if op == "Encrypt":
            filetypes = [("All Files", "*.*")]
        else:
            filetypes = [("Blowfish Encrypted", "*.bfish"), ("All Files", "*.*")]

        path = filedialog.askopenfilename(
            title="Select Input File",
            filetypes=filetypes
        )
        if path:
            self.input_path.set(path)
            # Auto-fill output directory to same folder as input
            if not self.output_dir.get():
                self.output_dir.set(os.path.dirname(path))

    def _browse_output(self):
        """Open a directory picker for the output folder."""
        path = filedialog.askdirectory(title="Select Output Directory")
        if path:
            self.output_dir.set(path)

    # ── FIELD VISIBILITY ───────────────────────────────────────────────────

    def _toggle_confirm_field(self):
        """Show 'Confirm Password' only when encrypting."""
        if self.operation.get() == "Encrypt":
            self.confirm_entry_row.pack(fill="x", pady=5)
        else:
            self.confirm_entry_row.pack_forget()

    # ── VALIDATION ─────────────────────────────────────────────────────────

    def _validate_inputs(self) -> bool:
        """Check all fields before starting the operation. Returns True if OK."""
        if not self.input_path.get():
            messagebox.showerror("Missing Input", "Please select an input file.")
            return False

        if not os.path.isfile(self.input_path.get()):
            messagebox.showerror("File Not Found",
                                 f"Input file not found:\n{self.input_path.get()}")
            return False

        if not self.output_dir.get():
            messagebox.showerror("Missing Output", "Please select an output directory.")
            return False

        pwd = self.password.get()
        if len(pwd) < 4:
            messagebox.showerror("Weak Password",
                                 "Password must be at least 4 characters long.")
            return False

        if self.operation.get() == "Encrypt":
            if pwd != self.confirm_pwd.get():
                messagebox.showerror("Password Mismatch",
                                     "Password and Confirm Password do not match.")
                return False

        return True

    # ── OPERATION RUNNER ───────────────────────────────────────────────────

    def _start_operation(self):
        """Validate inputs, then run the encryption/decryption in a background thread."""
        if not self._validate_inputs():
            return

        # Disable button while running to prevent double-click
        self.start_btn.config(state="disabled", text="Running…")
        self.progress_var.set(0)
        self.status_text.set("Processing…  please wait.")

        # Run in a thread so the GUI stays responsive (doesn't freeze)
        thread = threading.Thread(target=self._run_operation, daemon=True)
        thread.start()

    def _run_operation(self):
        """Worker thread: calls encrypt_file or decrypt_file."""
        try:
            input_path = self.input_path.get()
            output_dir = self.output_dir.get()
            password   = self.password.get()
            mode       = self.mode.get()
            operation  = self.operation.get()

            # Build output file path
            base_name = os.path.basename(input_path)

            if operation == "Encrypt":
                # Add .bfish extension
                output_name = base_name + ".bfish"
                output_path = os.path.join(output_dir, output_name)
            else:
                # Remove .bfish extension if present
                if base_name.endswith(".bfish"):
                    output_name = base_name[:-6]   # strip ".bfish"
                else:
                    output_name = "decrypted_" + base_name
                output_path = os.path.join(output_dir, output_name)

            # Define a progress callback that updates the progress bar
            # (tkinter is not thread-safe, so we use after() to schedule updates)
            file_size = os.path.getsize(input_path)

            def progress(done, total):
                if total > 0:
                    pct = min(100.0, (done / total) * 100)
                    self.after(0, lambda p=pct: self.progress_var.set(p))
                    self.after(0, lambda p=pct: self.status_text.set(
                        f"Processing… {p:.0f}%"))

            # Run the actual crypto operation
            if operation == "Encrypt":
                encrypt_file(input_path, output_path, password, mode, progress)
                msg = f"✅  Encrypted → {output_name}"
            else:
                decrypt_file(input_path, output_path, password, progress)
                msg = f"✅  Decrypted → {output_name}"

            # Update UI on success (must happen on main thread)
            self.after(0, lambda: self._on_success(msg))

        except ValueError as exc:
            self.after(0, lambda e=exc: self._on_error(str(e)))
        except OSError as exc:
            self.after(0, lambda e=exc: self._on_error(f"File error: {e}"))
        except Exception as exc:
            self.after(0, lambda e=exc: self._on_error(f"Unexpected error: {e}"))

    def _on_success(self, message: str):
        """Called on the main thread when operation succeeds."""
        self.progress_var.set(100)
        self.status_text.set(message)
        self.start_btn.config(state="normal", text="▶  START")
        messagebox.showinfo("Success", message)

    def _on_error(self, message: str):
        """Called on the main thread when operation fails."""
        self.progress_var.set(0)
        self.status_text.set(f"❌  Error: {message}")
        self.start_btn.config(state="normal", text="▶  START")
        messagebox.showerror("Error", message)

    # ── CLEAR ──────────────────────────────────────────────────────────────

    def _clear_fields(self):
        """Reset all input fields and the progress bar."""
        self.input_path.set("")
        self.output_dir.set("")
        self.password.set("")
        self.confirm_pwd.set("")
        self.progress_var.set(0)
        self.status_text.set("Ready – select a file and enter your password.")


# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app = BlowfishApp()
    app.mainloop()
