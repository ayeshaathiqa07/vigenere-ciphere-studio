import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from cipher_engine import vigenere_encrypt, vigenere_decrypt, analyze_text, sanitize_key


class VigenereCipherApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Vigenère Cipher Studio — Polyalphabetic Cryptography Tool")
        self.root.geometry("960x640")
        self.root.configure(bg="#0f172a")
        self.root.resizable(True, True)

        self._configure_styles()
        self._build_ui()

    def _configure_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background="#0f172a", borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background="#1e293b",
            foreground="#cbd5e1",
            padding=[16, 8],
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", "#3b82f6")],
            foreground=[("selected", "#ffffff")],
        )

    def _build_ui(self):
        # Top Header Banner
        header = tk.Frame(self.root, bg="#1e293b", height=64)
        header.pack(fill="x", padx=14, pady=(12, 8))
        header.pack_propagate(False)

        tk.Label(
            header,
            text="Vigenère Cipher Studio",
            font=("Segoe UI", 16, "bold"),
            fg="#f8fafc",
            bg="#1e293b",
        ).pack(side="left", padx=16)

        tk.Label(
            header,
            text="Cryptography & Network Security | Polyalphabetic Substitution",
            font=("Segoe UI", 10),
            fg="#94a3b8",
            bg="#1e293b",
        ).pack(side="right", padx=16)

        # Notebook Tabs
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=(0, 8))

        self.encrypt_tab = tk.Frame(self.notebook, bg="#0f172a")
        self.decrypt_tab = tk.Frame(self.notebook, bg="#0f172a")
        self.analysis_tab = tk.Frame(self.notebook, bg="#0f172a")

        self.notebook.add(self.encrypt_tab, text="  Encrypt Text  ")
        self.notebook.add(self.decrypt_tab, text="  Decrypt Text  ")
        self.notebook.add(self.analysis_tab, text="  Cryptanalysis & Trace  ")

        self._build_encrypt_tab()
        self._build_decrypt_tab()
        self._build_analysis_tab()

        # Bottom Status Bar
        self.status_var = tk.StringVar(value="Ready — Enter a message and alphabetic keyword.")
        status_bar = tk.Label(
            self.root,
            textvariable=self.status_var,
            anchor="w",
            bg="#1e293b",
            fg="#93c5fd",
            font=("Segoe UI", 9),
            padx=12,
            pady=6,
        )
        status_bar.pack(fill="x", padx=14, pady=(0, 12))

    def _build_encrypt_tab(self):
        container = tk.Frame(self.encrypt_tab, bg="#0f172a")
        container.pack(fill="both", expand=True, padx=10, pady=10)

        # Key Bar
        key_frame = tk.Frame(container, bg="#1e293b", padx=12, pady=10)
        key_frame.pack(fill="x", pady=(0, 10))

        tk.Label(key_frame, text="Secret Keyword:", fg="#e2e8f0", bg="#1e293b", font=("Segoe UI", 10, "bold")).pack(side="left")
        self.enc_key_var = tk.StringVar()
        tk.Entry(
            key_frame,
            textvariable=self.enc_key_var,
            width=28,
            font=("Consolas", 11),
            bg="#0f172a",
            fg="#f8fafc",
            insertbackground="#f8fafc",
            relief="flat",
        ).pack(side="left", padx=10, ipady=4)

        self.enc_preserve_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            key_frame,
            text="Preserve spaces & punctuation",
            variable=self.enc_preserve_var,
            bg="#1e293b",
            fg="#cbd5e1",
            selectcolor="#0f172a",
            activebackground="#1e293b",
            activeforeground="#ffffff",
            font=("Segoe UI", 9),
        ).pack(side="left", padx=10)

        tk.Button(
            key_frame,
            text="Load .txt",
            command=lambda: self._load_file(self.enc_input),
            bg="#334155",
            fg="#f8fafc",
            relief="flat",
            padx=10,
            pady=4,
            cursor="hand2",
        ).pack(side="right")

        # Dual Panes
        panes = tk.Frame(container, bg="#0f172a")
        panes.pack(fill="both", expand=True)

        left = tk.Frame(panes, bg="#1e293b", padx=10, pady=10)
        left.pack(side="left", fill="both", expand=True, padx=(0, 6))
        tk.Label(left, text="1. Plaintext Input", fg="#93c5fd", bg="#1e293b", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.enc_input = tk.Text(left, font=("Consolas", 11), bg="#0f172a", fg="#f8fafc", insertbackground="#f8fafc", relief="flat", wrap="word")
        self.enc_input.pack(fill="both", expand=True, pady=(6, 0))

        right = tk.Frame(panes, bg="#1e293b", padx=10, pady=10)
        right.pack(side="right", fill="both", expand=True, padx=(6, 0))
        tk.Label(right, text="2. Encrypted Ciphertext Output", fg="#86efac", bg="#1e293b", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.enc_output = tk.Text(right, font=("Consolas", 11), bg="#0f172a", fg="#86efac", relief="flat", wrap="word", state="disabled")
        self.enc_output.pack(fill="both", expand=True, pady=(6, 0))

        # Action Buttons
        actions = tk.Frame(container, bg="#0f172a")
        actions.pack(fill="x", pady=(10, 0))

        tk.Button(
            actions,
            text="Encrypt Message",
            command=self._handle_encrypt,
            bg="#2563eb",
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=18,
            pady=7,
            cursor="hand2",
        ).pack(side="left")

        tk.Button(
            actions,
            text="Copy Ciphertext",
            command=lambda: self._copy_text(self.enc_output),
            bg="#334155",
            fg="#f8fafc",
            font=("Segoe UI", 10),
            relief="flat",
            padx=14,
            pady=7,
            cursor="hand2",
        ).pack(side="left", padx=8)

        tk.Button(
            actions,
            text="Save Output (.txt)",
            command=lambda: self._save_file(self.enc_output),
            bg="#334155",
            fg="#f8fafc",
            font=("Segoe UI", 10),
            relief="flat",
            padx=14,
            pady=7,
            cursor="hand2",
        ).pack(side="left")

        tk.Button(
            actions,
            text="Clear",
            command=self._clear_encrypt,
            bg="#475569",
            fg="#f8fafc",
            font=("Segoe UI", 10),
            relief="flat",
            padx=14,
            pady=7,
            cursor="hand2",
        ).pack(side="right")

    def _build_decrypt_tab(self):
        container = tk.Frame(self.decrypt_tab, bg="#0f172a")
        container.pack(fill="both", expand=True, padx=10, pady=10)

        key_frame = tk.Frame(container, bg="#1e293b", padx=12, pady=10)
        key_frame.pack(fill="x", pady=(0, 10))

        tk.Label(key_frame, text="Secret Keyword:", fg="#e2e8f0", bg="#1e293b", font=("Segoe UI", 10, "bold")).pack(side="left")
        self.dec_key_var = tk.StringVar()
        tk.Entry(
            key_frame,
            textvariable=self.dec_key_var,
            width=28,
            font=("Consolas", 11),
            bg="#0f172a",
            fg="#f8fafc",
            insertbackground="#f8fafc",
            relief="flat",
        ).pack(side="left", padx=10, ipady=4)

        self.dec_preserve_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            key_frame,
            text="Preserve spaces & punctuation",
            variable=self.dec_preserve_var,
            bg="#1e293b",
            fg="#cbd5e1",
            selectcolor="#0f172a",
            activebackground="#1e293b",
            activeforeground="#ffffff",
            font=("Segoe UI", 9),
        ).pack(side="left", padx=10)

        tk.Button(
            key_frame,
            text="Load .txt",
            command=lambda: self._load_file(self.dec_input),
            bg="#334155",
            fg="#f8fafc",
            relief="flat",
            padx=10,
            pady=4,
            cursor="hand2",
        ).pack(side="right")

        panes = tk.Frame(container, bg="#0f172a")
        panes.pack(fill="both", expand=True)

        left = tk.Frame(panes, bg="#1e293b", padx=10, pady=10)
        left.pack(side="left", fill="both", expand=True, padx=(0, 6))
        tk.Label(left, text="1. Ciphertext Input", fg="#fca5a5", bg="#1e293b", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.dec_input = tk.Text(left, font=("Consolas", 11), bg="#0f172a", fg="#f8fafc", insertbackground="#f8fafc", relief="flat", wrap="word")
        self.dec_input.pack(fill="both", expand=True, pady=(6, 0))

        right = tk.Frame(panes, bg="#1e293b", padx=10, pady=10)
        right.pack(side="right", fill="both", expand=True, padx=(6, 0))
        tk.Label(right, text="2. Recovered Plaintext Output", fg="#86efac", bg="#1e293b", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.dec_output = tk.Text(right, font=("Consolas", 11), bg="#0f172a", fg="#86efac", relief="flat", wrap="word", state="disabled")
        self.dec_output.pack(fill="both", expand=True, pady=(6, 0))

        actions = tk.Frame(container, bg="#0f172a")
        actions.pack(fill="x", pady=(10, 0))

        tk.Button(
            actions,
            text="Decrypt Message",
            command=self._handle_decrypt,
            bg="#16a34a",
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=18,
            pady=7,
            cursor="hand2",
        ).pack(side="left")

        tk.Button(
            actions,
            text="Copy Plaintext",
            command=lambda: self._copy_text(self.dec_output),
            bg="#334155",
            fg="#f8fafc",
            font=("Segoe UI", 10),
            relief="flat",
            padx=14,
            pady=7,
            cursor="hand2",
        ).pack(side="left", padx=8)

        tk.Button(
            actions,
            text="Clear",
            command=self._clear_decrypt,
            bg="#475569",
            fg="#f8fafc",
            font=("Segoe UI", 10),
            relief="flat",
            padx=14,
            pady=7,
            cursor="hand2",
        ).pack(side="right")

    def _build_analysis_tab(self):
        container = tk.Frame(self.analysis_tab, bg="#0f172a")
        container.pack(fill="both", expand=True, padx=10, pady=10)

        tk.Label(
            container,
            text="Character-by-Character Encryption Trace & Index of Coincidence (IC) Report",
            fg="#93c5fd",
            bg="#0f172a",
            font=("Segoe UI", 11, "bold"),
        ).pack(anchor="w", pady=(0, 6))

        self.trace_box = tk.Text(
            container,
            font=("Consolas", 10),
            bg="#1e293b",
            fg="#e2e8f0",
            relief="flat",
            wrap="none",
            state="disabled",
        )
        self.trace_box.pack(fill="both", expand=True)

    def _set_text(self, widget: tk.Text, content: str):
        widget.config(state="normal")
        widget.delete("1.0", tk.END)
        widget.insert("1.0", content)
        widget.config(state="disabled")

    def _handle_encrypt(self):
        plaintext = self.enc_input.get("1.0", tk.END).rstrip("\n")
        key = self.enc_key_var.get()
        try:
            clean_key = sanitize_key(key)
            ciphertext, trace = vigenere_encrypt(plaintext, clean_key, self.enc_preserve_var.get())
            self._set_text(self.enc_output, ciphertext)
            self._update_trace(plaintext, ciphertext, clean_key, trace)
            self.status_var.set(f"Encrypted successfully using keyword '{clean_key}' ({len(trace)} alphabetic characters shifted).")
        except ValueError as err:
            messagebox.showwarning("Input Validation", str(err))
            self.status_var.set(f"Validation error: {err}")

    def _handle_decrypt(self):
        ciphertext = self.dec_input.get("1.0", tk.END).rstrip("\n")
        key = self.dec_key_var.get()
        try:
            clean_key = sanitize_key(key)
            plaintext, trace = vigenere_decrypt(ciphertext, clean_key, self.dec_preserve_var.get())
            self._set_text(self.dec_output, plaintext)
            self.status_var.set(f"Decrypted successfully using keyword '{clean_key}' ({len(trace)} alphabetic characters restored).")
        except ValueError as err:
            messagebox.showwarning("Input Validation", str(err))
            self.status_var.set(f"Validation error: {err}")

    def _update_trace(self, plaintext: str, ciphertext: str, clean_key: str, trace: list[dict]):
        p_stats = analyze_text(plaintext)
        c_stats = analyze_text(ciphertext)

        lines = [
            f"Keyword Used      : {clean_key} (Period Length = {len(clean_key)})",
            f"Plaintext IC      : {p_stats['ic']}  [{p_stats['classification']}]",
            f"Ciphertext IC     : {c_stats['ic']}  [{c_stats['classification']}]",
            "-" * 74,
            f"{'Index':<7}{'Plain':<8}{'P_val':<8}{'Key':<8}{'K_val':<8}{'(P+K)%26':<11}{'Cipher':<8}",
            "-" * 74,
        ]
        for idx, row in enumerate(trace[:40], start=1):
            lines.append(
                f"{idx:<7}{row['plain']:<8}{row['p_val']:<8}{row['key']:<8}{row['k_val']:<8}{row['c_val']:<11}{row['cipher']:<8}"
            )
        if len(trace) > 40:
            lines.append(f"... ({len(trace) - 40} additional characters omitted from preview)")

        self._set_text(self.trace_box, "\n".join(lines))

    def _copy_text(self, widget: tk.Text):
        text = widget.get("1.0", tk.END).strip()
        if not text:
            messagebox.showinfo("Nothing to Copy", "Output box is currently empty.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status_var.set("Output copied to clipboard.")

    def _load_file(self, target_widget: tk.Text):
        path = filedialog.askopenfilename(filetypes=[("Text Files", "*.txt")])
        if path:
            with open(path, "r", encoding="utf-8") as f:
                target_widget.delete("1.0", tk.END)
                target_widget.insert("1.0", f.read())
            self.status_var.set(f"Loaded file: {path}")

    def _save_file(self, source_widget: tk.Text):
        text = source_widget.get("1.0", tk.END).strip()
        if not text:
            messagebox.showinfo("Nothing to Save", "Generate output before saving.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text Files", "*.txt")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            self.status_var.set(f"Saved output to: {path}")

    def _clear_encrypt(self):
        self.enc_input.delete("1.0", tk.END)
        self._set_text(self.enc_output, "")
        self.status_var.set("Encryption fields cleared.")

    def _clear_decrypt(self):
        self.dec_input.delete("1.0", tk.END)
        self._set_text(self.dec_output, "")
        self.status_var.set("Decryption fields cleared.")


if __name__ == "__main__":
    root = tk.Tk()
    app = VigenereCipherApp(root)
    root.mainloop()