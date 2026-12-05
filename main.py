"""Compact, DPI-scaled installer window using standard Tk widgets."""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, font, messagebox, ttk
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from installer import InstallResult


class InstallerWindow:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.events: queue.Queue[tuple[str, object]] = queue.Queue()
        self.cancel = threading.Event()
        self.busy = False
        self.closing = False
        self.result: InstallResult | None = None

        root.title("Phoenix Patcher")
        root.resizable(False, False)
        root.protocol("WM_DELETE_WINDOW", self.close)

        # Tk scaling is pixels per point. 96 DPI corresponds to 4/3.
        scale = max(0.75, float(root.tk.call("tk", "scaling")) / (96 / 72))

        def px(value: int) -> int:
            return max(1, round(value * scale))

        self.configure_style()
        self.ui_font = font.nametofont("TkDefaultFont")
        self.ui_font.configure(size=9)
        if sys.platform == "win32":
            self.ui_font.configure(family="Segoe UI", size=9)

        default = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Phoenix"
        self.folder = tk.StringVar(value=str(default))
        self.status = tk.StringVar(value="Ready")
        self.percent = tk.StringVar(value="0%")
        self.progress = tk.DoubleVar(value=0.0)

        folder_label = ttk.Label(root, text="Install to")
        self.entry = ttk.Entry(root, textvariable=self.folder)
        self.browse = ttk.Button(root, text="Browse...", command=self.choose_folder, width=0)
        self.status_label = ttk.Label(root, textvariable=self.status, anchor="w")
        percent_label = ttk.Label(root, textvariable=self.percent, anchor="e")
        # A plain canvas avoids theme-specific progress element behaviour.
        self.bar = tk.Canvas(root, background=self.track_color, borderwidth=0,
                             highlightthickness=0, takefocus=False)
        self.fill = self.bar.create_rectangle(0, 0, 0, 0, fill=self.accent_color,
                                              outline="", state="hidden")
        self.bar.bind("<Configure>", self.draw_progress)
        self.progress.trace_add("write", self.draw_progress)
        self.action = ttk.Button(root, text="Install", command=self.activate, width=0)

        # All rows use one content rectangle, not independent requested widths.
        # Right edges of Browse, percentage, progress and action must coincide.
        root.update_idletasks()
        margin = px(14)
        gap = px(6)
        content_width = max(px(332), self.browse.winfo_reqwidth() + px(190) + gap)
        right = margin + content_width
        browse_width = max(px(68), self.browse.winfo_reqwidth())
        action_width = max(px(64), self.action.winfo_reqwidth())
        percent_width = self.ui_font.measure("100%") + px(4)
        field_height = max(px(29), self.entry.winfo_reqheight(), self.browse.winfo_reqheight())
        button_height = max(px(29), self.action.winfo_reqheight())
        label_height = max(folder_label.winfo_reqheight(), self.status_label.winfo_reqheight(),
                           percent_label.winfo_reqheight())

        y = px(12)
        folder_label.place(x=margin, y=y, width=content_width, height=label_height)
        y += label_height + px(4)
        self.entry.place(x=margin, y=y, width=content_width - browse_width - gap,
                         height=field_height)
        self.browse.place(x=right - browse_width, y=y, width=browse_width, height=field_height)
        y += field_height + px(12)
        self.status_width = content_width - percent_width - gap
        self.status_label.place(x=margin, y=y, width=self.status_width, height=label_height)
        percent_label.place(x=right - percent_width, y=y, width=percent_width, height=label_height)
        y += label_height + px(4)
        self.bar.place(x=margin, y=y, width=content_width, height=px(6))
        y += px(6) + px(10)
        self.action.place(x=right - action_width, y=y, width=action_width, height=button_height)
        y += button_height + px(12)

        width, height = right + margin, y
        x = max(0, (root.winfo_screenwidth() - width) // 2)
        top = max(0, (root.winfo_screenheight() - height) // 2)
        root.geometry(f"{width}x{height}+{x}+{top}")
        self.entry.xview_moveto(0)
        root.focus_set()
        root.after(100, self.poll_events)

    def configure_style(self) -> None:
        """Use flat standard ttk controls and the operating system's palette."""
        style = ttk.Style(self.root)
        # Read native colours before selecting the lightweight flat theme.
        if "vista" in style.theme_names():
            style.theme_use("vista")
        background = style.lookup("TFrame", "background") or self.root.cget("background")
        foreground = style.lookup("TLabel", "foreground") or "black"
        field = style.lookup("TEntry", "fieldbackground") or "white"
        accent = "SystemHighlight" if sys.platform == "win32" else style.lookup(
            "TProgressbar", "background"
        ) or foreground

        def mix(first: str, second: str, fraction: float) -> str:
            a = self.root.winfo_rgb(first)
            b = self.root.winfo_rgb(second)
            return "#" + "".join(f"{round((x * (1 - fraction) + y * fraction) / 257):02x}"
                                 for x, y in zip(a, b))

        border = mix(background, foreground, 0.20)
        track = mix(background, foreground, 0.12)
        hover = mix(background, foreground, 0.05)
        pressed = mix(background, foreground, 0.10)
        style.theme_use("clam")
        self.root.configure(background=background)
        style.configure("TLabel", background=background, foreground=foreground,
                        font="TkDefaultFont", padding=0)
        style.configure("TEntry", fieldbackground=field, foreground=foreground,
                        bordercolor=border, lightcolor=border, darkcolor=border,
                        padding=(5, 2), borderwidth=1, relief="solid", font="TkDefaultFont")
        style.map("TEntry", bordercolor=[("focus", accent)],
                  fieldbackground=[("disabled", background)])
        style.configure("TButton", background=background, foreground=foreground,
                        bordercolor=border, lightcolor=border, darkcolor=border,
                        padding=(5, 2), borderwidth=1, relief="solid", font="TkDefaultFont")
        style.map("TButton", background=[("pressed", pressed), ("active", hover)],
                  bordercolor=[("focus", accent)], relief=[("pressed", "solid")])
        self.track_color = track
        self.accent_color = mix(accent, track, 0.0)
        if self.accent_color == track:
            self.accent_color = mix(foreground, background, 0.0)

    def draw_progress(self, *_args: object) -> None:
        """Draw exactly the fraction shown by the percentage label."""
        fraction = max(0.0, min(1.0, self.progress.get() / 100.0))
        width = round(self.bar.winfo_width() * fraction)
        self.bar.coords(self.fill, 0, 0, width, self.bar.winfo_height())
        self.bar.itemconfigure(self.fill, state="normal" if width else "hidden")

    def set_status(self, text: str) -> None:
        """Keep the status within its measured one-line allocation."""
        if self.ui_font.measure(text) > self.status_width - 2:
            while text and self.ui_font.measure(text + "...") > self.status_width - 2:
                text = text[:-1]
            text = text.rstrip() + "..."
        self.status.set(text)

    def choose_folder(self) -> None:
        current = Path(self.folder.get()).expanduser()
        while not current.is_dir() and current != current.parent:
            current = current.parent
        selected = filedialog.askdirectory(parent=self.root, initialdir=str(current), title="Installation folder")
        if selected:
            self.folder.set(selected)
            self.entry.xview_moveto(0)

    def activate(self) -> None:
        if self.busy:
            self.request_cancel()
        elif self.result is not None:
            self.launch()
        else:
            self.start()

    def start(self) -> None:
        if sys.platform != "win32":
            messagebox.showerror("Unsupported platform", "Windows 10 or 11 x64 is required.", parent=self.root)
            return
        if sys.version_info < (3, 10):
            messagebox.showerror("Unsupported Python", "Python 3.10 or later is required.", parent=self.root)
            return
        raw = self.folder.get().strip()
        if not raw or not Path(raw).is_absolute():
            messagebox.showerror("Invalid folder", "Choose an absolute installation folder.", parent=self.root)
            return
        if not messagebox.askokcancel(
            "Confirm installation",
            "This unofficial patch modifies Discord's executable and invalidates its digital signature. "
            "It may violate Discord's terms and cause account restrictions. Continue?",
            icon="warning",
            parent=self.root,
        ):
            return

        self.cancel.clear()
        self.progress.set(0)
        self.percent.set("0%")
        self.set_status("Preparing...")
        self.busy = True
        self.entry.configure(state="disabled")
        self.browse.configure(state="disabled")
        self.action.configure(text="Cancel", state="normal")
        threading.Thread(target=self.worker, args=(Path(raw),), daemon=True).start()

    def worker(self, folder: Path) -> None:
        try:
            from installer import Cancelled, install
        except ModuleNotFoundError as error:
            message = "Run: python -m pip install -r requirements.txt" if error.name == "brotli" else str(error)
            self.events.put(("error", message))
            return
        try:
            result = install(folder, True, True, self.push_progress, self.cancel)
        except Cancelled:
            self.events.put(("cancelled", "Cancelled"))
        except Exception as error:
            self.events.put(("error", str(error) or type(error).__name__))
        else:
            self.events.put(("done", result))

    def push_progress(self, text: str, value: float) -> None:
        self.events.put(("progress", (self.compact_status(text), value)))

    @staticmethod
    def compact_status(text: str) -> str:
        labels = {
            "Checking Windows compatibility...": "Checking system...",
            "Fetching the official manifest...": "Checking latest version...",
            "Verifying SHA-256 and package size...": "Verifying package...",
            "Decompressing package...": "Decompressing...",
            "Extracting application files...": "Extracting...",
            "Verifying the original executable signature...": "Checking signature...",
            "Locating the compatible patch...": "Locating patch...",
            "Writing the patched executable...": "Patching executable...",
            "Verifying the patched executable byte by byte...": "Verifying executable...",
            "Verifying existing installation...": "Checking existing files...",
            "Finalizing installation...": "Finalizing...",
        }
        return labels.get(text, text)

    def poll_events(self) -> None:
        for _ in range(256):
            try:
                kind, data = self.events.get_nowait()
            except queue.Empty:
                break

            if kind == "progress":
                text, value = data
                percent = max(self.progress.get(), min(100.0, value * 100))
                self.progress.set(percent)
                self.percent.set(f"{percent:.0f}%")
                if not self.cancel.is_set():
                    self.set_status(text)
                continue

            self.busy = False
            if self.closing:
                self.root.destroy()
                return

            if kind == "done":
                self.result = data
                self.progress.set(100)
                self.percent.set("100%")
                prefix = "Already installed" if data.reused else "Installed"
                self.set_status(f"{prefix} · {data.version}")
                self.action.configure(text="Launch", state="normal")
            else:
                self.progress.set(0)
                self.percent.set("0%")
                self.set_status("Cancelled" if kind == "cancelled" else "Installation failed")
                self.entry.configure(state="normal")
                self.browse.configure(state="normal")
                self.action.configure(text="Install" if kind == "cancelled" else "Retry", state="normal")
                if kind == "error":
                    messagebox.showerror("Installation failed", str(data), parent=self.root)
            self.action.focus_set()

        self.root.after(100, self.poll_events)

    def request_cancel(self) -> None:
        self.cancel.set()
        self.set_status("Cancelling...")
        self.action.configure(state="disabled")

    def close(self) -> None:
        if not self.busy:
            self.root.destroy()
        elif self.cancel.is_set() or messagebox.askyesno(
            "Cancel installation?", "Cancel the installation and close?", parent=self.root
        ):
            self.closing = True
            self.request_cancel()

    def launch(self) -> None:
        if self.result is None:
            return
        try:
            subprocess.Popen([str(self.result.executable)], cwd=self.result.directory)
        except OSError as error:
            messagebox.showerror("Unable to launch Phoenix", str(error), parent=self.root)
        else:
            self.root.destroy()


def main() -> None:
    root = tk.Tk()
    InstallerWindow(root)
    root.mainloop()


if __name__ == "__main__":
    main()
