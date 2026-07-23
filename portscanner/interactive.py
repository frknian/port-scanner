"""Interactive shell for the port scanner.

Built on the standard-library ``cmd`` module: command history (in-memory
plus a persistent readline history file), tab completion for commands
and sub-commands, and full reuse of the regular CLI scan pipeline.
"""

from __future__ import annotations

import argparse
import cmd
import shlex
from pathlib import Path

from . import __version__
from .cli import _collect_targets, build_parser, execute

HISTORY_FILE = Path.home() / ".portscanner_history"
HISTORY_LENGTH = 1000

# name -> (scan options, description)
PROFILES: dict[str, tuple[str, str]] = {
    "quick": ("--top-ports 100", "Top 100 most common ports (fast)"),
    "web": ("-p 80,443,8000,8008,8080,8081,8443,8888 -sV",
            "Common web ports with service detection"),
    "full": ("-p 1-65535", "All 65535 TCP ports (slow)"),
    "stealth": ("--syn --top-ports 1000",
                "SYN half-open scan, top 1000 ports (needs root)"),
    "udp": ("--udp --top-ports 50", "Top 50 UDP services"),
}


class PortScannerShell(cmd.Cmd):
    """Interactive command shell (``portscanner>``)."""

    intro = (
        f"portscanner {__version__} — interactive mode\n"
        "Only scan systems you own or have permission to test.\n"
        "Type 'help' for available commands, 'exit' to quit."
    )
    prompt = "portscanner> "

    def __init__(self) -> None:
        super().__init__()
        self.targets: list[str] = []
        self.reports: list[str] = []
        self._history: list[str] = []

    # ------------------------------------------------------------------
    # cmd plumbing
    # ------------------------------------------------------------------

    def emptyline(self) -> None:
        """Do nothing on an empty line (default would repeat last command)."""

    def precmd(self, line: str) -> str:
        if line.strip():
            self._history.append(line)
        return line

    def default(self, line: str) -> None:
        print(f"Unknown command: {line.split()[0]!r}. Type 'help'.")

    # ------------------------------------------------------------------
    # commands
    # ------------------------------------------------------------------

    def do_scan(self, arg: str) -> None:
        """Scan a target with the regular CLI options.

        Example: scan scanme.nmap.org -p 1-1024 -sV -oJ results.json
        """
        argv = shlex.split(arg)
        if not argv:
            print("Usage: scan <target> [options]  (see: help scan)")
            return
        if "--interactive" in argv:
            print("Already running in interactive mode.")
            return
        try:
            args = build_parser().parse_args(argv)
        except SystemExit:
            return  # argparse already printed the error/usage text
        if execute(args) == 0:
            self._remember(args)

    def do_history(self, arg: str) -> None:
        """Show the commands entered during this session."""
        if not self._history:
            print("No commands yet.")
            return
        for number, line in enumerate(self._history, 1):
            print(f"  {number:>3}  {line}")

    def do_profiles(self, arg: str) -> None:
        """List scan profiles, or run one: profiles <name> <target>."""
        parts = shlex.split(arg)
        if not parts:
            print("Available scan profiles:\n")
            width = max(len(name) for name in PROFILES)
            for name, (options, description) in PROFILES.items():
                print(f"  {name:<{width}}  {description}")
                print(f"  {'':<{width}}  options: {options}")
            print("\nRun one with: profiles <name> <target>")
            return
        profile = PROFILES.get(parts[0])
        if profile is None:
            print(f"Unknown profile: {parts[0]!r}. "
                  "Type 'profiles' to list them.")
            return
        if len(parts) < 2:
            print(f"Usage: profiles {parts[0]} <target>")
            return
        options, _description = profile
        self.do_scan(" ".join([options, *parts[1:]]))

    def do_show(self, arg: str) -> None:
        """Show session data: show reports | show targets."""
        topic = arg.strip().lower()
        if topic == "reports":
            self._show_list("Generated reports", self.reports)
        elif topic == "targets":
            self._show_list("Scanned targets", self.targets)
        else:
            print("Usage: show reports | show targets")

    def do_clear(self, arg: str) -> None:
        """Clear the terminal screen."""
        print("\033[2J\033[H", end="")

    def do_exit(self, arg: str) -> bool:
        """Exit the interactive shell."""
        print("Goodbye.")
        return True

    def do_quit(self, arg: str) -> bool:
        """Alias for exit."""
        return self.do_exit(arg)

    def do_EOF(self, arg: str) -> bool:
        """Exit on Ctrl-D."""
        print()
        return self.do_exit(arg)

    # ------------------------------------------------------------------
    # tab completion
    # ------------------------------------------------------------------

    def complete_show(self, text: str, line: str,
                      begidx: int, endidx: int) -> list[str]:
        return [c for c in ("reports", "targets") if c.startswith(text)]

    def complete_profiles(self, text: str, line: str,
                          begidx: int, endidx: int) -> list[str]:
        return [name for name in PROFILES if name.startswith(text)]

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _show_list(label: str, items: list[str]) -> None:
        if not items:
            print(f"{label}: none this session.")
            return
        print(f"{label}:")
        for item in items:
            print(f"  {item}")

    def _remember(self, args: argparse.Namespace) -> None:
        """Record targets and report files of a successful scan."""
        try:
            targets = _collect_targets(args)
        except (ValueError, OSError):
            targets = list(args.targets)
        for target in targets:
            if target not in self.targets:
                self.targets.append(target)
        for path in (args.output_json, args.output_csv, args.output_txt,
                     args.output_xml, args.output_html):
            if path and path not in self.reports:
                self.reports.append(path)


def start_interactive_shell() -> None:
    """Run the shell with persistent readline history (when available)."""
    readline = _load_history()
    try:
        PortScannerShell().cmdloop()
    finally:
        _save_history(readline)


def _load_history():
    """Import readline and load the history file; None if unavailable."""
    try:
        import readline
    except ImportError:
        return None
    try:
        if HISTORY_FILE.exists():
            readline.read_history_file(HISTORY_FILE)
    except OSError:
        pass
    return readline


def _save_history(readline) -> None:
    if readline is None:
        return
    try:
        readline.set_history_length(HISTORY_LENGTH)
        readline.write_history_file(HISTORY_FILE)
    except OSError:
        pass
