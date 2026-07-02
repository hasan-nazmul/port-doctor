#!/usr/bin/env python3
"""Port Doctor: a small CLI for tracking and freeing up local dev ports."""

import argparse
import json
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import List, Optional

import psutil

# Store reservations in the user's home directory.
CONFIG_FILE = Path.home() / ".port-doctor.json"
COMMON_DEV_PORTS = {
    3000,
    3001,
    4200,
    4321,
    5000,
    5173,
    5432,
    5601,
    5678,
    8000,
    8001,
    8080,
    8081,
    8787,
    8888,
}
SYSTEM_PROCESS_NAMES = {
    "airportd",
    "cfprefsd",
    "controlcenter",
    "coreaudiod",
    "discoveryd",
    "dock",
    "kernel_task",
    "launchd",
    "mdnsresponder",
    "notificationcenter",
    "spotify",
    "windowserver",
}


# --------------------------------------------------------------------------
# Persistence
# --------------------------------------------------------------------------

def load_reservations() -> dict:
    """Load reserved ports from the config file."""
    if not CONFIG_FILE.exists():
        return {}
    try:
        with open(CONFIG_FILE, "r") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError("top-level JSON must be an object")
        return data
    except (json.JSONDecodeError, ValueError):
        print(f"Warning: {CONFIG_FILE} contains invalid data; ignoring it.")
        return {}
    except OSError as e:
        print(f"Error: could not read {CONFIG_FILE}: {e}")
        sys.exit(1)


def save_reservations(reservations: dict) -> None:
    """Save reserved ports to the config file."""
    try:
        with open(CONFIG_FILE, "w") as f:
            json.dump(reservations, f, indent=4)
    except OSError as e:
        print(f"Error: could not write to {CONFIG_FILE}: {e}")
        sys.exit(1)


# --------------------------------------------------------------------------
# Port scanning
# --------------------------------------------------------------------------

def get_listening_processes() -> tuple:
    """
    Scan every process for listening INET sockets.

    Returns (listening, skipped):
      listening -- {port: psutil.Process}
      skipped   -- number of processes that couldn't be inspected (permissions)

    Walks processes one at a time instead of using the one-shot
    psutil.net_connections(), so a permission error reading one process
    (common for other users'/system processes on macOS, Linux and Windows)
    only excludes that process instead of aborting the whole scan.
    """
    listening = {}
    skipped = 0

    # psutil >= 6.0 renamed Process.connections() to net_connections().
    # Support both so this still works on older psutil installs.
    method_name = "net_connections" if hasattr(psutil.Process, "net_connections") else "connections"

    for proc in psutil.process_iter():
        try:
            conns = getattr(proc, method_name)(kind="inet")
        except psutil.AccessDenied:
            skipped += 1
            continue
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue

        for conn in conns:
            if conn.status == psutil.CONN_LISTEN and conn.laddr:
                listening[conn.laddr.port] = proc

    return listening, skipped


def get_process_on_port(port: int):
    """Return the psutil.Process listening on `port`, or None if it's free (or inaccessible)."""
    listening, _ = get_listening_processes()
    return listening.get(port)


def safe_proc_name(proc: psutil.Process) -> Optional[str]:
    try:
        return proc.name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


def safe_proc_cmdline(proc: psutil.Process) -> List[str]:
    try:
        return proc.cmdline()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return []


def safe_proc_open_files(proc: psutil.Process) -> List[str]:
    try:
        return [str(open_file.path) for open_file in proc.open_files()]
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return []


def classify_process(proc_name: Optional[str], cmdline: List[str]) -> List[str]:
    """Infer a friendly framework/container label from a process name and argv."""
    lowered_cmdline = [part.lower() for part in cmdline]
    joined_cmdline = " ".join(lowered_cmdline)
    labels: List[str] = []

    if proc_name in {"docker-proxy", "com.docker.backend"} or "docker-proxy" in joined_cmdline:
        labels.append("Docker")

    if any("next" in part for part in lowered_cmdline):
        labels.append("Next.js")
    elif any("vite" in part for part in lowered_cmdline):
        labels.append("Vite")
    elif any("nodemon" in part for part in lowered_cmdline):
        labels.append("nodemon")
    elif "webpack-dev-server" in joined_cmdline:
        labels.append("webpack-dev-server")

    if "manage.py" in joined_cmdline and "runserver" in joined_cmdline:
        labels.append("Django")
    elif any("uvicorn" in part for part in lowered_cmdline):
        labels.append("FastAPI/Uvicorn")
    elif any("gunicorn" in part for part in lowered_cmdline):
        labels.append("Gunicorn")
    elif "flask" in joined_cmdline:
        labels.append("Flask")
    elif "streamlit" in joined_cmdline:
        labels.append("Streamlit")

    if "docker" in joined_cmdline and "Docker" not in labels:
        labels.append("Docker")

    return list(dict.fromkeys(labels))


def cmdline_has_token(cmdline: List[str], token: str) -> bool:
    return any(
        part == token or part.startswith(f"{token}=") or part.startswith(f"{token}:")
        for part in cmdline
    )


def process_label(proc: psutil.Process) -> str:
    """Human-readable label for a process, tolerant of it having disappeared or being restricted."""
    proc_name = safe_proc_name(proc)
    if proc_name is None:
        return f"PID {proc.pid}"

    labels = classify_process(proc_name, safe_proc_cmdline(proc))
    suffix = f" [{', '.join(labels)}]" if labels else ""
    return f"'{proc_name}' (PID: {proc.pid}){suffix}"


def is_system_background_process(proc: psutil.Process) -> bool:
    proc_name = safe_proc_name(proc)
    if not proc_name:
        return False
    if proc_name.lower() in SYSTEM_PROCESS_NAMES:
        return True

    joined_cmdline = " ".join(safe_proc_cmdline(proc)).lower()
    return any(token in joined_cmdline for token in ("mdns", "spotlight", "backupd", "com.apple", "launchservices"))


def is_dev_process(proc: psutil.Process, port: int) -> bool:
    if port in COMMON_DEV_PORTS:
        return True
    if is_system_background_process(proc):
        return False

    proc_name = safe_proc_name(proc)
    cmdline = safe_proc_cmdline(proc)
    if classify_process(proc_name, cmdline):
        return True

    joined_cmdline = " ".join(cmdline).lower()
    return (
        cmdline_has_token(cmdline, "dev")
        or cmdline_has_token(cmdline, "serve")
        or cmdline_has_token(cmdline, "watch")
        or cmdline_has_token(cmdline, "runserver")
        or any(token in joined_cmdline for token in ("uvicorn", "vite", "next"))
    )


def expand_port_specs(port_specs: Iterable[str]) -> List[int]:
    """Expand positional port specs like 3000 3001 3000-3003 into unique port numbers."""
    ports: List[int] = []
    seen: set[int] = set()

    for spec in port_specs:
        for token in spec.split():
            if "-" in token:
                start_text, end_text = token.split("-", 1)
                start = port_type(start_text)
                end = port_type(end_text)
                if end < start:
                    raise argparse.ArgumentTypeError(f"invalid port range '{token}': end must be >= start")
                values = range(start, end + 1)
            else:
                values = (port_type(token),)

            for port in values:
                if port not in seen:
                    seen.add(port)
                    ports.append(port)

    return ports


def tail_file(path: str, lines: int = 50) -> List[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            content = handle.readlines()
        return content[-lines:]
    except OSError:
        return []


def port_type(value: str) -> int:
    """argparse `type=` helper: parses and range-checks a port number."""
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' is not a valid integer")
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port must be between 1 and 65535 (got {port})")
    return port


def confirm(prompt: str) -> bool:
    """Ask a yes/no question. Missing input (e.g. a non-interactive session) counts as 'no'."""
    try:
        return input(f"{prompt} [y/N] ").strip().lower() == "y"
    except EOFError:
        return False


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_list(args: argparse.Namespace) -> None:
    """List all reserved ports and their current status."""
    reservations = load_reservations()

    print("\n--- Port Reservations ---")
    if not reservations:
        print("No ports currently reserved.")
    else:
        listening, _ = get_listening_processes()
        for port_str in sorted(reservations, key=int):
            task = reservations[port_str]
            proc = listening.get(int(port_str))
            status = f"IN USE by {process_label(proc)}" if proc else "FREE"
            print(f"Port {port_str:<5} | Task: {task:<20} | Status: {status}")
    print("-------------------------\n")


def cmd_reserve(args: argparse.Namespace) -> None:
    """Reserve a port for a specific task."""
    reservations = load_reservations()
    port_str = str(args.port)

    existing = reservations.get(port_str)
    if existing and existing != args.task and not args.force:
        if not confirm(f"Port {args.port} is already reserved for '{existing}'. Overwrite with '{args.task}'?"):
            print("Aborted.")
            return

    reservations[port_str] = args.task
    save_reservations(reservations)
    print(f"Success: Port {args.port} reserved for '{args.task}'.")


def cmd_unreserve(args: argparse.Namespace) -> None:
    """Remove a port reservation."""
    reservations = load_reservations()
    port_str = str(args.port)

    if port_str in reservations:
        del reservations[port_str]
        save_reservations(reservations)
        print(f"Success: Port {args.port} is no longer reserved.")
    else:
        print(f"Port {args.port} was not reserved.")


def cmd_free(args: argparse.Namespace) -> None:
    """Kill whatever process is listening on the specified port."""
    ports = expand_port_specs(args.ports)
    if not ports:
        print("No valid ports supplied.")
        return

    for port in ports:
        proc = get_process_on_port(port)

        if not proc:
            print(f"Port {port} is already free.")
            continue

        label = process_label(proc)

        if args.dry_run:
            print(f"Would kill {label} on port {port}.")
            continue

        if not args.yes and not confirm(f"Kill {label} on port {port}?"):
            print("Aborted.")
            continue

        try:
            proc.terminate()
            proc.wait(timeout=3)
            print(f"Success: Freed port {port} (killed {label}).")
        except psutil.NoSuchProcess:
            print(f"Success: Freed port {port} ({label} had already exited).")
        except psutil.AccessDenied:
            print(f"Error: permission denied to kill {label}. Try running as Administrator/root.")
        except psutil.TimeoutExpired:
            try:
                proc.kill()
                print(f"Success: Force-killed {label} on port {port}.")
            except psutil.NoSuchProcess:
                print(f"Success: Freed port {port} ({label} exited during shutdown).")
            except psutil.AccessDenied:
                print(f"Error: permission denied to force-kill {label}.")


def cmd_logs(args: argparse.Namespace) -> None:
    """Best-effort tail of a process's redirected log files."""
    proc = get_process_on_port(args.port)

    if not proc:
        print(f"Port {args.port} is already free.")
        return

    label = process_label(proc)
    candidates = []
    for path in safe_proc_open_files(proc):
        lowered = path.lower()
        if lowered.endswith((".log", ".out", ".err", ".txt")) or "log" in lowered:
            candidates.append(path)

    for value in safe_proc_cmdline(proc):
        expanded = Path(value).expanduser()
        if expanded.exists() and expanded.is_file():
            candidates.append(str(expanded))

    unique_candidates = list(dict.fromkeys(candidates))
    if not unique_candidates:
        print(f"No readable log file or redirected output found for {label} on port {args.port}.")
        return

    print(f"--- Logs for {label} on port {args.port} ---")
    for path in unique_candidates:
        lines = tail_file(path, lines=args.lines)
        if not lines:
            continue
        print(f"[{path}]")
        for line in lines:
            print(line.rstrip("\n"))
        print()

    print("----------------------------------------")


def cmd_active(args: argparse.Namespace) -> None:
    """Scan and list all currently listening ports on the system."""
    print(f"\n{'--- Dev Listening Ports ---' if args.dev else '--- All Active Listening Ports ---'}")
    listening, skipped = get_listening_processes()

    if args.dev:
        listening = {port: proc for port, proc in listening.items() if is_dev_process(proc, port)}

    if not listening:
        print("No listening ports detected.")
    else:
        for port in sorted(listening):
            print(f"Port {port:<5} | IN USE by {process_label(listening[port])}")

    if skipped:
        print(f"\n({skipped} process(es) couldn't be inspected due to permissions; "
              f"run with sudo/Administrator to see those too.)")
    print("----------------------------------\n")


# --------------------------------------------------------------------------
# CLI wiring
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Port Doctor: A CLI tool to manage and reserve local ports.")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    p_list = subparsers.add_parser("list", help="List all reserved ports and their status")
    p_list.set_defaults(func=cmd_list)

    p_reserve = subparsers.add_parser("reserve", help="Reserve a port for a task")
    p_reserve.add_argument("port", type=port_type, help="The port number to reserve (1-65535)")
    p_reserve.add_argument("task", type=str, help="Description of the task/tool (e.g., 'Claude Code')")
    p_reserve.add_argument("-f", "--force", action="store_true", help="Overwrite an existing reservation without asking")
    p_reserve.set_defaults(func=cmd_reserve)

    p_unreserve = subparsers.add_parser("unreserve", help="Remove a port reservation")
    p_unreserve.add_argument("port", type=port_type, help="The port number to unreserve")
    p_unreserve.set_defaults(func=cmd_unreserve)

    p_free = subparsers.add_parser("free", help="Kill the process using a specific port")
    p_free.add_argument("ports", nargs="+", help="One or more ports, or port ranges like 3000-3005")
    p_free.add_argument("-y", "--yes", action="store_true", help="Don't ask for confirmation before killing")
    p_free.add_argument("--dry-run", action="store_true", help="Show what would be killed without terminating anything")
    p_free.set_defaults(func=cmd_free)

    p_active = subparsers.add_parser("active", help="Scan and list all currently listening ports")
    p_active.add_argument("--dev", action="store_true", help="Show only development-oriented ports and processes")
    p_active.set_defaults(func=cmd_active)

    p_logs = subparsers.add_parser("logs", help="Best-effort tail of a process's log output")
    p_logs.add_argument("port", type=port_type, help="The port number whose process logs you want to inspect")
    p_logs.add_argument("-n", "--lines", type=port_type, default=50, help="How many lines to show from the end of each log file")
    p_logs.set_defaults(func=cmd_logs)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if hasattr(args, "func"):
        try:
            args.func(args)
        except KeyboardInterrupt:
            print("\nAborted.")
            sys.exit(130)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()