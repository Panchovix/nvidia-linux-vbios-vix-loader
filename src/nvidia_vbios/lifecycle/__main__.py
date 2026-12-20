"""Internal hook/service entrypoint; top-level CLI integration belongs to root."""
from __future__ import annotations
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from .config import load_config
from .engine import CONFIG, STATE, Reconciler
from .security import LifecycleError, LockBusy, checked_path, json_write, token

DEFERRED = "VBIOS_DEFERRED: reconcile running; queued"
MAX_RECONCILE_PASSES = 3


@contextlib.contextmanager
def _pending_lock(directory: Path, boundary: Path = Path("/")):
    """Short-lived exclusive lock serializing pending/*.json writes and cleanup."""
    # PathChanged watches pending/. Closing a writable lock there would notify
    # the path unit even when a status pass found no events.
    checked_path(directory, boundary)
    lock_path = directory.parent / "pending.lock"
    checked_path(lock_path, boundary, missing=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        opened = os.fstat(fd)
        named = os.stat(lock_path, follow_symlinks=False)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.geteuid() or opened.st_mode & 0o022
                or opened.st_nlink != 1 or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)):
            raise LifecycleError("pending queue lock is untrusted or its inode was replaced")
        fcntl.flock(fd, fcntl.LOCK_EX)
        named = os.stat(lock_path, follow_symlinks=False)
        if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
            raise LifecycleError("pending queue lock inode changed before acquisition")
        yield
    finally:
        os.close(fd)


def _snapshot_pending(pending: Path) -> dict[str, tuple[int, int, bytes]]:
    if not pending.exists():
        return {}
    with _pending_lock(pending):
        snapshot = {}
        for event in pending.glob("*.json"):
            checked_path(event)
            info = event.lstat()
            snapshot[event.name] = (info.st_dev, info.st_ino, event.read_bytes())
        return snapshot


def _consume_pending(pending: Path, seen: dict[str, tuple[int, int, bytes]], *, target_kernel: str | None = None) -> bool:
    """Remove only unchanged events from `seen`; return True if newer events remain.

    When `target_kernel` is explicitly pinned (`--kernel`), only `<target_kernel>.json`
    was reconciled, so events for other kernels (or global `userspace.json`) are left
    untouched on disk even if they existed before this run.
    """
    if not pending.exists():
        return False
    target_name = f"{target_kernel}.json" if target_kernel else None
    with _pending_lock(pending):
        newer = False
        for event in pending.glob("*.json"):
            checked_path(event)
            if target_name is not None and event.name != target_name:
                continue
            info = event.lstat()
            current = (info.st_dev, info.st_ino, event.read_bytes())
            if seen.get(event.name) == current:
                event.unlink()
            else:
                newer = True
        return newer


def queue_event(action, kernel, root=Path("/"), operations=None):
    """Coalesce events without invoking builds inside an RPM transaction."""
    root = Path(root)
    token(kernel)
    if action not in ("add", "remove", "changed"):
        raise LifecycleError("invalid update event")
    config = root / CONFIG.lstrip("/")
    if not config.exists():
        return {"state": "not-enrolled"}
    profile = load_config(config, root, require_enabled=False)
    if not profile.raw["enabled"]:
        return {"state": "disabled"}
    directory = root / STATE.lstrip("/") / "pending"
    checked_path(directory, root, missing=True)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    event = {"action": action, "kernel": kernel, "queued": time.time()}
    with _pending_lock(directory, root):
        json_write(directory / (kernel + ".json"), event)
    if root == Path("/") or operations is not None:
        try:
            event["retained_default"] = Reconciler(root, operations).guard_default()
        except LockBusy:
            # A running reconcile owns the lock, for example while akmods runs a
            # nested package transaction for it. The queued event is already on
            # disk; that run, the path unit or the timer picks it up.
            event["deferred"] = True
    return event


def after_drift(worker, kernel, result):
    """Driver drift: register the exact upstream tag once, then build the override again."""
    from ..driver_update import DriverUpdate
    try:
        fetched = DriverUpdate(worker.root, worker.ops).auto_source(result["installed_driver"])
    except (LifecycleError, OSError) as exc:
        fetched = {"state": "failed", "error": str(exc)}
    if fetched.get("state") != "registered":
        return dict(result, source_fetch=fetched)
    # A failed build rolls back to the normal entry: the fail-safe again.
    return dict(worker.reconcile(kernel), source_fetch=fetched)


def kernel_key(kernel):
    # Fedora kernel-release numeric components; avoid lexical 6.9 > 6.10.
    return tuple((1, int(value)) if value.isdigit() else (0, value)
                 for value in re.findall(r"\d+|[^\d]+", kernel))


def installed_kernels(root=Path("/")):
    root = Path(root)
    configuration = root / CONFIG.lstrip("/")
    if configuration.exists():
        profile = load_config(configuration, root, require_enabled=False)
        if profile.raw.get("boot"):
            from .boot import BootAdapter
            adapter = BootAdapter(root, profile.raw)
            kernels = []
            for release in adapter.installed_kernels():
                try:
                    adapter.discover(release)
                except LifecycleError:
                    continue
                kernels.append(release)
            return sorted(kernels, key=kernel_key)
    directory = root / "usr/lib/modules"
    checked_path(directory, root)
    return sorted((path.name for path in directory.iterdir() if path.is_dir()
                   and (root / f"boot/vmlinuz-{path.name}").is_file()), key=kernel_key)


def main(argv=None, *, explicit=False):
    """`explicit`: a user command (`nvbios system ...`); the service of the timer, the path unit and the package
    hooks runs without it and skips a build that already failed with the same inputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    queue = sub.add_parser("queue")
    queue.add_argument("event", choices=("add", "remove", "changed"))
    queue.add_argument("kernel")
    sub.add_parser("guard")
    post = sub.add_parser("post-transaction")
    post.add_argument("--defer", action="store_true")
    reconcile = sub.add_parser("reconcile")
    reconcile.add_argument("--kernel")
    reconcile.add_argument("--dry-run", action="store_true")
    # Explicit only (`nvbios system setup`, or by hand after `disable`); hooks and the service never pass it.
    reconcile.add_argument("--select-default", action="store_true",
                           help="keep the normal entry of --kernel as the previous default and select the new build")
    args = parser.parse_args(argv)
    if args.action == "reconcile" and args.select_default and not args.kernel:
        parser.error("--select-default requires --kernel")
    try:
        if args.action == "queue":
            result = queue_event(args.event, args.kernel)
            if result.get("deferred"):
                print(DEFERRED, file=sys.stderr)
        elif args.action in ("guard", "post-transaction"):
            if not Path(CONFIG).exists():
                return 0
            profile = load_config(Path(CONFIG), require_enabled=False)
            if not profile.raw["enabled"]:
                return 0
            worker = Reconciler()
            if args.action == "post-transaction":
                event = queue_event("changed", "userspace", operations=worker.ops)
                if isinstance(event, dict) and event.get("deferred"):
                    # Starting the service synchronously here would wait on the
                    # running job, which may itself wait on this transaction.
                    print(DEFERRED, file=sys.stderr)
                    return 0
                if args.defer:
                    # Native package callbacks (DNF/APT/libalpm) still hold their parent lock.
                    # Start the service without waiting when systemd is running; otherwise
                    # the queued pending event is picked up on the next boot or timer run.
                    if Path("/run/systemd/system").exists():
                        worker.ops._run(["systemctl", "start", "--no-block", "nvidia-vbios-reconcile.service"])
                else:
                    worker.ops.start_reconcile()
                return 0
            result = {"retained_default": worker.guard_default()}
        else:
            worker = Reconciler()
            pending = Path(STATE) / "pending"
            passes = 0
            while True:
                passes += 1
                seen_pending = {} if args.dry_run else _snapshot_pending(pending)
                # Enumerate after the package transaction releases its lock. DNF, APT or
                # pacman may not have published the new normal entry when they queue us.
                deadline = time.monotonic() + 180
                delay = 0.5
                while True:
                    try:
                        platform = getattr(worker.ops, "platform", None)
                        if (not args.dry_run
                                and getattr(platform, "package_provider", "rpm") in ("rpm", "deb", "pacman")
                                and hasattr(worker.ops, "assert_transaction_idle")):
                            worker.ops.assert_transaction_idle()
                        kernels = installed_kernels()
                        if not kernels:
                            raise LifecycleError("no installed kernel with a supported normal boot entry found")
                        kernel = args.kernel or kernels[-1]
                        result = worker.reconcile(kernel, dry_run=args.dry_run, select_default=args.select_default,
                                                  automatic=not explicit)
                        break
                    except LifecycleError as exc:
                        platform = getattr(worker.ops, "platform", None)
                        if args.dry_run or getattr(platform, "package_provider", "rpm") not in ("rpm", "deb", "pacman") or "lock busy" not in str(exc) or time.monotonic() >= deadline:
                            raise
                        time.sleep(delay)
                        delay = min(delay * 2, 5)
                if not args.dry_run and result.get("state") == "driver-drift":
                    result = after_drift(worker, kernel, result)
                if args.dry_run:
                    break
                newer_events = _consume_pending(pending, seen_pending, target_kernel=args.kernel)
                # Re-run in-process (bounded) rather than calling `systemctl start --no-block`
                # on our own active Type=oneshot unit (which systemd merges as a no-op).
                # Explicit `--kernel` runs only once so unrelated kernel events remain queued.
                # Any events still arriving after MAX_RECONCILE_PASSES stay on disk for the timer.
                if not newer_events or args.kernel or passes >= MAX_RECONCILE_PASSES:
                    break
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (LifecycleError, OSError, ImportError) as exc:
        print(f"VBIOS_BLOCKED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
