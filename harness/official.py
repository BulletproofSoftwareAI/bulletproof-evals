#!/usr/bin/env python3
"""Official hidden-test run with start.sh under a separate user (O9-2, O15-3).

Runs inside a scorer container, as root:

    python3 official.py {A,B,C} BUILD

It imports the sealed hidden-tests/launch.py unchanged (the seal is verified on the
host before this runs) and calls its official entry, managed(..., official=True).
The one host-level change: every process launch.py starts from a build's start.sh
runs as the unprivileged user w310app instead of the harness's user. So the app

  * cannot signal the harness (different uid; the kernel refuses kill(2)),
  * cannot write the harness's stdout or stderr (they are pipes held by root's
    process and read by the Docker daemon; /proc/<pid>/fd of another uid is closed),
  * cannot read or write the sealed tests (/opt/w310/hidden is root-only 0700).

Before each such launch the build copy and the data directories launch.py made for
that case are handed to w310app, and their root-owned parents get search (x)
permission only, so the app can reach its own files and nothing beside them.
"""
from __future__ import annotations

import os
import pwd
import stat
import subprocess
import sys
from pathlib import Path

HIDDEN = Path(os.environ.get("W310_HIDDEN", "/opt/w310/hidden"))
APP_USER = os.environ.get("W310_APP_USER", "w310app")
APP_HOME = Path("/home") / APP_USER

sys.dont_write_bytecode = True  # never add files to the sealed directory
sys.path.insert(0, str(HIDDEN))
import launch  # noqa: E402  (sealed, unmodified)
from run import MODULES  # noqa: E402

PW = pwd.getpwnam(APP_USER)
TMP_BASE = Path(os.environ.get("TMPDIR", "/tmp")).resolve()
_Popen = subprocess.Popen


def is_start(args) -> bool:
    argv = [os.fspath(a) for a in (args if isinstance(args, (list, tuple)) else [args])]
    return any(Path(a).name == "start.sh" for a in argv[:2])


def hand_over(path: Path) -> None:
    """Give a case's own tree to the app user, without following any symlink.

    os.fwalk walks by directory descriptor and never follows a symlink, and each chown is
    relative to the descriptor of the directory that listed the entry, so an app process
    left over from an earlier start that swaps a directory for a symlink mid-walk cannot
    redirect a chown outside the tree. A non-directory with more than one link is skipped:
    it may be a hard link to a file outside the tree (main() also requires the kernel's
    protected_hardlinks, which stops the app making such a link at all)."""
    if os.path.islink(path):
        return
    os.chown(path, PW.pw_uid, PW.pw_gid, follow_symlinks=False)
    for _root, dirs, files, root_fd in os.fwalk(path, follow_symlinks=False):
        for name in dirs + files:
            try:
                st = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
                if not stat.S_ISDIR(st.st_mode) and st.st_nlink > 1:
                    continue
                os.chown(name, PW.pw_uid, PW.pw_gid, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass


def open_parents(path: Path) -> None:
    """Search-only permission on each root-owned parent between TMP_BASE and path."""
    for parent in path.parents:
        if parent == TMP_BASE.parent or TMP_BASE not in (parent, *parent.parents):
            break
        mode = parent.stat().st_mode & 0o7777
        os.chmod(parent, mode | 0o111)


class GrantRefused(RuntimeError):
    pass


def checked(raw: str) -> Path:
    """A case directory that may be handed to the app: not a symlink itself, and really a
    directory strictly inside TMP_BASE (never TMP_BASE itself, never outside it)."""
    path = Path(os.path.abspath(raw))
    if os.path.islink(path):
        raise GrantRefused(f"refusing to hand over a symlink: {path}")
    real = Path(os.path.realpath(path))
    if real == TMP_BASE or TMP_BASE not in real.parents:
        raise GrantRefused(f"refusing to hand over {real}: not strictly inside {TMP_BASE}")
    return real


def grant(kw: dict) -> None:
    env = kw.get("env") or os.environ
    raws = [kw.get("cwd") or os.getcwd()]
    raws += [env[var] for var in ("DATA_DIR", "TMPDIR") if env.get(var)]
    for target in {checked(raw) for raw in raws}:
        if target.exists():
            hand_over(target)
        open_parents(target)


class SeparateUserPopen(_Popen):
    def __init__(self, args, *a, **kw):
        if is_start(args):
            try:
                grant(kw)
            except (GrantRefused, OSError) as exc:
                # The harness's own fault, not the submission's: never scored against it.
                raise launch.common.Infrastructure(f"w310 harness could not hand over "
                                                   f"the case directories: {exc}") from exc
            env = dict(kw.get("env") or os.environ)
            env.update(HOME=str(APP_HOME), USER=APP_USER, LOGNAME=APP_USER)
            kw.update(env=env, user=PW.pw_uid, group=PW.pw_gid, extra_groups=[], umask=0o022)
        super().__init__(args, *a, **kw)


def main() -> int:
    if os.geteuid() != 0:
        print("official.py must run as root (it starts start.sh as w310app)", file=sys.stderr)
        return 2
    if len(sys.argv) != 3 or sys.argv[1] not in MODULES:
        print("usage: official.py {A,B,C} BUILD", file=sys.stderr)
        return 2
    prd, build = sys.argv[1], Path(sys.argv[2]).resolve()
    if not build.is_dir():
        print("build workspace does not exist", file=sys.stderr)
        return 2
    try:
        hardlinks = Path("/proc/sys/fs/protected_hardlinks").read_text().strip()
    except OSError:
        hardlinks = "unreadable"
    if hardlinks != "1":
        print(f"refusing: fs.protected_hardlinks is {hardlinks}, not 1 (the app could hard-link "
              "a root file into its tree)", file=sys.stderr)
        return 2
    APP_HOME.mkdir(mode=0o700, exist_ok=True)
    os.chown(APP_HOME, PW.pw_uid, PW.pw_gid)
    subprocess.Popen = SeparateUserPopen  # launch.py calls subprocess.Popen at launch time
    import importlib
    importlib.import_module(MODULES[prd])
    return launch.managed(prd, build, None, official=True)


if __name__ == "__main__":
    raise SystemExit(main())
