"""~/.auroskydive holds the brain's control socket, so it must stay private (0700)."""

import os
import subprocess
import sys

import pytest

import auroskydive.server as server
from auroskydive.server import socket_path
from auroskydive.tasks import TaskStore


posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits and groups only")


def mode(path):
    return path.stat().st_mode & 0o777


def assert_private_dir(path):
    if sys.platform == "win32":
        from auroskydive.providers import windows_trust

        assert windows_trust.is_private(path)
    else:
        assert mode(path) == 0o700


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    if sys.platform == "win32":
        monkeypatch.setenv("USERPROFILE", str(tmp_path))  # Path.home() reads USERPROFILE on Windows
    return tmp_path


def test_task_store_creates_a_private_data_dir(home):
    TaskStore(home / ".auroskydive" / "tasks.sqlite").close()
    assert_private_dir(home / ".auroskydive")


def test_cli_then_brain_works_on_a_fresh_home(home):
    TaskStore(home / ".auroskydive" / "tasks.sqlite").close()
    suffix = "json" if sys.platform == "win32" else "sock"
    assert socket_path(8765) == home / ".auroskydive" / f"control-8765.{suffix}"


def test_brain_tightens_a_dir_others_could_only_read(home):
    d = home / ".auroskydive"
    if sys.platform == "win32":
        from auroskydive.providers import windows_trust

        windows_trust.create_private_dir(d)
        # Users may read and execute the folder, but nobody else may write to it.
        subprocess.run(["icacls", str(d), "/grant", "*S-1-5-32-545:(OI)(CI)(RX)"], check=True, capture_output=True)
        assert not windows_trust.is_private(d)
        socket_path(8765)
        assert windows_trust.is_private(d)
        return
    d.mkdir(mode=0o755)
    d.chmod(0o755)
    socket_path(8765)
    assert mode(d) == 0o700


UNSAFE_GRANTS = ["*S-1-5-32-545:(OI)(CI)(M)", "*S-1-1-0:(OI)(CI)(F)", "*S-1-5-11:(OI)(CI)(W)"]
UNSAFE_MODES = [0o775, 0o777, 0o757]


@pytest.mark.parametrize("unsafe", UNSAFE_GRANTS if sys.platform == "win32" else UNSAFE_MODES)
def test_brain_still_refuses_a_dir_others_could_write(home, unsafe, monkeypatch):
    monkeypatch.setattr(server, "is_private_group", lambda gid: False)  # a group other people are in
    d = home / ".auroskydive"
    d.mkdir()
    if sys.platform == "win32":
        from auroskydive.providers import windows_trust

        subprocess.run(["icacls", str(d), "/grant", unsafe], check=True, capture_output=True)
        with pytest.raises(PermissionError):
            socket_path(8765)
        assert not windows_trust.is_private(d)
        return
    d.chmod(unsafe)
    with pytest.raises(PermissionError):
        socket_path(8765)
    assert mode(d) == unsafe


@posix_only
def test_brain_starts_after_a_command_made_the_dir_under_umask_002(home, monkeypatch):
    """Debian, Ubuntu and Fedora log users in with umask 002 and a group only they are in.
    `speech-model install` then makes ~/.auroskydive 0775 as a parent of the models
    folder: group-writable, but by nobody else, so the brain tightens it and starts."""
    monkeypatch.setattr(server, "is_private_group", lambda gid: True)
    old = os.umask(0o002)
    try:
        (home / ".auroskydive" / "models" / "whisper-small").mkdir(parents=True)
    finally:
        os.umask(old)
    assert mode(home / ".auroskydive") == 0o775
    assert socket_path(8765) == home / ".auroskydive" / "control-8765.sock"
    assert mode(home / ".auroskydive") == 0o700


@posix_only
def test_brain_refuses_a_world_writable_dir_whatever_its_group(home, monkeypatch):
    monkeypatch.setattr(server, "is_private_group", lambda gid: True)
    (home / ".auroskydive").mkdir()
    (home / ".auroskydive").chmod(0o777)
    with pytest.raises(PermissionError):
        socket_path(8765)
    assert mode(home / ".auroskydive") == 0o777
