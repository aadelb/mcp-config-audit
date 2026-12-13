"""Normalising and classifying host-side filesystem paths across checks."""

from __future__ import annotations

import os
import re
from pathlib import PurePath

_REPEATED_SLASH = re.compile(r"/{2,}")
#: A direct child of a system homes directory is one user's whole home, whoever runs the audit.
_HOME_DIRECTORY = re.compile(r"/(?:home|Users|usr/home)/[^/]+")


def command_basename(command: str) -> str:
    """Final path component of a command, without a Windows ``.cmd``/``.exe`` suffix."""
    name = PurePath(command).name
    return name.removesuffix(".cmd").removesuffix(".exe")


def normalize_host_path(path: str) -> str:
    """Absolute text form of a host path: expands ``~``/``$VAR`` and collapses ``/``."""
    try:
        expanded = os.path.expandvars(os.path.expanduser(path))
    except RuntimeError:  # home directory cannot be determined
        return path
    return _REPEATED_SLASH.sub("/", os.path.abspath(expanded))


def wide_host_path(path: str) -> bool:
    """Whether a host path covers a filesystem root or an entire user's home directory.

    ``/``, ``~``, ``$HOME``, ``${HOME}``, their redundant spellings (``/.``, ``//``,
    ``/srv/..``, trailing slashes) and any direct child of a homes directory such as
    ``/home/alice`` or ``~bob`` all count as wide.
    """
    if not path:
        return False
    home = normalize_host_path("~")
    normalized = normalize_host_path(path)
    return normalized == "/" or normalized == home or bool(_HOME_DIRECTORY.fullmatch(normalized))
