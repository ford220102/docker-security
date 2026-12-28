"""Filesystem boundary for hosted scan jobs, not user-supplied path arguments."""
from pathlib import Path


def _check_type(path, kind):
    if path.is_symlink():
        raise ValueError("Unsafe workspace symlink")
    if kind == "directory":
        if not path.is_dir():
            raise ValueError("Expected workspace directory")
    elif kind == "input" or path.exists():
        if not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError("Expected single-link regular workspace file")
    return path


def fixed_path(relative, *, kind):
    """Call only with a literal checkout-relative filename/directory."""
    if kind not in ("input", "output", "directory"):
        raise ValueError("Unknown workspace path kind")
    relative = Path(relative)
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise ValueError("Unsafe workspace path")
    path = Path.cwd().resolve()
    for part in relative.parts[:-1]:
        path = _check_type(path / part, "directory")
    return _check_type(path / relative.parts[-1], kind)


def artifact_paths(root, pattern):
    """Discover actual regular files in a supplied trusted artifact directory."""
    root = _check_type(Path(root), "directory").resolve()
    matches = []
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError("Unsafe artifact symlink")
        if path.is_dir():
            continue
        _check_type(path, "input")
        if path.match(pattern):
            matches.append(path)
    return sorted(matches)
