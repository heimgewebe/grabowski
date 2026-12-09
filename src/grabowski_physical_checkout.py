from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any


SCHEMA_VERSION = 1
KIND = "grabowski.physical_checkout_identity"
MAX_POINTER_BYTES = 64 * 1024


class PhysicalCheckoutIdentityError(RuntimeError):
    """The checkout's filesystem identity could not be observed safely."""


class HistoricalDeviceRemapUnproven(PhysicalCheckoutIdentityError):
    """A coherent historical device change lacks an original stable witness."""


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _absolute_lexical(path: str | os.PathLike[str]) -> Path:
    value = os.fspath(path)
    if "\x00" in value:
        raise PhysicalCheckoutIdentityError("checkout path contains a NUL byte")
    return Path(os.path.abspath(value))


def _directory_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )


def _file_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )


def _same_node(left: os.stat_result, right: os.stat_result) -> bool:
    return (
        left.st_dev,
        left.st_ino,
        left.st_mode,
    ) == (
        right.st_dev,
        right.st_ino,
        right.st_mode,
    )


def _same_file_snapshot(left: os.stat_result, right: os.stat_result) -> bool:
    return (
        left.st_dev,
        left.st_ino,
        left.st_mode,
        left.st_size,
        left.st_mtime_ns,
        left.st_ctime_ns,
    ) == (
        right.st_dev,
        right.st_ino,
        right.st_mode,
        right.st_size,
        right.st_mtime_ns,
        right.st_ctime_ns,
    )


def _identity(path: Path, metadata: os.stat_result) -> dict[str, Any]:
    return {
        "path": str(path),
        "device": metadata.st_dev,
        "inode": metadata.st_ino,
    }


def _stable_btrfs_witness(descriptor: int) -> dict[str, Any] | None:
    """Observe the Btrfs filesystem UUID and object handle on an open fd."""
    if not sys.platform.startswith("linux"):
        return None
    import ctypes
    import fcntl

    class FileHandle(ctypes.Structure):
        _fields_ = [
            ("handle_bytes", ctypes.c_uint),
            ("handle_type", ctypes.c_int),
            ("data", ctypes.c_ubyte * 128),
        ]

    try:
        fs_info = bytearray(1024)
        # BTRFS_IOC_FS_INFO: struct btrfs_ioctl_fs_info_args (1024 bytes).
        fcntl.ioctl(descriptor, 0x8400941F, fs_info, True)
        function = ctypes.CDLL(None, use_errno=True).name_to_handle_at
        function.argtypes = [
            ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_int), ctypes.c_int,
        ]
        function.restype = ctypes.c_int
        handle = FileHandle()
        handle.handle_bytes = 128
        mount_id = ctypes.c_int()
        # AT_FDCWD, AT_SYMLINK_FOLLOW: the procfs link of the held fd.
        if function(
            -100, f"/proc/self/fd/{descriptor}".encode(),
            ctypes.byref(handle), ctypes.byref(mount_id), 0x400,
        ) != 0:
            return None
        # FILEID_BTRFS_WITHOUT_PARENT includes inode generation and root ID.
        if handle.handle_type != 77 or not 0 < handle.handle_bytes <= 128:
            return None
        fs_uuid = bytes(fs_info[16:32]).hex()
        if fs_uuid == "0" * 32:
            return None
        return {
            "filesystem_uuid": fs_uuid,
            "handle_type": handle.handle_type,
            "file_handle": bytes(handle.data[:handle.handle_bytes]).hex(),
        }
    except (OSError, AttributeError):
        # Optional evidence: unsupported filesystems stay exact-device only.
        return None


def _historical_witness_digest(
    physical_sha256: str, witness: dict[str, Any]
) -> str:
    return _identity_sha256({
        "physical_identity_sha256": physical_sha256,
        "historical_witness": witness,
    })


def _identity_material(
    *,
    root: dict[str, Any],
    git_dir: dict[str, Any],
    common_dir: dict[str, Any],
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": KIND,
        "root": root,
        "git_dir": git_dir,
        "common_dir": common_dir,
    }


def _identity_sha256(material: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json_bytes(material)).hexdigest()


def _validated_identity_node(value: Any, *, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"path", "device", "inode"}:
        raise PhysicalCheckoutIdentityError(
            f"expected physical identity {label} has an invalid shape"
        )
    path = value.get("path")
    if (
        not isinstance(path, str)
        or not path
        or "\x00" in path
        or not Path(path).is_absolute()
    ):
        raise PhysicalCheckoutIdentityError(
            f"expected physical identity {label} path is invalid"
        )
    for field in ("device", "inode"):
        number = value.get(field)
        if type(number) is not int or number < 0:
            raise PhysicalCheckoutIdentityError(
                f"expected physical identity {label} {field} is invalid"
            )
    return {"path": path, "device": value["device"], "inode": value["inode"]}


def _validate_component(component: str, *, label: str) -> None:
    if component in {"", ".", ".."} or "/" in component or "\x00" in component:
        raise PhysicalCheckoutIdentityError(f"{label} contains an unsafe path component")


def _open_absolute_directory(path: Path, *, label: str) -> tuple[int, os.stat_result]:
    """Open an absolute directory by walking every component with O_NOFOLLOW."""
    path = _absolute_lexical(path)
    if not path.is_absolute():
        raise PhysicalCheckoutIdentityError(f"{label} must be absolute")

    flags = _directory_flags()
    try:
        descriptor = os.open(path.anchor, flags)
    except OSError as exc:
        raise PhysicalCheckoutIdentityError(f"{label} root could not be opened safely") from exc

    try:
        anchor_opened = os.fstat(descriptor)
        anchor_linked = os.stat(path.anchor, follow_symlinks=False)
        if not stat.S_ISDIR(anchor_opened.st_mode) or not _same_node(
            anchor_opened, anchor_linked
        ):
            raise PhysicalCheckoutIdentityError(f"{label} root identity is unsafe")

        for component in path.parts[1:]:
            _validate_component(component, label=label)
            try:
                linked = os.stat(component, dir_fd=descriptor, follow_symlinks=False)
            except OSError as exc:
                raise PhysicalCheckoutIdentityError(
                    f"{label} component could not be inspected safely"
                ) from exc
            if not stat.S_ISDIR(linked.st_mode) or stat.S_ISLNK(linked.st_mode):
                raise PhysicalCheckoutIdentityError(
                    f"{label} may not traverse a symlink or non-directory component"
                )
            try:
                child = os.open(component, flags, dir_fd=descriptor)
            except OSError as exc:
                raise PhysicalCheckoutIdentityError(
                    f"{label} component could not be opened safely"
                ) from exc
            try:
                opened = os.fstat(child)
                if not stat.S_ISDIR(opened.st_mode) or not _same_node(opened, linked):
                    raise PhysicalCheckoutIdentityError(
                        f"{label} changed while its path was being opened"
                    )
            except BaseException:
                os.close(child)
                raise
            os.close(descriptor)
            descriptor = child

        opened = os.fstat(descriptor)
        try:
            linked = os.stat(path, follow_symlinks=False)
        except OSError as exc:
            raise PhysicalCheckoutIdentityError(
                f"{label} path disappeared during descriptor binding"
            ) from exc
        if not stat.S_ISDIR(opened.st_mode) or not _same_node(opened, linked):
            raise PhysicalCheckoutIdentityError(f"{label} path identity is unsafe")
        return descriptor, opened
    except BaseException:
        os.close(descriptor)
        raise


def _open_relative_directory(
    parent_descriptor: int,
    name: str,
    *,
    label: str,
) -> tuple[int, os.stat_result]:
    _validate_component(name, label=label)
    try:
        linked = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
    except OSError as exc:
        raise PhysicalCheckoutIdentityError(f"{label} could not be inspected safely") from exc
    if not stat.S_ISDIR(linked.st_mode) or stat.S_ISLNK(linked.st_mode):
        raise PhysicalCheckoutIdentityError(f"{label} must be a non-symlink directory")
    try:
        descriptor = os.open(name, _directory_flags(), dir_fd=parent_descriptor)
    except OSError as exc:
        raise PhysicalCheckoutIdentityError(f"{label} could not be opened safely") from exc
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISDIR(opened.st_mode) or not _same_node(opened, linked):
            raise PhysicalCheckoutIdentityError(
                f"{label} changed during descriptor binding"
            )
        return descriptor, opened
    except BaseException:
        os.close(descriptor)
        raise


def _open_pointer_directory(
    base_path: Path,
    base_descriptor: int,
    value: str,
    *,
    label: str,
) -> tuple[Path, int, os.stat_result]:
    """Open one Git pointer target component-by-component without hiding symlinks."""
    if not value or "\x00" in value:
        raise PhysicalCheckoutIdentityError(f"{label} target is invalid")

    flags = _directory_flags()
    if value.startswith("/"):
        current_path = Path("/")
        descriptor, _ = _open_absolute_directory(current_path, label=label)
        components = value.split("/")[1:]
    else:
        current_path = base_path
        descriptor = os.dup(base_descriptor)
        components = value.split("/")

    try:
        for component in components:
            if component in {"", "."}:
                continue
            if component == "..":
                try:
                    linked = os.stat("..", dir_fd=descriptor, follow_symlinks=False)
                    parent = os.open("..", flags, dir_fd=descriptor)
                except OSError as exc:
                    raise PhysicalCheckoutIdentityError(
                        f"{label} parent component could not be opened safely"
                    ) from exc
                try:
                    opened = os.fstat(parent)
                    if not stat.S_ISDIR(opened.st_mode) or not _same_node(opened, linked):
                        raise PhysicalCheckoutIdentityError(
                            f"{label} parent component changed during descriptor binding"
                        )
                except BaseException:
                    os.close(parent)
                    raise
                os.close(descriptor)
                descriptor = parent
                current_path = current_path.parent
                continue

            _validate_component(component, label=label)
            try:
                linked = os.stat(component, dir_fd=descriptor, follow_symlinks=False)
            except OSError as exc:
                raise PhysicalCheckoutIdentityError(
                    f"{label} component could not be inspected safely"
                ) from exc
            if not stat.S_ISDIR(linked.st_mode) or stat.S_ISLNK(linked.st_mode):
                raise PhysicalCheckoutIdentityError(
                    f"{label} may not traverse a symlink or non-directory component"
                )
            try:
                child = os.open(component, flags, dir_fd=descriptor)
            except OSError as exc:
                raise PhysicalCheckoutIdentityError(
                    f"{label} component could not be opened safely"
                ) from exc
            try:
                opened = os.fstat(child)
                if not stat.S_ISDIR(opened.st_mode) or not _same_node(opened, linked):
                    raise PhysicalCheckoutIdentityError(
                        f"{label} component changed during descriptor binding"
                    )
            except BaseException:
                os.close(child)
                raise
            os.close(descriptor)
            descriptor = child
            current_path = current_path / component

        return current_path, descriptor, os.fstat(descriptor)
    except BaseException:
        os.close(descriptor)
        raise


def _find_checkout_root(path: Path) -> Path:
    """Find the nearest .git-bearing ancestor without following path symlinks."""
    current_path = _absolute_lexical(path)
    descriptor, _ = _open_absolute_directory(current_path, label="checkout path")
    flags = _directory_flags()
    try:
        while True:
            try:
                os.stat(".git", dir_fd=descriptor, follow_symlinks=False)
            except FileNotFoundError:
                if current_path == Path(current_path.anchor):
                    raise PhysicalCheckoutIdentityError(
                        "checkout path is not inside a .git-bearing worktree"
                    )
                try:
                    linked = os.stat("..", dir_fd=descriptor, follow_symlinks=False)
                    parent = os.open("..", flags, dir_fd=descriptor)
                except OSError as exc:
                    raise PhysicalCheckoutIdentityError(
                        "checkout parent could not be opened safely"
                    ) from exc
                try:
                    opened = os.fstat(parent)
                    if not stat.S_ISDIR(opened.st_mode) or not _same_node(opened, linked):
                        raise PhysicalCheckoutIdentityError(
                            "checkout parent changed during descriptor binding"
                        )
                except BaseException:
                    os.close(parent)
                    raise
                os.close(descriptor)
                descriptor = parent
                current_path = current_path.parent
            except OSError as exc:
                raise PhysicalCheckoutIdentityError(
                    "checkout .git entry could not be inspected safely"
                ) from exc
            else:
                return current_path
    finally:
        os.close(descriptor)


def _read_relative_regular(
    parent_descriptor: int,
    name: str,
    *,
    label: str,
) -> tuple[bytes, os.stat_result]:
    _validate_component(name, label=label)
    try:
        linked_before = os.stat(
            name, dir_fd=parent_descriptor, follow_symlinks=False
        )
    except OSError as exc:
        raise PhysicalCheckoutIdentityError(f"{label} could not be inspected safely") from exc
    if not stat.S_ISREG(linked_before.st_mode) or stat.S_ISLNK(linked_before.st_mode):
        raise PhysicalCheckoutIdentityError(f"{label} must be a non-symlink regular file")
    if linked_before.st_size < 1 or linked_before.st_size > MAX_POINTER_BYTES:
        raise PhysicalCheckoutIdentityError(f"{label} has an invalid size")

    try:
        descriptor = os.open(name, _file_flags(), dir_fd=parent_descriptor)
    except OSError as exc:
        raise PhysicalCheckoutIdentityError(f"{label} could not be opened safely") from exc
    try:
        opened_before = os.fstat(descriptor)
        if not _same_file_snapshot(opened_before, linked_before):
            raise PhysicalCheckoutIdentityError(
                f"{label} changed during descriptor binding"
            )
        payload = bytearray()
        while len(payload) <= MAX_POINTER_BYTES:
            chunk = os.read(
                descriptor,
                min(4096, MAX_POINTER_BYTES + 1 - len(payload)),
            )
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > MAX_POINTER_BYTES:
            raise PhysicalCheckoutIdentityError(f"{label} exceeded its byte limit")
        opened_after = os.fstat(descriptor)
        if not _same_file_snapshot(opened_before, opened_after):
            raise PhysicalCheckoutIdentityError(f"{label} changed while being read")
    finally:
        os.close(descriptor)

    try:
        linked_after = os.stat(
            name, dir_fd=parent_descriptor, follow_symlinks=False
        )
    except OSError as exc:
        raise PhysicalCheckoutIdentityError(
            f"{label} disappeared after being read"
        ) from exc
    if not _same_file_snapshot(opened_before, linked_after):
        raise PhysicalCheckoutIdentityError(f"{label} path identity changed after read")
    return bytes(payload), opened_before


def _assert_relative_file_snapshot(
    parent_descriptor: int,
    name: str,
    expected: os.stat_result,
    *,
    label: str,
) -> None:
    try:
        observed = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
    except OSError as exc:
        raise PhysicalCheckoutIdentityError(f"{label} disappeared during capture") from exc
    if not _same_file_snapshot(expected, observed):
        raise PhysicalCheckoutIdentityError(f"{label} changed during capture")


def _assert_relative_directory_node(
    parent_descriptor: int,
    name: str,
    expected: os.stat_result,
    *,
    label: str,
) -> None:
    try:
        observed = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
    except OSError as exc:
        raise PhysicalCheckoutIdentityError(f"{label} disappeared during capture") from exc
    if not stat.S_ISDIR(observed.st_mode) or not _same_node(expected, observed):
        raise PhysicalCheckoutIdentityError(f"{label} changed during capture")


def _single_line_pointer(payload: bytes, *, prefix: str, label: str) -> str:
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PhysicalCheckoutIdentityError(f"{label} is not valid UTF-8") from exc
    if "\x00" in text:
        raise PhysicalCheckoutIdentityError(f"{label} contains a NUL byte")
    if text.endswith("\r\n"):
        line = text[:-2]
    elif text.endswith("\n"):
        line = text[:-1]
    else:
        line = text
    if "\n" in line or "\r" in line or not line.startswith(prefix):
        raise PhysicalCheckoutIdentityError(f"{label} has an unsupported format")
    target = line[len(prefix) :]
    if not target:
        raise PhysicalCheckoutIdentityError(f"{label} has an empty target")
    return target


def _assert_absolute_directory_node(
    path: Path,
    expected: os.stat_result,
    *,
    label: str,
) -> None:
    descriptor, observed = _open_absolute_directory(path, label=label)
    try:
        if not _same_node(expected, observed):
            raise PhysicalCheckoutIdentityError(f"{label} changed during capture")
    finally:
        os.close(descriptor)


def capture_registered_linked_worktree_git_dir(
    common_dir: str | os.PathLike[str],
    worktree_root: str | os.PathLike[str],
    *,
    max_entries: int = 10_000,
) -> dict[str, Any]:
    """Resolve the one registered per-worktree admin dir bound to checkout/.git."""

    if max_entries < 1:
        raise ValueError("max_entries must be positive")
    common_path = _absolute_lexical(common_dir)
    checkout_path = _absolute_lexical(worktree_root)
    expected_pointer = checkout_path / ".git"
    common_descriptor, _ = _open_absolute_directory(
        common_path, label="git common directory"
    )
    worktrees_descriptor: int | None = None
    try:
        worktrees_descriptor, _ = _open_relative_directory(
            common_descriptor, "worktrees", label="git worktrees directory"
        )
        before = os.fstat(worktrees_descriptor)
        matches: list[tuple[dict[str, Any], os.stat_result]] = []
        observed_entries: list[
            tuple[str, os.stat_result, os.stat_result | None]
        ] = []
        entry_count = 0
        with os.scandir(worktrees_descriptor) as entries:
            for entry in entries:
                entry_count += 1
                if entry_count > max_entries:
                    raise PhysicalCheckoutIdentityError(
                        "git worktrees directory exceeds its entry bound"
                    )
                name = entry.name
                _validate_component(name, label="git worktree admin entry")
                try:
                    linked = os.stat(
                        name,
                        dir_fd=worktrees_descriptor,
                        follow_symlinks=False,
                    )
                except OSError as exc:
                    raise PhysicalCheckoutIdentityError(
                        "git worktree admin entry could not be inspected safely"
                    ) from exc
                if not stat.S_ISDIR(linked.st_mode) or stat.S_ISLNK(linked.st_mode):
                    continue
                admin_descriptor, admin_metadata = _open_relative_directory(
                    worktrees_descriptor,
                    name,
                    label="git worktree admin directory",
                )
                backlink_snapshot: os.stat_result | None = None
                try:
                    try:
                        observed_backlink = os.stat(
                            "gitdir",
                            dir_fd=admin_descriptor,
                            follow_symlinks=False,
                        )
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        raise PhysicalCheckoutIdentityError(
                            "git worktree backlink could not be inspected safely"
                        ) from exc
                    else:
                        if stat.S_ISREG(
                            observed_backlink.st_mode
                        ) and not stat.S_ISLNK(observed_backlink.st_mode):
                            backlink_snapshot = observed_backlink

                    try:
                        payload, read_snapshot = _read_relative_regular(
                            admin_descriptor,
                            "gitdir",
                            label="git worktree backlink",
                        )
                    except PhysicalCheckoutIdentityError:
                        pass
                    else:
                        backlink_snapshot = read_snapshot
                        try:
                            target = _single_line_pointer(
                                payload,
                                prefix="",
                                label="git worktree backlink",
                            )
                        except PhysicalCheckoutIdentityError:
                            target = None
                        if target is not None:
                            admin_path = common_path / "worktrees" / name
                            pointer_path = _absolute_lexical(
                                target
                                if Path(target).is_absolute()
                                else admin_path / target
                            )
                            if pointer_path == expected_pointer:
                                matches.append(
                                    (
                                        _identity(admin_path, admin_metadata),
                                        read_snapshot,
                                    )
                                )
                finally:
                    os.close(admin_descriptor)
                observed_entries.append(
                    (name, admin_metadata, backlink_snapshot)
                )

        after = os.fstat(worktrees_descriptor)
        if not _same_file_snapshot(before, after):
            raise PhysicalCheckoutIdentityError(
                "git worktrees directory changed during registered identity capture"
            )

        # Metadata churn in an unrelated checkout's admin directory is not
        # a change to its registration. Its inode, mode and gitdir backlink
        # are still verified; the selected target remains snapshot-strict.
        matched_admin_names = {Path(item["path"]).name for item, _ in matches}

        for name, admin_snapshot, backlink_snapshot in observed_entries:
            try:
                current_admin = os.stat(
                    name,
                    dir_fd=worktrees_descriptor,
                    follow_symlinks=False,
                )
            except OSError as exc:
                raise PhysicalCheckoutIdentityError(
                    "git worktree admin entry changed during registered identity capture"
                ) from exc
            if (
                not stat.S_ISDIR(current_admin.st_mode)
                or stat.S_ISLNK(current_admin.st_mode)
                or not (
                    _same_file_snapshot(admin_snapshot, current_admin)
                    if name in matched_admin_names
                    else _same_node(admin_snapshot, current_admin)
                )
            ):
                raise PhysicalCheckoutIdentityError(
                    "git worktree admin entry changed during registered identity capture"
                )
            admin_descriptor, _ = _open_relative_directory(
                worktrees_descriptor,
                name,
                label="git worktree admin directory",
            )
            try:
                if backlink_snapshot is None:
                    try:
                        current_backlink = os.stat(
                            "gitdir",
                            dir_fd=admin_descriptor,
                            follow_symlinks=False,
                        )
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        raise PhysicalCheckoutIdentityError(
                            "git worktree backlink changed during registered identity capture"
                        ) from exc
                    else:
                        if stat.S_ISREG(
                            current_backlink.st_mode
                        ) and not stat.S_ISLNK(current_backlink.st_mode):
                            raise PhysicalCheckoutIdentityError(
                                "git worktree backlink changed during registered identity capture"
                            )
                else:
                    _assert_relative_file_snapshot(
                        admin_descriptor,
                        "gitdir",
                        backlink_snapshot,
                        label="git worktree backlink",
                    )
            finally:
                os.close(admin_descriptor)

        if len(matches) != 1:
            raise PhysicalCheckoutIdentityError(
                "registered linked worktree git directory is missing or ambiguous"
            )
        registered, backlink_snapshot = matches[0]
        registered_path = Path(registered["path"])
        descriptor, metadata = _open_absolute_directory(
            registered_path, label="registered worktree git directory"
        )
        try:
            observed = _identity(registered_path, metadata)
            if observed != registered:
                raise PhysicalCheckoutIdentityError(
                    "registered worktree git directory changed during capture"
                )
            _assert_relative_file_snapshot(
                descriptor,
                "gitdir",
                backlink_snapshot,
                label="git worktree backlink",
            )
        finally:
            os.close(descriptor)

        # The first validation pass proves that every backlink still has its
        # observed inode/snapshot.  Re-evaluate the complete semantic backlink
        # set after the selected match itself is verified so a formerly
        # nonmatching backlink cannot become a second match in that final gap.
        terminal_matches: list[dict[str, Any]] = []
        for name, admin_snapshot, backlink_snapshot in observed_entries:
            try:
                current_admin = os.stat(
                    name,
                    dir_fd=worktrees_descriptor,
                    follow_symlinks=False,
                )
            except OSError as exc:
                raise PhysicalCheckoutIdentityError(
                    "git worktree admin entry changed during registered identity capture"
                ) from exc
            if (
                not stat.S_ISDIR(current_admin.st_mode)
                or stat.S_ISLNK(current_admin.st_mode)
                or not (
                    _same_file_snapshot(admin_snapshot, current_admin)
                    if name in matched_admin_names
                    else _same_node(admin_snapshot, current_admin)
                )
            ):
                raise PhysicalCheckoutIdentityError(
                    "git worktree admin entry changed during registered identity capture"
                )
            admin_descriptor, opened_admin = _open_relative_directory(
                worktrees_descriptor,
                name,
                label="git worktree admin directory",
            )
            try:
                if not (
                    _same_file_snapshot(admin_snapshot, opened_admin)
                    if name in matched_admin_names
                    else _same_node(admin_snapshot, opened_admin)
                ):
                    raise PhysicalCheckoutIdentityError(
                        "git worktree admin entry changed during registered identity capture"
                    )
                if backlink_snapshot is None:
                    try:
                        current_backlink = os.stat(
                            "gitdir",
                            dir_fd=admin_descriptor,
                            follow_symlinks=False,
                        )
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        raise PhysicalCheckoutIdentityError(
                            "git worktree backlink changed during registered identity capture"
                        ) from exc
                    if stat.S_ISREG(
                        current_backlink.st_mode
                    ) and not stat.S_ISLNK(current_backlink.st_mode):
                        raise PhysicalCheckoutIdentityError(
                            "git worktree backlink changed during registered identity capture"
                        )
                    continue

                try:
                    payload, current_backlink = _read_relative_regular(
                        admin_descriptor,
                        "gitdir",
                        label="git worktree backlink",
                    )
                except PhysicalCheckoutIdentityError as exc:
                    raise PhysicalCheckoutIdentityError(
                        "git worktree backlink changed during registered identity capture"
                    ) from exc
                if not _same_file_snapshot(backlink_snapshot, current_backlink):
                    raise PhysicalCheckoutIdentityError(
                        "git worktree backlink changed during registered identity capture"
                    )
                try:
                    target = _single_line_pointer(
                        payload,
                        prefix="",
                        label="git worktree backlink",
                    )
                except PhysicalCheckoutIdentityError:
                    continue
                admin_path = common_path / "worktrees" / name
                pointer_path = _absolute_lexical(
                    target if Path(target).is_absolute() else admin_path / target
                )
                if pointer_path == expected_pointer:
                    terminal_matches.append(_identity(admin_path, opened_admin))
            finally:
                os.close(admin_descriptor)

        if len(terminal_matches) != 1 or terminal_matches[0] != registered:
            raise PhysicalCheckoutIdentityError(
                "registered linked worktree git directory is missing or ambiguous"
            )

        final = os.fstat(worktrees_descriptor)
        if not _same_file_snapshot(before, final):
            raise PhysicalCheckoutIdentityError(
                "git worktrees directory changed during registered identity capture"
            )
        return registered
    finally:
        if worktrees_descriptor is not None:
            os.close(worktrees_descriptor)
        os.close(common_descriptor)


def capture_physical_checkout_identity(
    worktree_root: str | os.PathLike[str],
    *,
    include_stable_witness: bool = False,
) -> dict[str, Any]:
    """Capture only physical checkout identity: paths plus device/inode triples.

    The observation locates the nearest checkout root without following symlinks,
    resolves Git pointer targets component-by-component, and revalidates every bound
    path after capture. It intentionally excludes branch, HEAD, remote, purpose, role,
    task and lease semantics.
    """
    requested_path = _absolute_lexical(worktree_root)
    root_path = _find_checkout_root(requested_path)
    root_descriptor, root_metadata = _open_absolute_directory(
        root_path, label="checkout root"
    )
    git_descriptor: int | None = None
    common_descriptor: int | None = None
    try:
        try:
            git_entry = os.stat(
                ".git", dir_fd=root_descriptor, follow_symlinks=False
            )
        except OSError as exc:
            raise PhysicalCheckoutIdentityError(
                "checkout root has no safely observable .git entry"
            ) from exc

        git_pointer_snapshot: os.stat_result | None = None
        if stat.S_ISDIR(git_entry.st_mode) and not stat.S_ISLNK(git_entry.st_mode):
            git_path = root_path / ".git"
            git_descriptor, git_metadata = _open_relative_directory(
                root_descriptor, ".git", label="git directory"
            )
            git_entry_kind = "directory"
        elif stat.S_ISREG(git_entry.st_mode) and not stat.S_ISLNK(git_entry.st_mode):
            payload, git_pointer_snapshot = _read_relative_regular(
                root_descriptor, ".git", label="gitdir pointer"
            )
            target = _single_line_pointer(
                payload, prefix="gitdir: ", label="gitdir pointer"
            )
            git_path, git_descriptor, git_metadata = _open_pointer_directory(
                root_path, root_descriptor, target, label="gitdir pointer"
            )
            git_entry_kind = "pointer"
        else:
            raise PhysicalCheckoutIdentityError(
                ".git must be a non-symlink directory or regular gitdir pointer"
            )

        commondir_pointer_snapshot: os.stat_result | None = None
        commondir_absent = False
        try:
            commondir_entry = os.stat(
                "commondir", dir_fd=git_descriptor, follow_symlinks=False
            )
        except FileNotFoundError:
            commondir_absent = True
            common_path = git_path
            common_descriptor = os.dup(git_descriptor)
            common_metadata = os.fstat(common_descriptor)
        except OSError as exc:
            raise PhysicalCheckoutIdentityError(
                "commondir entry could not be inspected safely"
            ) from exc
        else:
            if not stat.S_ISREG(commondir_entry.st_mode) or stat.S_ISLNK(
                commondir_entry.st_mode
            ):
                raise PhysicalCheckoutIdentityError(
                    "commondir must be a non-symlink regular file"
                )
            payload, commondir_pointer_snapshot = _read_relative_regular(
                git_descriptor, "commondir", label="commondir pointer"
            )
            target = _single_line_pointer(
                payload, prefix="", label="commondir pointer"
            )
            common_path, common_descriptor, common_metadata = _open_pointer_directory(
                git_path, git_descriptor, target, label="commondir pointer"
            )

        material = _identity_material(
            root=_identity(root_path, root_metadata),
            git_dir=_identity(git_path, git_metadata),
            common_dir=_identity(common_path, common_metadata),
        )
        witness = None
        if include_stable_witness:
            nodes = {
                "root": _stable_btrfs_witness(root_descriptor),
                "git_dir": _stable_btrfs_witness(git_descriptor),
                "common_dir": _stable_btrfs_witness(common_descriptor),
            }
            if all(value is not None for value in nodes.values()):
                witness = nodes

        _assert_absolute_directory_node(
            root_path, root_metadata, label="checkout root"
        )
        _assert_absolute_directory_node(
            git_path, git_metadata, label="git directory"
        )
        if common_path != git_path:
            _assert_absolute_directory_node(
                common_path, common_metadata, label="git common directory"
            )
        if git_entry_kind == "directory":
            _assert_relative_directory_node(
                root_descriptor,
                ".git",
                git_metadata,
                label="git directory",
            )
        else:
            assert git_pointer_snapshot is not None
            _assert_relative_file_snapshot(
                root_descriptor,
                ".git",
                git_pointer_snapshot,
                label="gitdir pointer",
            )

        if commondir_absent:
            try:
                os.stat("commondir", dir_fd=git_descriptor, follow_symlinks=False)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise PhysicalCheckoutIdentityError(
                    "commondir absence could not be revalidated"
                ) from exc
            else:
                raise PhysicalCheckoutIdentityError(
                    "commondir appeared during physical identity capture"
                )
        else:
            assert commondir_pointer_snapshot is not None
            _assert_relative_file_snapshot(
                git_descriptor,
                "commondir",
                commondir_pointer_snapshot,
                label="commondir pointer",
            )

        result = {
            **material,
            "physical_identity_sha256": _identity_sha256(material),
        }
        if witness is not None:
            result["historical_witness"] = witness
            result["historical_witness_sha256"] = _historical_witness_digest(
                result["physical_identity_sha256"], witness
            )
        return result
    finally:
        if common_descriptor is not None:
            os.close(common_descriptor)
        if git_descriptor is not None:
            os.close(git_descriptor)
        os.close(root_descriptor)


class BoundPhysicalCheckout:
    """Keep one verified primary checkout physically open for effect execution."""

    def __init__(
        self,
        *,
        identity: dict[str, Any],
        root_descriptor: int,
        git_descriptor: int,
    ) -> None:
        self.identity = identity
        self.effect_root = Path(
            f"/proc/{os.getpid()}/fd/{root_descriptor}"
        )
        self.effect_git_dir = Path(
            f"/proc/{os.getpid()}/fd/{git_descriptor}"
        )
        self._descriptors = [git_descriptor, root_descriptor]

    def __enter__(self) -> "BoundPhysicalCheckout":
        return self

    def __exit__(
        self,
        _exc_type: object,
        _exc: object,
        _traceback: object,
    ) -> None:
        self.close()

    def close(self) -> None:
        descriptors, self._descriptors = self._descriptors, []
        first_error: OSError | None = None
        for descriptor in descriptors:
            try:
                os.close(descriptor)
            except OSError as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise PhysicalCheckoutIdentityError(
                "bound physical checkout descriptors could not be closed"
            ) from first_error


def bind_physical_checkout(
    worktree_root: str | os.PathLike[str],
) -> BoundPhysicalCheckout:
    """Bind one primary checkout to open descriptors until the caller closes it.

    The returned /proc paths address the already-opened root and Git directory,
    so a later rename or same-path replacement cannot retarget Git effects.
    This effect binding intentionally rejects linked-worktree gitdir pointers:
    post-merge protected-branch apply is restricted to the canonical primary
    checkout where Git dir and common dir are the same physical directory.
    """
    identity = capture_physical_checkout_identity(worktree_root)
    root = _validated_identity_node(identity.get("root"), label="root")
    git_dir = _validated_identity_node(identity.get("git_dir"), label="git_dir")
    common_dir = _validated_identity_node(
        identity.get("common_dir"), label="common_dir"
    )
    if (
        git_dir["path"] != common_dir["path"]
        or git_dir["device"] != common_dir["device"]
        or git_dir["inode"] != common_dir["inode"]
    ):
        raise PhysicalCheckoutIdentityError(
            "fd-bound effect execution requires the primary Git directory"
        )

    root_path = Path(root["path"])
    root_descriptor, root_metadata = _open_absolute_directory(
        root_path, label="checkout root"
    )
    git_descriptor: int | None = None
    try:
        if (
            root_metadata.st_dev != root["device"]
            or root_metadata.st_ino != root["inode"]
        ):
            raise PhysicalCheckoutIdentityError(
                "checkout root changed before descriptor binding"
            )

        try:
            git_entry = os.stat(
                ".git", dir_fd=root_descriptor, follow_symlinks=False
            )
        except OSError as exc:
            raise PhysicalCheckoutIdentityError(
                "primary Git directory could not be inspected during binding"
            ) from exc
        if not stat.S_ISDIR(git_entry.st_mode) or stat.S_ISLNK(git_entry.st_mode):
            raise PhysicalCheckoutIdentityError(
                "fd-bound effect execution requires a non-symlink .git directory"
            )

        git_descriptor, git_metadata = _open_relative_directory(
            root_descriptor, ".git", label="git directory"
        )
        if (
            git_metadata.st_dev != git_dir["device"]
            or git_metadata.st_ino != git_dir["inode"]
        ):
            raise PhysicalCheckoutIdentityError(
                "Git directory changed before descriptor binding"
            )

        _assert_absolute_directory_node(
            root_path, root_metadata, label="checkout root"
        )
        _assert_absolute_directory_node(
            Path(git_dir["path"]), git_metadata, label="git directory"
        )

        effect_root = Path(f"/proc/{os.getpid()}/fd/{root_descriptor}")
        effect_git_dir = Path(f"/proc/{os.getpid()}/fd/{git_descriptor}")
        try:
            effect_root_metadata = os.stat(effect_root)
            effect_git_metadata = os.stat(effect_git_dir)
        except OSError as exc:
            raise PhysicalCheckoutIdentityError(
                "fd-bound checkout paths are unavailable"
            ) from exc
        if not _same_node(root_metadata, effect_root_metadata) or not _same_node(
            git_metadata, effect_git_metadata
        ):
            raise PhysicalCheckoutIdentityError(
                "fd-bound checkout paths do not address the verified checkout"
            )

        bound = BoundPhysicalCheckout(
            identity=identity,
            root_descriptor=root_descriptor,
            git_descriptor=git_descriptor,
        )
        root_descriptor = -1
        git_descriptor = None
        return bound
    finally:
        primary_exception_active = sys.exc_info()[0] is not None
        close_error: OSError | None = None
        if git_descriptor is not None:
            try:
                os.close(git_descriptor)
            except OSError as exc:
                close_error = exc
        if root_descriptor >= 0:
            try:
                os.close(root_descriptor)
            except OSError as exc:
                if close_error is None:
                    close_error = exc
        if close_error is not None and not primary_exception_active:
            raise PhysicalCheckoutIdentityError(
                "physical checkout descriptor cleanup failed"
            ) from close_error


def verify_physical_checkout_identity(
    expected: dict[str, Any], *, allow_historical_device_remap: bool = False
) -> dict[str, Any]:
    """Verify an exact observation, or reanchor a historical continuation.

    Device numbers can change across mount namespaces and reboots. Only the
    historical continuation entry point may opt into a coherent remapping;
    subsequent observations must use the freshly captured exact identity.
    """
    required_fields = {
        "schema_version",
        "kind",
        "root",
        "git_dir",
        "common_dir",
        "physical_identity_sha256",
    }
    if (
        not isinstance(expected, dict)
        or set(expected) not in (
            required_fields,
            required_fields | {"historical_witness", "historical_witness_sha256"},
        )
        or expected.get("schema_version") != SCHEMA_VERSION
        or expected.get("kind") != KIND
    ):
        raise PhysicalCheckoutIdentityError("expected physical identity is invalid")

    root = _validated_identity_node(expected.get("root"), label="root")
    git_dir = _validated_identity_node(expected.get("git_dir"), label="git_dir")
    common_dir = _validated_identity_node(expected.get("common_dir"), label="common_dir")
    material = _identity_material(root=root, git_dir=git_dir, common_dir=common_dir)
    expected_digest = expected.get("physical_identity_sha256")
    if not isinstance(expected_digest, str) or expected_digest != _identity_sha256(material):
        raise PhysicalCheckoutIdentityError(
            "expected physical identity digest is internally inconsistent"
        )

    witness = expected.get("historical_witness")
    has_witness = "historical_witness" in expected
    if has_witness and (
        not isinstance(witness, dict)
        or set(witness) != {"root", "git_dir", "common_dir"}
        or expected.get("historical_witness_sha256")
        != _historical_witness_digest(expected_digest, witness)
    ):
        raise PhysicalCheckoutIdentityError("historical physical witness is invalid")
    observed = (
        capture_physical_checkout_identity(root["path"], include_stable_witness=True)
        if has_witness
        else capture_physical_checkout_identity(root["path"])
    )
    if has_witness and observed.get("historical_witness") != witness:
        raise PhysicalCheckoutIdentityError("historical filesystem object changed")
    if expected_digest != observed["physical_identity_sha256"]:
        nodes = ("root", "git_dir", "common_dir")
        same_nodes = all(
            material[key]["path"] == observed[key]["path"]
            and material[key]["inode"] == observed[key]["inode"]
            for key in nodes
        )
        same_device_topology = all(
            (material[left]["device"] == material[right]["device"])
            == (observed[left]["device"] == observed[right]["device"])
            for left in nodes for right in nodes
        )
        if (
            allow_historical_device_remap and not has_witness
            and same_nodes and same_device_topology
        ):
            # This remains a verification failure, never an identity proof.
            raise HistoricalDeviceRemapUnproven(
                "physical checkout identity changed since the expected observation"
            )
        if not (
            allow_historical_device_remap and has_witness
            and same_nodes and same_device_topology
        ):
            raise PhysicalCheckoutIdentityError(
                "physical checkout identity changed since the expected observation"
            )
    # Exact verification preserves the original receipt shape (including a
    # witness) for existing cleanup CAS. Historical continuation alone needs
    # the fresh, unextended exact-device preimage for subsequent live checks.
    if not allow_historical_device_remap:
        return observed
    return {key: value for key, value in observed.items() if key in required_fields}
