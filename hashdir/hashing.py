# pylint: disable=C0415,C0116
import hashlib
from typing import Any, Optional

READ_CHUNK_SIZE = 65536  # 64KB


def hash_file_imohash(file_path: str) -> str:
    try:
        import imohash  # type: ignore
    except ImportError:
        raise RuntimeError(
            "The 'imohash' library is required for this algorithm but is not"
            " installed. Install it using: pip install 'hashdir[imohash]'"
        ) from None

    return imohash.hashfile(file_path, hexdigest=True)


def hash_file_ssdeep(file_path: str) -> str:
    """Return the ssdeep hash of a file, or "" for an empty file."""
    try:
        import ppdeep  # type: ignore
    except ImportError:
        raise RuntimeError(
            "The 'ppdeep' library is required for this algorithm but is not"
            " installed. Install it using: pip install 'hashdir[ssdeep]'"
        ) from None

    fuzzy_hash = ppdeep.hash_from_file(str(file_path))
    return "" if fuzzy_hash == "3::" else fuzzy_hash


def tlsh_available() -> bool:
    """Return True if the py-tlsh binding is importable."""
    return new_tlsh_hasher() is not None


def new_tlsh_hasher() -> Optional[Any]:
    """Create a py-tlsh hasher, or return None if it is not installed."""
    try:
        import tlsh  # type: ignore
    except ImportError:
        return None

    return tlsh.Tlsh()


def finalize_tlsh(hasher: Any) -> str:
    """Return the TLSH digest, or "" if the input was too small or uniform."""
    try:
        hasher.final()
    except ValueError:
        # py-tlsh >= 4 raises when fewer than 50 bytes were supplied.
        return ""

    fuzzy_hash = hasher.hexdigest().upper()
    if not fuzzy_hash or fuzzy_hash == "TNULL":
        return ""
    return fuzzy_hash


def hash_file_tlsh(file_path: str) -> str:
    hasher = new_tlsh_hasher()
    if hasher is None:
        raise RuntimeError(
            "The 'py-tlsh' library is required for this algorithm but is not"
            " installed. Install it using: pip install 'hashdir[tlsh]'"
        )

    _feed_file(file_path, hasher)
    return finalize_tlsh(hasher)


def hash_file_md5(file_path: str) -> str:
    hash_obj = hashlib.md5()  # nosec B324
    return hash_file_hashlib(file_path, hash_obj)


def hash_file_sha1(file_path: str) -> str:
    hash_obj = hashlib.sha1()  # nosec B324
    return hash_file_hashlib(file_path, hash_obj)


def hash_file_sha256(file_path: str) -> str:
    hash_obj = hashlib.sha256()
    return hash_file_hashlib(file_path, hash_obj)


def hash_file_sha512(file_path: str) -> str:
    hash_obj = hashlib.sha512()
    return hash_file_hashlib(file_path, hash_obj)


def hash_file_hashlib(file_path: str, hash_obj: Any) -> str:
    _feed_file(file_path, hash_obj)
    return hash_obj.hexdigest()


def _feed_file(file_path: str, hasher: Any) -> None:
    """Stream a file's contents into any object exposing ``update(bytes)``."""
    with open(file_path, "rb") as f:
        while True:
            buf = f.read(READ_CHUNK_SIZE)
            if not buf:
                break
            hasher.update(buf)


def hash_string_sha1(input_str: str) -> str:
    h = hashlib.sha1()  # nosec B324
    h.update(input_str.encode())
    return h.hexdigest()
