"""Used by the fetcher (in its container) and by `verify-skills` (on the host)."""
import hashlib


def tree_hash(root):
    """Hash of every path and its content. Links count as their target text."""
    h = hashlib.sha256()
    for p in sorted(root.rglob("*"), key=lambda p: str(p.relative_to(root))):
        rel = p.relative_to(root)
        if ".git" in rel.parts or "__pycache__" in rel.parts or (p.is_dir() and not p.is_symlink()):
            continue
        body = b"link:" + str(p.readlink()).encode() if p.is_symlink() else p.read_bytes()
        h.update(f"{rel}\0{len(body)}\0".encode() + body)
    return h.hexdigest()
