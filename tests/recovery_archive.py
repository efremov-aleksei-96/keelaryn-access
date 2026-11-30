"""Test-only bridge to an externally authorized exact local Backup source.

No private code in Git, no backup entry point, no network, no archive
extraction into existing paths. This is not the production restore utility.
"""
import ast
import hashlib
import io
from pathlib import Path
import re
import stat
import tarfile

MAX_ARCHIVE=16*1024*1024
MAX_MEMBERS=320
FUNCTIONS={"must","sha","manifest","make_archive"}
CONSTANTS={"LIMIT","BAD","RESERVED"}
QUALIFIED_CAPTURE_SHA256="bb00299fc045e4d262cb63ccd7699b0671e7c18b8f4a604a55e18b32a099d063"


def require(ok,message):
    if not ok:raise RuntimeError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def capture_subset(source,expected_sha):
    """Select exact source segments; input must be trusted and hash-pinned."""
    require(type(source) is bytes and len(source)<=128*1024 and
            sha(source)==expected_sha,"Backup source identity")
    text=source.decode("utf-8")
    nodes=[]
    seen=set()
    for node in ast.parse(text).body:
        if isinstance(node,ast.FunctionDef) and node.name in FUNCTIONS:
            require(not node.decorator_list and node.name not in seen,"unexpected function")
            seen.add(node.name);nodes.append(node)
        elif isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            name=node.targets[0].id
            if name in CONSTANTS:
                require(name not in seen,"duplicate constant")
                seen.add(name);nodes.append(node)
    require(seen==FUNCTIONS|CONSTANTS,"incomplete local capture source")
    subset=("\n\n".join(ast.get_source_segment(text,n) for n in nodes)+"\n").encode("utf-8")
    require(ast.dump(ast.parse(subset),include_attributes=False)==
            ast.dump(ast.Module(body=nodes,type_ignores=[]),include_attributes=False),
            "selected source differs")
    return subset


def qualified_capture_subset(source,expected_sha):
    subset=capture_subset(source,expected_sha)
    require(sha(subset)==QUALIFIED_CAPTURE_SHA256,"unqualified local capture revision")
    return subset


def local_capture(source,expected_sha,fixture_root):
    """Only the verified local capture subset, with a synthetic ROOT.

    The source and expected hash are trusted external qualification inputs.
    Selecting AST nodes is not a sandbox for arbitrary code.
    """
    require(isinstance(fixture_root,Path) and fixture_root.is_absolute()
            and fixture_root.name=="synthetic-data","synthetic capture root")
    subset=capture_subset(source,expected_sha)
    # Only this pinned subset executes, not imports, credential globals or main.
    env={"ROOT":fixture_root,"hashlib":hashlib,"re":re,"stat":stat,"tarfile":tarfile}
    exec(compile(subset,"verified-local-capture","exec"),env)
    return env["make_archive"]


def verify_archive(raw,expected_sha,expected):
    """Compare an independent expected inventory, including every member.

    expected maps canonical names to (type, mode, uid, gid, size, sha-or-None).
    No member is extracted to a filesystem here, even on malformed input.
    """
    require(type(raw) is bytes and 0<len(raw)<=MAX_ARCHIVE and
            sha(raw)==expected_sha,"archive identity")
    require(type(expected) is dict and 0<len(expected)<=MAX_MEMBERS,
            "expected inventory")
    require(sum(v[4] for v in expected.values())<=MAX_ARCHIVE,"expanded fixture limit")
    seen=set()
    result={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as archive:
        for member in archive:
            name=member.name
            parts=name.split("/")
            require(name in expected and name not in seen and
                    parts[0]=="synthetic-data" and
                    all(p not in ("",".","..") and re.fullmatch(r"[A-Za-z0-9_.-]+",p) for p in parts),
                    "unexpected archive member")
            seen.add(name)
            kind,mode,uid,gid,size,digest=expected[name]
            require((member.mode,member.uid,member.gid,member.size)==(mode,uid,gid,size),
                    "archive metadata mismatch")
            if kind=="dir":
                require(member.isdir() and size==0 and digest is None,"archive directory")
            else:
                require(kind=="file" and member.isfile() and 0<=size<=2*1024*1024,
                        "archive file")
                with archive.extractfile(member) as src:
                    content=src.read(size+1)
                require(len(content)==size and sha(content)==digest,"archive file hash")
                result[name]=content
    require(seen==set(expected),"incomplete archive")
    return result


def restore_data(files,dest):
    """Test-only clean data restore, independent of Access.

    The caller creates a unique private temporary parent. Create only the
    fixed flat synthetic docs/journal layout; operator remaps roles separately.
    """
    require(not dest.exists() and not dest.is_symlink() and dest.parent.is_dir(),
            "restore destination must be new")
    paths={}
    for name,raw in files.items():
        rel=name.removeprefix("synthetic-data/")
        require(name!=rel and type(raw) is bytes,"restore input")
        allowed=(re.fullmatch(r"docs/[A-Za-z0-9_-]+\.md",rel) or
                 rel in ("journal/generation.json","journal/pending.json") or
                 re.fullmatch(r"journal/receipts/[0-9a-f]{32}\.json",rel))
        require(bool(allowed),"unexpected restore data path")
        paths[rel]=raw
    require("journal/generation.json" in paths and any(p.startswith("docs/") for p in paths),
            "incomplete restore data")
    dest.mkdir(mode=0o700)
    for name in ("docs","journal","journal/receipts"):
        (dest/name).mkdir(mode=0o700)
    for name,raw in paths.items():
        with (dest/name).open("xb") as out:
            out.write(raw)
        (dest/name).chmod(0o600)
    require(all((dest/name).read_bytes()==raw for name,raw in paths.items()),"restore readback")
