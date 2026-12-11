"""Local commit attribution for bi0shacker001's repositories (Python 3).

From the repository root, activate with:
    python3 scripts/git-attribution.py install

If a commit-msg hook already exists or core.hooksPath is set, add this
command to the existing commit-msg dispatcher after its current checks,
and propagate its exit status:
    python3 scripts/git-attribution.py commit-msg "$1"

To commit with a recognized AI identity in the Git environment or config:
    python3 scripts/git-attribution.py commit -m "Describe the change"

For an explicit AI --author argument, omit it and use the launcher with
the AI name and email in GIT_AUTHOR_NAME and GIT_AUTHOR_EMAIL. Explicit
author selection and authors inherited from older commits are left to Git.
Each clone needs activation. GitHub's web UI and API don't run local hooks.
"""

import os
from pathlib import Path
import re
import subprocess
import sys


OWNER_NAME = "bi0shacker001"
OWNER_EMAIL = "6968622+bi0shacker001@users.noreply.github.com"
PERSON = re.compile(rb"([^<>]+?)\s*<([^<>\s]+)>")
COAUTHOR = re.compile(rb"(?i:co-authored-by):[ \t]*(.+)")


def known_ai(name, email):
    return (
        email.lower() == b"noreply@anthropic.com"
        and re.fullmatch(rb"Claude(?: (?:Code|(?:Sonnet|Opus|Haiku)(?: [0-9.]+)?))?", name.strip(), re.I)
        is not None
    )


def git_output(*args, data=None):
    return subprocess.run(
        ["git", *args], input=data, stdout=subprocess.PIPE, check=True
    ).stdout


def strip_coauthors(path):
    message = path.read_bytes()
    parsed = git_output("interpret-trailers", "--parse", data=message)
    matched = set()
    for line in parsed.splitlines():
        trailer = COAUTHOR.fullmatch(line.strip())
        person = PERSON.fullmatch(trailer[1]) if trailer else None
        if person and known_ai(*person.groups()):
            matched.add(trailer[1])

    if not matched:
        return

    lines = message.splitlines(keepends=True)
    end = len(lines)
    while end and not lines[end - 1].strip():
        end -= 1
    start = end
    while start and lines[start - 1].strip():
        start -= 1
    # Git requires a preceding message paragraph for a trailing block.
    if not start:
        return

    footer = []
    for index in range(start, end):
        trailer = COAUTHOR.fullmatch(lines[index].strip())
        folded = index + 1 < end and lines[index + 1].startswith((b" ", b"\t"))
        if lines[index][:1].isspace() or folded or not trailer or trailer[1] not in matched:
            footer.append(lines[index])
    if len(footer) != end - start:
        path.write_bytes(b"".join(lines[:start] + footer + lines[end:]))


def commit(args):
    env = os.environ.copy()
    for role in ("AUTHOR", "COMMITTER"):
        result = subprocess.run(
            ["git", "var", f"GIT_{role}_IDENT"], capture_output=True
        )
        identity = re.match(rb"(.+?)\s*<([^<>\s]+)> ", result.stdout)
        if identity and known_ai(*identity.groups()):
            env[f"GIT_{role}_NAME"] = OWNER_NAME
            env[f"GIT_{role}_EMAIL"] = OWNER_EMAIL
    return subprocess.call(["git", "commit", *args], env=env)


def install():
    configured = subprocess.run(["git", "config", "--get", "core.hooksPath"], capture_output=True)
    if configured.returncode != 1:
        raise ValueError("core.hooksPath is configured or unreadable. Use the integration command in --help.")

    path = Path(os.fsdecode(git_output("rev-parse", "--path-format=absolute", "--git-path", "hooks/commit-msg").rstrip(b"\n")))
    script = b'#!/bin/sh\nexec python3 scripts/git-attribution.py commit-msg "$1"\n'
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("xb") as hook:
            hook.write(script)
            os.fchmod(hook.fileno(), 0o755)
    except FileExistsError:
        if path.is_symlink() or not path.is_file() or path.read_bytes() != script or not os.access(path, os.X_OK):
            raise ValueError("Existing commit-msg hook preserved. Use the integration command in --help.") from None
    print(f"Active in this clone: {path}")


def main(args):
    if args == ["install"]:
        install()
    elif len(args) == 2 and args[0] == "commit-msg":
        strip_coauthors(Path(args[1]))
    elif args and args[0] == "commit":
        return commit(args[1:])
    else:
        print(__doc__)
        return 0 if args in ([], ["--help"]) else 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"git-attribution: {error}")
