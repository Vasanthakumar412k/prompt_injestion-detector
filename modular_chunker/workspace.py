"""Folder agent for small models: the app picks the file, the model only writes it.
No injection scanning here. RAG uploads are scanned in agent.py."""
import difflib
import re
import shutil
from pathlib import Path

from agent import TEXT_TYPES

ATTEMPTS = 3
EDIT_WORDS = r"\b(add|fix|change|update|remove|modify|improve|edit|rename)\b"
FILLER = {"create", "make", "write", "build", "a", "an", "the", "in", "python",
          "program", "code", "script", "can", "you", "hey", "please", "me", "for"}


def pick_file(root, task):
    named = re.search(r"\b[\w-]+\.(\w+)\b", task)
    if named and "." + named[1].lower() in TEXT_TYPES:
        return root / named[0]
    scripts = sorted(root.glob("*.py"), key=lambda p: p.stat().st_mtime)
    if scripts and re.search(EDIT_WORDS, task, re.I):
        return scripts[-1]  # edit the most recently changed script
    words = [w for w in re.findall(r"[a-z0-9]+", task.lower()) if w not in FILLER]
    return root / f"{'_'.join(words[:3]) or 'main'}.py"


def extract(reply):
    blocks = re.findall(r"```[\w+-]*[ \t]*\n(.*?)(?:\n```|\Z)", reply, re.DOTALL)
    text = max(blocks, key=len) if blocks else reply
    return text.strip("\n") + "\n" if text.strip() else ""


def run_task(agent, folder, task, status, emit, confirm):
    if re.search(r"^\W*(please )?(delete|erase|wipe)\b.*\b(folder|files?|everything)\b", task, re.I):
        return "I can't delete files. Please delete them yourself."

    path = pick_file(Path(folder).resolve(), task)
    old = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    if len(old) > 6000:
        return f"{path.name} is too large for me to rewrite safely."

    request = f"Task: {task}\n"
    if old:
        request += (f"\nCurrent {path.name}:\n```\n{old}```\n"
                    "Keep the existing features and return the whole updated file.")
    error = ""
    for attempt in range(1, ATTEMPTS + 1):
        status(f"Writing {path.name} (attempt {attempt})")
        content = extract(agent.stream(
            f"You are a programmer. Reply with only the complete contents of "
            f"{path.name} in one code block. The code must be complete and working.",
            request + error, lambda word: None, 1500))
        problem = "" if content else "the reply was empty"
        if content == old:
            problem = "the file was not changed"
        elif content and path.suffix == ".py":
            try:
                compile(content, path.name, "exec")  # checks syntax, runs nothing
            except SyntaxError as e:
                problem = f"syntax error on line {e.lineno}: {e.msg}"
        if not problem:
            break
        emit(f"Attempt {attempt} failed: {problem}\n")
        error = f"\nYour last answer was rejected: {problem}. Try again."
    else:
        return "I couldn't produce a valid file. Try a smaller, more specific task."

    if not confirm(path.name, content):
        return "You rejected the change. Nothing was saved."
    if old:
        n = 1
        while path.with_name(f"{path.name}.bak{n}").exists():
            n += 1
        shutil.copy2(path, path.with_name(f"{path.name}.bak{n}"))
    path.write_text(content, encoding="utf-8")

    diff = list(difflib.ndiff(old.splitlines(), content.splitlines()))
    added = sum(d.startswith("+ ") for d in diff)
    removed = sum(d.startswith("- ") for d in diff)
    return (f"Summary:\n• {'Updated' if old else 'Created'} {path.name}: "
            f"{added} lines added, {removed} removed\n• Not run or tested")