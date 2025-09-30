from google import genai
from google.genai import types
from pydantic import BaseModel
from git import Repo
import shutil
import math
from typing import Any, Optional

REPO_TO_PATH = "repo"
MODEL = "gemini-2.5-flash"
client = genai.Client()  # Requires `GOOGLE_API_KEY`


# What LLM returns (following git leaks project example)
class Leak(BaseModel):
    finding: str
    secret: str
    rule: Optional[str] = None  # alias for type of finding
    rationale: Optional[str] = None
    confidence: float
    file: Optional[str] = None
    line_start: Optional[int] = None


# Enriched report with metadata
class LeakReport(Leak):
    commit: str
    author: str
    email: str
    date: str


def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy of a string (in bits per char)."""
    if not data:
        return 0.0
    # Frequency of each character
    freq: dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def annotate_lines(text: str, only_changes: bool = False) -> list[str]:
    """Return a list of annotated lines.

    If only_changes=True:
      - Include added/removed lines (+/-) and annotate them.
      - Include hunk headers (@@ ... @@) without annotation.
      - Skip everything else.

    If only_changes=False:
      - Include all lines and annotate them.
    """
    annotated_lines: list[str] = []

    for line in text.splitlines():
        annotate = False

        if only_changes:
            if (line.startswith("+") and not line.startswith("+++")) or (
                line.startswith("-") and not line.startswith("---")
            ):
                annotate = True
            elif line.startswith("@@"):
                parts = line.split("@@")
                annotated_lines.append(f"@@ {parts[1].strip()} @@")
                continue
            else:
                continue  # skip everything else
        else:
            annotate = True

        if annotate:
            ent = shannon_entropy(line.strip())
            annotated_lines.append(f"{line}    [entropy={ent:.2f}]")

    return annotated_lines



def format_commit(commit: Any) -> str:
    """Aggregate commit message and all file diffs into a single prompt-friendly string."""
    parts: list[str] = []

    # Build header and annotate each commit message line with entropy
    header = [
        "--- Message ---",
        *annotate_lines(commit.message.strip() or "(no message)"),
        "--- Diffs ---",
    ]
    parts.append("\n".join(header))

    # Parse diffs and annotate each line of each diff with entropy
    parent = commit.parents[0] if commit.parents else None
    for diff in commit.diff(parent, create_patch=True):
        file_path = diff.b_path or diff.a_path or "(unknown)"
        patch_bytes = diff.diff or b""
        try:
            patch_text = patch_bytes.decode(errors="ignore")
        except Exception:
            patch_text = ""

        parts.append(
            "\n".join(
                [
                    f"FILE {file_path}",
                    "```diff",  # keep diff fenced so the model can parse easily
                    *annotate_lines(patch_text, True),
                    "```",
                ]
            )
        )

    return "\n\n".join(parts)


def analyze(text: str) -> list[Leak]:
    """Scans aggregated commit context with LLM."""

    if not text:
        return []

    response = client.models.generate_content(
        model=MODEL,
        config=types.GenerateContentConfig(
            system_instruction="""You are a careful cybersecurity analyst.
            Task: Review a commit's message and unified diffs. Identify any potential secrets or sensitive data (API keys, passwords, tokens, cloud credentials, private keys, etc.).

            Notes:
            - Diffs may annotate added and removed lines with an entropy tag like [entropy=4.12] that you can consider as a heuristic (higher often means more secret-like randomness). Do not rely on entropy alone.
            - Use hunk headers (e.g., @@ -a,b +c,d @@) to infer line numbers when possible, where starting at line a, b lines were affected in old file, starting at line c, d were lines affected in new file.
            - File sections are marked by a line starting with "FILE <path>" and diffs are fenced by ```diff blocks.
            - There could be multiple leaks on a single line.

            Output a JSON array of objects with fields:
            - finding: the full line or minimal snippet containing the suspected secret, please do not include entropy here
            - secret: the sensitive value itself
            - rule: short type name (e.g., "fastly-api-token", "discord-client-secret"), or null if unknown
            - rationale: brief reason why this is likely a secret
            - confidence: float in [0,1]
            - file: path if determinable from the diff section, else null
            - line_start: integer line number if determinable from hunk context, else null

            Only return a JSON array []; no prose.""",
            response_mime_type="application/json",
            response_schema=list[Leak],
        ),
        contents=text,
    )

    return response.parsed


def scan_repo(repo_path: str, n_commits: int) -> list[LeakReport]:
    """Scans the last N commits of a repository head with a single LLM call per commit."""
    results: list[LeakReport] = []

    # Remove previous cloned repo if present
    try:
        shutil.rmtree(REPO_TO_PATH)
    except FileNotFoundError:
        pass

    repo = Repo.clone_from(repo_path, REPO_TO_PATH)

    for commit in repo.iter_commits(max_count=n_commits):
        commit_metadata = {
            "commit": commit.hexsha,
            "author": commit.author.name,
            "email": commit.author.email,
            "date": commit.committed_datetime.isoformat(),
        }

        aggregated = format_commit(commit)
        print(f"{aggregated}\n\n")
        
        leaks = analyze(aggregated)

        for l in leaks:
            results.append(
                LeakReport(
                    **l.model_dump(),
                    **commit_metadata,
                )
            )

    return results