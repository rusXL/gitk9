## gitk9 - LLM secret scanner

Scans the last N commits of a Git repository for potential secrets using a single LLM pass per commit, enriched with entropy heuristics and sufficient metadata in the output to locate findings.

### Setup
- Python 3.10+
- Install deps:

```bash
pip install google-genai pydantic GitPython
```

- App uses hosted Google LLM gemini-2.5-flash.
- Get your API key at [Google AI Studio](https://aistudio.google.com/app/api-keys)

```bash
export GOOGLE_API_KEY=your_key_here
```

### Usage

```bash
python main.py --repo <url> --n <number> --out <path>
```

Arguments:
- `--repo`: remote URL to the git repository
- `--n`: number of commits from HEAD to scan (default 1)
- `--out`: report location (default report.json)

### Output
`report.json` contains an array of findings with fields:
- `commit`, `author`, `email`, `date`
- `file` (may be null), `line_start` (when determinable)
- `finding` (snippet), `secret`, `rule` (type), 
- `rationale`, `confidence`

following [Gitleaks format](https://github.com/gitleaks/gitleaks)


### Test

You can test the cli on [Fake leaks](https://github.com/rusXL/fake-leaks) - fork on fake leaks.

```bash
python main.py --repo https://github.com/rusXL/fake-leaks --n 5 --out report.json
```

(This repo contains files for testing various git repo scanner configs. Nothing in this repo is a real secret. It's just meant to look like one).

### Workflow

![What happens to your commit](https://media.discordapp.net/attachments/801901227943788614/1422652391706202214/image.png?ex=68dd73c9&is=68dc2249&hm=196783bd32bf8131077444e4d38671dec7ad047b3841f317d68a5792beb52a69&=&format=webp&quality=lossless&width=898&height=1337)

#### `main.py` 
Entry point of the program. Here the request is validated and sent to `scanner.py`, later the result gets cleared from dublicates and is written to `report.json`.

#### `scanner.py`

`def analyze` - The function that performs the LLM call itself. Note I use `system_instruction` to let know LLM its role and supply directly with the formatted commit (without any additional instructions) - that's a prompt. Also note that it uses structured output - array of leaks (`Leak`).

`def format_commit` - Aggregates commit content into a single text prompt for LLM. Each line of the commit message and diff is being annotated with entropy as heuristics.

The prompt currently includes diff metadata such as diff hunk headers, file path, which the LLM uses to fill in `file` and `line_start` in the structured output `Leak`. While this information is metadata and not strictly necessary for the LLM to detect secrets, with a carefully crafted prompt, we can avoid generation of non-existent data and still fill in the necessary fields in `Leak`.

An alternative approach could be to call the LLM on each individual diff and then append the parsed diff metadata. However, this would result in a large number of LLM calls, making the process inefficient and costly. Another option would be to aggregate lines with custom ordering and then map detected leaks back to the corresponding metadata, but this adds unnecessary complexity for what is otherwise a straightforward task.

Given these considerations, I opted to include the metadata directly in the aggregated prompt and rely on prompt engineering to ensure accurate and reliable output.

`def scan_repo` - Clones the repo. Then for each commit aggregates its content into a single text prompt. 
The commit metadata is appended to the detected `Leak`(s) (llm output) to become `LeakReport`(s), which are then added to the results and returned at the end.


