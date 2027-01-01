from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
USES = re.compile(r"^\s*uses:\s*([^\s#]+)", re.MULTILINE)
SHA = re.compile(r"^[^@]+@[0-9a-fA-F]{40}$")


def check_action_pins() -> list[str]:
    errors: list[str] = []
    for workflow in sorted(WORKFLOWS.glob("*.yml")):
        text = workflow.read_text(encoding="utf-8")
        for reference in USES.findall(text):
            if reference.startswith("./") or reference.startswith("docker://"):
                continue
            if not SHA.fullmatch(reference):
                errors.append(f"{workflow.relative_to(ROOT)}: action is not pinned to a 40-character commit SHA: {reference}")
    return errors


if __name__ == "__main__":
    failures = check_action_pins()
    if failures:
        print("\n".join(failures), file=sys.stderr)
        raise SystemExit(1)
    print("ACTION_PINS_OK")
