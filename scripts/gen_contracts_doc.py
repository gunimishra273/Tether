#!/usr/bin/env python3
"""Keep the generated model listing in docs/CONTRACTS.md in sync with tether/models.py, events.py and config.py.

    python scripts/gen_contracts_doc.py            # rewrite the region between the markers
    python scripts/gen_contracts_doc.py --check    # exit 1 if the region differs
"""

from __future__ import annotations

import argparse
import inspect
import sys
import types
from pathlib import Path
from typing import Annotated, Literal, Union, get_args, get_origin

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True  # scripts must not write .pyc into a payload under review
sys.path.insert(0, str(ROOT))

from pydantic import BaseModel  # noqa: E402

from tether import config, events, models  # noqa: E402

DOC = ROOT / "docs" / "CONTRACTS.md"
BEGIN = "<!-- BEGIN GENERATED MODELS (scripts/gen_contracts_doc.py) -->"
END = "<!-- END GENERATED MODELS -->"


def fmt(tp: object) -> str:
    origin, args = get_origin(tp), get_args(tp)
    if tp is type(None):
        return "None"
    if origin is Annotated:
        return fmt(args[0])
    if origin in (Union, types.UnionType):
        return " | ".join(fmt(a) for a in args)
    if origin is Literal:
        return "Literal[" + ", ".join(repr(a) for a in args) + "]"
    if origin is not None:
        return f"{getattr(origin, '__name__', str(origin))}[{', '.join(fmt(a) for a in args)}]"
    if isinstance(tp, type):
        return tp.__name__
    return str(tp)


def describe(cls: type[BaseModel]) -> list[str]:
    lines = [f"class {cls.__name__}:"]
    frozen = cls.model_config.get("frozen")
    if frozen:
        lines[0] += "  # frozen"
    for name, f in cls.model_fields.items():
        if f.is_required():
            default = ""
        elif f.default_factory is not None:
            default = " = <factory>"
        else:
            default = f" = {f.default!r}"
        lines.append(f"    {name}: {fmt(f.annotation)}{default}")
    if len(lines) == 1:
        lines.append("    pass")
    return lines


def classes_of(module: types.ModuleType) -> list[type[BaseModel]]:
    out = []
    for _, obj in inspect.getmembers(module, inspect.isclass):
        if issubclass(obj, BaseModel) and obj.__module__ == module.__name__ and obj.__name__ not in {"Strict", "_P"}:
            out.append(obj)
    return sorted(out, key=lambda c: inspect.getsourcelines(c)[1])


def render() -> str:
    out = [BEGIN, "", "```python", f"# tether/models.py   (CONTRACTS_VERSION = {models.CONTRACTS_VERSION})", f"RULE_IDS = {sorted(models.RULE_IDS)}", ""]
    for cls in classes_of(models):
        out += describe(cls) + [""]
    out += ["# tether/config.py"] + describe(config.Settings) + ["", "# tether/events.py   (EVENT_MODELS maps event type -> payload model)"]
    for t, cls in events.EVENT_MODELS.items():
        out += [f"# type {t!r}"] + describe(cls)
    out += ["```", "", END]
    return "\n".join(out)


def splice(text: str, region: str) -> str:
    a, b = text.index(BEGIN), text.index(END) + len(END)
    return text[:a] + region + text[b:]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    text = DOC.read_text()
    new = splice(text, render())
    if args.check:
        print("CONTRACTS.md models region up to date" if new == text else "CONTRACTS.md models region OUT OF DATE")
        return 0 if new == text else 1
    DOC.write_text(new)
    print("updated docs/CONTRACTS.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
