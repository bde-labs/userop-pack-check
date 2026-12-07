import json
import sys
from typing import Callable, List, NamedTuple, Optional, TextIO

from .loader import parse_document
from .model import MAX_FILE_BYTES, InputError
from .rules import Report, check_document

USAGE = "expected [--json] FILE.json..."
Reader = Callable[[str], str]


class Options(NamedTuple):
    as_json: bool
    files: List[str]


def read_file(path: str) -> str:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        raise InputError("cannot read the file")
    if len(raw) > MAX_FILE_BYTES:
        raise InputError("the file is over %d bytes" % MAX_FILE_BYTES)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("the file is not UTF-8 text")


def parse_args(argv: List[str]) -> Options:
    as_json = False
    files: List[str] = []
    for arg in argv:
        if arg == "--json" and not as_json:
            as_json = True
        elif arg.startswith("--"):
            raise InputError(USAGE)
        else:
            files.append(arg)
    if not files:
        raise InputError(USAGE)
    return Options(as_json, files)


def render_text(reports: List[Report], files: List[str]) -> str:
    lines = []
    for path, report in zip(files, reports):
        for f in report.findings:
            lines.append("%s %s %s: %s [%s]" % (path, f.check, f.severity, f.message, f.rule))
    return "".join(line + chr(10) for line in lines)


def render_json(reports: List[Report], files: List[str]) -> str:
    items = []
    for path, report in zip(files, reports):
        rows = [{"check": f.check, "severity": f.severity, "message": f.message, "rule": f.rule} for f in report.findings]
        items.append({"file": path, "findings": rows, "decoded": report.decoded})
    return json.dumps(items, indent=2) + chr(10)


def main(argv: List[str], out: Optional[TextIO] = None, err: Optional[TextIO] = None, reader: Reader = read_file) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    current = ""
    try:
        options = parse_args(argv)
        reports: List[Report] = []
        for path in options.files:
            current = path
            reports.append(check_document(parse_document(reader(path))))
    except InputError as problem:
        prefix = "" if current == "" else current + ": "
        err.write("error: %s%s%s" % (prefix, problem, chr(10)))
        return 2
    out.write(render_json(reports, options.files) if options.as_json else render_text(reports, options.files))
    return 1 if any(f.severity == "error" for r in reports for f in r.findings) else 0


def main_cli() -> int:
    """Console-script entry point: run main() on the process arguments."""
    return main(sys.argv[1:])
