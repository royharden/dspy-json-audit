"""Synthetic output-contract audit; run through isolated_run.py only."""
import json
from dataclasses import dataclass

import dspy
from dspy.utils.exceptions import AdapterParseError

CATEGORIES = ("accepted", "parse_error", "missing_field", "invalid_label", "unknown_evidence")
OUTPUTS = {"label", "evidence_id"}
ALLOWLIST = frozenset({"E1"})


class Result(dspy.Signature):
    label: str = dspy.OutputField()
    evidence_id: str = dspy.OutputField()


@dataclass(frozen=True)
class Case:
    case_id: str
    completion: str


FIXTURE = (
    Case("a", '{"label":"accept","evidence_id":"E1"}'),
    Case("b", '{"label":"accept"}'),
    Case("c", '[]'),
    Case("d", '{"label":"maybe","evidence_id":"E1"}'),
    Case("e", '{"label":"accept","evidence_id":"E2"}'),
    Case("f", '{"label":"reject","evidence_id":"E1","extra":"ignored"}'),
)


class BatchAborted(Exception):
    """Fixed-message error; never expose adapter exceptions or raw input."""


def classify(completion):
    try:
        fields = dspy.JSONAdapter().parse(Result, completion)
    except AdapterParseError as error:
        if type(error) is not AdapterParseError:
            raise BatchAborted("unexpected adapter exception") from None
        partial = error.parsed_result
        if partial is None:
            return "parse_error"
        if isinstance(partial, dict) and set(partial) < OUTPUTS:
            return "missing_field"
        raise BatchAborted("adapter contract mismatch") from None
    except Exception:
        raise BatchAborted("unexpected adapter exception") from None
    if set(fields) != OUTPUTS or any(type(v) is not str for v in fields.values()):
        raise BatchAborted("adapter contract mismatch")
    if fields["label"] not in {"accept", "reject"}:
        return "invalid_label"
    if fields["evidence_id"] not in ALLOWLIST:
        return "unknown_evidence"
    return "accepted"


def audit(cases):
    # Complete preflight precedes every parse, so invalid batches yield no report.
    cases = tuple(cases)
    seen = set()
    for case in cases:
        if not isinstance(case, Case) or type(case.case_id) is not str:
            raise BatchAborted("invalid batch")
        if not case.case_id or case.case_id in seen or type(case.completion) is not str:
            raise BatchAborted("invalid batch")
        seen.add(case.case_id)
        try:
            size = len(case.completion.encode("utf-8"))
        except UnicodeError:
            raise BatchAborted("invalid batch") from None
        if size > 4096:
            raise BatchAborted("invalid batch")
    report = {category: {"total": 0, "case_ids": []} for category in CATEGORIES}
    for case in sorted(cases, key=lambda item: item.case_id):
        category = classify(case.completion)
        report[category]["total"] += 1
        report[category]["case_ids"].append(case.case_id)
    return report


def render(cases=FIXTURE):
    return json.dumps(audit(cases), separators=(",", ":")) + "\n"
