from __future__ import annotations

from fixplesk.dnsdiag.collect import collect_live
from fixplesk.transport import CommandResult


class FakeDig:
    def __init__(self, answers: dict[tuple[str, str], list[str]]):
        self.answers = answers
        self.calls: list[list[str]] = []

    def run(self, argv):
        self.calls.append(list(argv))
        host, rtype = argv[-2], argv[-1]
        values = self.answers.get((host, rtype), [])
        stdout = "".join(f"{host}. 300 IN {rtype} {value}\n" for value in values)
        return CommandResult(tuple(argv), 0, stdout, "")


def test_collect_live_builds_repeated_samples():
    runner = FakeDig({("example.com", "A"): ["192.0.2.10"], ("example.com", "AAAA"): [], ("example.com", "CNAME"): []})
    evidence = collect_live(
        "example.com",
        hosts=["example.com"],
        nameservers=["ns1.example.net"],
        samples=2,
        runner=runner,
    )
    assert len(evidence.nameservers) == 1
    assert len(evidence.nameservers[0].samples) == 2
    assert evidence.nameservers[0].samples[0][0].value == "192.0.2.10"
    # Three record types queried per sample.
    assert len(runner.calls) == 6


def test_collect_live_rejects_bad_samples():
    runner = FakeDig({})
    try:
        collect_live("example.com", hosts=["example.com"], nameservers=["ns1.example.net"], samples=0, runner=runner)
    except Exception as exc:
        assert "samples" in str(exc).lower() or "zakres" in str(exc).lower()
    else:
        raise AssertionError("samples=0 should be rejected")
