from dataclasses import asdict, dataclass

LEVELS = ["info", "low", "medium", "high", "critical"]


@dataclass(frozen=True)
class Finding:
    """`fail` marks evidence strong enough to fail the target by itself.
    `info` findings are context and never change the verdict."""
    detector: str
    rule: str
    level: str
    title: str
    where: str = ""
    fail: bool = False

    def __post_init__(self):
        assert self.level in LEVELS, self.level

    def dict(self):
        return asdict(self)


def verdict(findings, errors):
    if any(f.fail or f.level in ("high", "critical") for f in findings):
        return "FAIL"
    if errors or any(f.level != "info" for f in findings):
        return "REVIEW"
    return "NO FINDINGS"
