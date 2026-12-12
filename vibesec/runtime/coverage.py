"""Small public runtime coverage record; contains no request URLs or response data."""

from dataclasses import dataclass, field


@dataclass
class RuntimeCoverage:
    status: str = "Disabled"
    requests_attempted: int = 0
    requests_completed: int = 0
    failed_requests: int = 0
    skipped_responses: int = 0
    html_pages_crawled: int = 0
    crawl_limits_reached: list[str] = field(default_factory=list)
    checks: dict[str, str] = field(
        default_factory=lambda: {
            name: "Skipped" for name in ("crawl", "headers", "cookies", "cors", "exposure")
        }
    )
    incomplete: bool = False

    def finish(self) -> None:
        if self.requests_attempted and not self.requests_completed and self.failed_requests:
            self.status = "Failed"
        elif self.incomplete or not self.requests_attempted:
            self.status = "Partial"
        else:
            self.status = "Completed within configured limits"
