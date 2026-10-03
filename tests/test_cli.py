from pathlib import Path

import pytest

from vibesec.cli import main


def test_summary(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "VibeSec" in output
    assert "Unknown" in output
    assert "Security Findings" in output
    assert "No findings" in output


@pytest.mark.parametrize("kind", ["missing", "file", "malformed", "invalid-schema"])
def test_invalid_project(tmp_path: Path, capsys: pytest.CaptureFixture[str], kind: str) -> None:
    target = tmp_path
    if kind == "missing":
        target = tmp_path / "missing"
    elif kind == "file":
        target = tmp_path / "file.txt"
        target.touch()
    else:
        (tmp_path / "package.json").write_text(
            "{" if kind == "malformed" else '{"dependencies": null}'
        )
    assert main(["scan", str(target)]) == 1
    error = capsys.readouterr().err
    assert "Error:" in error
    assert "Traceback" not in error
