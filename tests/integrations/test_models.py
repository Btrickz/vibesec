from vibesec.integrations.models import IntegrationResult, ProcessResult, Status


def test_public_results_have_no_output_fields() -> None:
    process = ProcessResult(Status.COMPLETED, exit_code=2)
    result = IntegrationResult("test", process.status)
    assert not hasattr(process, "stdout") and not hasattr(process, "stderr")
    assert result.findings == [] and result.limitations == []
    assert process.exit_code == 2
