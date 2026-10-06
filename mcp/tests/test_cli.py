import json

from ctf_vector_db.cli import main


def test_cli_status_outputs_json(capsys):
    main(["status"])

    output = json.loads(capsys.readouterr().out)
    assert "exists" in output
    assert "manifest_path" in output


def test_cli_build_dry_run_outputs_expected_counts(capsys):
    main(["build", "--dry-run"])

    output = json.loads(capsys.readouterr().out)
    assert output["dry_run"] is True
    assert output["record_count"] == 34
    assert output["chunk_count"] == 274
