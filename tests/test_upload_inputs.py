"""Keep comparison fixtures out of the review prefix and custom repositories."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import upload_inputs


def upload(monkeypatch, arguments):
    calls = []
    monkeypatch.setattr(sys, "argv", ["upload_inputs", "--stack", "test", "--region", "us-west-2", *arguments])
    monkeypatch.setattr(upload_inputs, "selected_foundation", lambda args: (None, {"SourceBucketName": "test-source"}))
    monkeypatch.setattr(upload_inputs, "aws", lambda *args: calls.append(args))
    monkeypatch.setattr(upload_inputs, "emit", lambda *args: None)
    upload_inputs.main()
    return {args[args.index("--key") + 1] for args in calls}


def test_shipped_comparison_has_separate_prefix(monkeypatch):
    keys = upload(monkeypatch, [])
    assert "skills/repository/service.py" in keys
    assert "skills/reference/service_safe.py" in keys
    assert {key for key in keys if key.startswith("skills/repository/")} == {"skills/repository/service.py"}
    assert not any("/tests/" in key or key.endswith("offline.py") for key in keys)


def test_custom_repository_omits_shipped_comparison(monkeypatch, tmp_path):
    (tmp_path / "app.py").write_text("pass\n")
    keys = upload(monkeypatch, ["--repository", str(tmp_path)])
    assert "skills/repository/app.py" in keys
    assert not any(key.startswith("skills/reference/") for key in keys)


def test_skill_cannot_shadow_comparison(monkeypatch, tmp_path):
    (tmp_path / "reference").mkdir()
    (tmp_path / "reference/SKILL.md").write_text("Not a comparison fixture.\n")
    with pytest.raises(ValueError, match="reserved"):
        upload(monkeypatch, ["--skills", str(tmp_path)])
