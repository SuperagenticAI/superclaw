"""Exercise the release gate without network access or publishing credentials."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
JOBS = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text())["jobs"]


def step(job: str, name: str) -> dict:
    return next(item for item in JOBS[job]["steps"] if item.get("name") == name)


def python_body(script: str) -> str:
    return script.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "source"
    path.mkdir()
    git(path, "init", "--initial-branch=main")
    git(path, "config", "user.name", "Release gate test")
    git(path, "config", "user.email", "release-test@example.invalid")
    (path / "pyproject.toml").write_text('[project]\nname = "superclaw"\nversion = "0.3.1"\n')
    git(path, "add", "pyproject.toml")
    git(path, "commit", "-m", "Release fixture")
    git(path, "update-ref", "refs/remotes/origin/main", "HEAD")
    return path


def verify_source(repo: Path, tag: str = "v0.3.1") -> subprocess.CompletedProcess:
    script = python_body(step("validate", "Verify release source and version")["run"])
    return subprocess.run(
        [sys.executable, "-c", script],
        cwd=repo,
        env={**os.environ, "RELEASE_TAG": tag, "GITHUB_OUTPUT": str(repo.parent / "outputs")},
        text=True,
        capture_output=True,
    )


def test_uploads_require_unprivileged_exact_source_validation():
    validation, publication = JOBS["validate"], JOBS["publish"]
    assert publication["needs"] == "validate"
    assert "if" not in publication
    assert validation["permissions"] == {"contents": "read"}
    assert "environment" not in validation
    assert "secrets." not in str(validation)
    assert "github.token" not in str(validation)
    checkout = next(s for s in validation["steps"] if "actions/checkout@" in s.get("uses", ""))
    assert checkout["with"]["persist-credentials"] is False
    required = {
        "Ruff lint": "uv run --frozen ruff check .",
        "Ruff format": "uv run --frozen ruff format --check .",
        "Regression tests": "uv run --frozen pytest -q",
        "Strict documentation build": "uv run --frozen mkdocs build --strict",
    }
    for name, command in required.items():
        check = step("validate", name)
        assert "if" not in check and not check.get("continue-on-error")
        assert check["run"] == command
    assert not validation.get("continue-on-error")
    assert not publication.get("continue-on-error")
    assert not any("actions/checkout@" in s.get("uses", "") for s in publication["steps"])
    assert "uv build" not in str(publication) and "pytest" not in str(publication)
    download = next(s for s in publication["steps"] if "download-artifact@" in s.get("uses", ""))
    assert download["with"]["artifact-ids"] == "${{ env.VALIDATED_ARTIFACT_ID }}"


@pytest.mark.parametrize("annotated", [False, True])
def test_release_gate_accepts_only_the_tagged_main_source(repo, annotated):
    args = ("-a", "-m", "Release fixture") if annotated else ()
    git(repo, "tag", *args, "v0.3.1")
    result = verify_source(repo)
    assert result.returncode == 0, result.stderr
    assert (repo.parent / "outputs").read_text() == f"commit={git(repo, 'rev-parse', 'HEAD')}\n"


@pytest.mark.parametrize("tag", ["", "main", "v0.3.1rc1", "v0.3.2"])
def test_release_gate_rejects_invalid_or_mismatched_version(repo, tag):
    result = verify_source(repo, tag)
    assert result.returncode != 0
    assert "Release tag must match" in result.stderr
    assert not (repo.parent / "outputs").exists()


def test_release_gate_rejects_missing_tag(repo):
    assert verify_source(repo).returncode != 0
    assert not (repo.parent / "outputs").exists()


def test_release_gate_rejects_different_checkout(repo):
    git(repo, "tag", "v0.3.1")
    (repo / "new.txt").write_text("A later commit")
    git(repo, "add", "new.txt")
    git(repo, "commit", "-m", "Later source")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    result = verify_source(repo)
    assert result.returncode != 0
    assert "Checkout does not match" in result.stderr


def test_release_gate_rejects_source_outside_main(repo):
    (repo / "new.txt").write_text("Unmerged source")
    git(repo, "add", "new.txt")
    git(repo, "commit", "-m", "Unmerged source")
    git(repo, "tag", "v0.3.1")
    assert verify_source(repo).returncode != 0
    assert not (repo.parent / "outputs").exists()


@pytest.mark.parametrize("tracked", [False, True])
def test_validation_cannot_build_from_a_modified_workspace(repo, tracked):
    script = step("validate", "Check validation left the release source unchanged")["run"]
    assert subprocess.run(["bash", "-e", "-c", script], cwd=repo).returncode == 0
    path = repo / ("pyproject.toml" if tracked else "unexpected.txt")
    path.write_text("Unexpected validation side effect")
    assert subprocess.run(["bash", "-e", "-c", script], cwd=repo).returncode != 0


@pytest.mark.parametrize(
    "commit,artifact_id,valid",
    [
        ("", "42", False),
        ("bad", "42", False),
        ("a" * 40, "", False),
        ("a" * 40, "0", False),
        ("a" * 40, "42", True),
    ],
)
def test_publication_requires_validation_outputs(commit, artifact_id, valid):
    script = step("publish", "Require successful validation outputs")["run"]
    result = subprocess.run(
        ["bash", "-e", "-c", script],
        env={**os.environ, "RELEASE_COMMIT": commit, "VALIDATED_ARTIFACT_ID": artifact_id},
    )
    assert (result.returncode == 0) is valid


@pytest.mark.parametrize(
    "mutation", [None, "tag-moved", "file-changed", "manifest-missing", "sdist-missing"]
)
def test_publication_verifies_tag_and_validated_distribution_bytes(tmp_path, mutation):
    dist = tmp_path / "dist"
    dist.mkdir()
    files = [dist / "superclaw-0.3.1-py3-none-any.whl", dist / "superclaw-0.3.1.tar.gz"]
    for path in files:
        path.write_bytes(b"Validated artifact bytes")
    manifest = dist / "SHA256SUMS"
    manifest.write_text(
        "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in files)
    )
    if mutation == "file-changed":
        files[0].write_bytes(b"Changed after validation")
    elif mutation == "manifest-missing":
        manifest.unlink()
    elif mutation == "sdist-missing":
        files[1].unlink()
    tools = tmp_path / "bin"
    tools.mkdir()
    gh = tools / "gh"
    gh.write_text('#!/usr/bin/env python3\nimport os\nprint(os.environ["FAKE_TAG_COMMIT"])\n')
    gh.chmod(0o755)
    script = python_body(step("publish", "Verify validated artifacts and current tag")["run"])
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": str(tools) + os.pathsep + os.environ["PATH"],
            "RELEASE_TAG": "v0.3.1",
            "RELEASE_COMMIT": "a" * 40,
            "FAKE_TAG_COMMIT": ("b" if mutation == "tag-moved" else "a") * 40,
            "GITHUB_REPOSITORY": "example/superclaw",
        },
        text=True,
        capture_output=True,
    )
    assert (result.returncode == 0) is (mutation is None), result.stderr


def test_release_metadata_agrees():
    from superclaw import __version__

    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    packages = tomllib.loads((ROOT / "uv.lock").read_text())["package"]
    locked = next(p for p in packages if p["name"] == project["name"])
    workflow = yaml.load(
        (ROOT / ".github/workflows/publish.yml").read_text(), Loader=yaml.BaseLoader
    )
    tag = workflow["on"]["workflow_dispatch"]["inputs"]["tag"]["default"]
    assert project["version"] == locked["version"] == __version__
    assert tag == f"v{__version__}"
    assert f"## [{__version__}] -" in (ROOT / "CHANGELOG.md").read_text()
