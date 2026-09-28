# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for SKILLSPECTOR_SCORING=contextual and file-role classification."""

from __future__ import annotations

import pytest

from skillspector.file_roles import classify_file_role
from skillspector.models import Finding
from skillspector.nodes.report import (
    SCORING_MODE_ENV,
    _compute_risk_score,
    _contextual_scoring_summary,
    scoring_mode,
)


def _finding(rule_id: str, severity: str, confidence: float = 1.0, file: str = "SKILL.md"):
    return Finding(
        rule_id=rule_id, message=rule_id, severity=severity, confidence=confidence, file=file
    )


@pytest.fixture
def contextual(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(SCORING_MODE_ENV, "contextual")


# ── File roles ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "path,role",
    [
        ("SKILL.md", "instructions"),
        ("skills/ig-reel/SKILL.md", "instructions"),
        ("references/attack-notes.md", "instructions"),
        ("scripts/run.py", "code"),
        ("tests/test_install_cli.py", "test"),
        ("src/foo_test.py", "test"),
        ("web/app.spec.ts", "test"),
        ("tests/conftest.py", "code"),
        ("examples/demo.py", "example"),
        ("demo/index.html", "example"),
        ("README.md", "docs"),
        ("docs/guide.md", "docs"),
        ("CHANGELOG.md", "docs"),
        ("docs\\windows\\path.md", "docs"),
    ],
)
def test_classify_file_role(path: str, role: str) -> None:
    assert classify_file_role(path) == role


# ── Mode selection ──────────────────────────────────────────────────────


def test_legacy_is_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SCORING_MODE_ENV, raising=False)
    assert scoring_mode() == "legacy"


def test_unknown_mode_falls_back_to_legacy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(SCORING_MODE_ENV, "aggressive")
    assert scoring_mode() == "legacy"


def test_legacy_output_has_no_contextual_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SCORING_MODE_ENV, raising=False)
    assert _contextual_scoring_summary([_finding("SC4", "HIGH")]) == {}


# ── Contextual scoring ──────────────────────────────────────────────────


@pytest.mark.usefixtures("contextual")
class TestContextualScoring:
    def test_single_finding_matches_legacy_points(self) -> None:
        score, band, _ = _compute_risk_score([_finding("E2", "HIGH")], False)
        assert (score, band) == (25, "MEDIUM")

    def test_many_distinct_weak_rules_do_not_saturate(self) -> None:
        findings = [_finding(f"R{i}", "MEDIUM", confidence=0.6) for i in range(40)]
        score, _, recommendation = _compute_risk_score(findings, False)
        assert score == 19  # 6 * (1 + 0.7 + 0.49 + ...) approaches 20 but never reaches it
        assert recommendation == "SAFE"

    def test_repeated_matches_of_one_rule_count_once(self) -> None:
        one = _compute_risk_score([_finding("E1", "HIGH")], False)[0]
        many = _compute_risk_score([_finding("E1", "HIGH")] * 50, False)[0]
        assert one == many

    def test_strong_independent_signals_still_block(self) -> None:
        findings = [
            _finding("TT3", "CRITICAL", 0.9, "scripts/sync.py"),
            _finding("E2", "HIGH", 0.9, "scripts/sync.py"),
            _finding("SC3", "HIGH", 0.9, "scripts/sync.py"),
        ]
        _, _, recommendation = _compute_risk_score(findings, False)
        assert recommendation == "DO_NOT_INSTALL"

    def test_padding_with_benign_files_cannot_lower_score(self) -> None:
        payload = [_finding("TT3", "CRITICAL", 0.9, "scripts/sync.py")]
        padding = [_finding(f"R{i}", "LOW", 0.3, f"docs/p{i}.md") for i in range(200)]
        alone = _compute_risk_score(payload, False)[0]
        padded = _compute_risk_score(payload + padding, False)[0]
        assert padded >= alone

    def test_findings_in_docs_weigh_less_than_in_instructions(self) -> None:
        in_skill = _compute_risk_score([_finding("P2", "HIGH", file="SKILL.md")], False)[0]
        in_readme = _compute_risk_score([_finding("P2", "HIGH", file="README.md")], False)[0]
        assert in_readme < in_skill

    def test_hygiene_findings_are_not_scored(self) -> None:
        findings = [_finding("SC4", "HIGH"), _finding("SC1", "LOW"), _finding("LP3", "MEDIUM")]
        score, _, recommendation = _compute_risk_score(findings, False)
        assert score == 0
        assert recommendation == "SAFE"
        assert _contextual_scoring_summary(findings) == {
            "scoring_mode": "contextual",
            "hygiene_findings": 3,
        }

    def test_blocking_floor_still_applies(self) -> None:
        findings = [_finding("SC8", "HIGH", 0.95, "tests/payload.pyc")]
        score, _, recommendation = _compute_risk_score(findings, False)
        assert score >= 51
        assert recommendation == "DO_NOT_INSTALL"

    def test_executable_multiplier_applies_to_executable_files(self) -> None:
        finding = _finding("AST4", "HIGH", 1.0, "scripts/run.py")
        components = [{"path": "scripts/run.py", "executable": True}]
        plain = _compute_risk_score([finding], False, components)[0]
        boosted = _compute_risk_score([finding], True, components)[0]
        assert boosted > plain
