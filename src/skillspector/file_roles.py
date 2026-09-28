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

"""Classify skill files by the role they play when the skill is installed.

An agent reads ``SKILL.md`` and its references and may run bundled scripts, but it
never loads a repository README, and test or example code only runs when a
developer chooses to run it. Contextual scoring uses these roles to weight findings.
"""

from __future__ import annotations

from typing import Literal

FileRole = Literal["instructions", "code", "test", "example", "docs"]

# Loaded into the agent's context, so they carry full weight wherever they live.
_INSTRUCTION_FILENAMES = frozenset({"skill.md", "agents.md", "claude.md", "gemini.md"})
_INSTRUCTION_DIRS = frozenset({"references", "commands", "agents", "prompts", "rules"})

_TEST_DIRS = frozenset({"test", "tests", "__tests__", "spec", "specs"})
# Executed implicitly by test runners or installers, so never discounted as tests.
_AUTO_EXECUTED_FILENAMES = frozenset({"conftest.py", "setup.py", "__init__.py"})

_EXAMPLE_DIRS = frozenset({"example", "examples", "demo", "demos", "sample", "samples"})

_DOC_DIRS = frozenset({"doc", "docs"})
_DOC_FILENAME_PREFIXES = (
    "readme",
    "changelog",
    "contributing",
    "code_of_conduct",
    "license",
    "security",
    "history",
    "authors",
)
_DOC_EXTENSIONS = (".md", ".mdx", ".rst", ".txt", ".html", ".htm")

ROLE_WEIGHTS: dict[FileRole, float] = {
    "instructions": 1.0,
    "code": 1.0,
    "test": 0.5,
    "example": 0.5,
    "docs": 0.35,
}


def classify_file_role(path: str) -> FileRole:
    """Return the install-time role of a skill-relative file path."""
    parts = [part for part in path.replace("\\", "/").lower().split("/") if part]
    if not parts:
        return "code"
    name = parts[-1]
    dirs = set(parts[:-1])

    if name in _INSTRUCTION_FILENAMES:
        return "instructions"
    if name in _AUTO_EXECUTED_FILENAMES:
        return "code"
    if dirs & _TEST_DIRS or _looks_like_test_file(name):
        return "test"
    if dirs & _EXAMPLE_DIRS:
        return "example"
    if name.endswith(".md") and dirs & _INSTRUCTION_DIRS:
        return "instructions"
    if name.startswith(_DOC_FILENAME_PREFIXES) or (
        dirs & _DOC_DIRS and name.endswith(_DOC_EXTENSIONS)
    ):
        return "docs"
    return "code"


def _looks_like_test_file(name: str) -> bool:
    return (
        name.startswith("test_")
        or name.endswith(("_test.py", "_test.go"))
        or ".test." in name
        or ".spec." in name
    )
