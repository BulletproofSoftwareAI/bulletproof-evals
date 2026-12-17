# bulletproof-evals: System Overview Briefing

## Executive Summary

The **bulletproof-evals** framework is a head-to-head benchmark system designed to compare software products generated from the same Product Requirement Documents (PRDs) using **Conductor** against those built with plain **Claude Code**. To ensure objectivity and prevent bias, evaluations are scored exclusively through checks that **Conductor** does not control, eliminating any reliance on an LLM judge. 

The security and integrity of the evaluation process rely on hidden acceptance tests created by an independent sceptic and sealed via cryptographic hashing prior to execution. In addition to functional tests, the benchmark evaluates target applications using external tools, including source code security scans, dynamic application vulnerability assessments, and strict requirement coverage tracking. 

As of the current repository release, the system status is **Unsealed**, meaning no hidden tests have been sealed and no benchmark runs have been conducted. The repository is published under the **Apache-2.0** license.

---

## Detailed Analysis of Key Themes

### Purpose and Capabilities

The core mission of `bulletproof-evals` is to provide a transparent, unrigged comparative evaluation between builds produced by **Conductor** and plain **Claude Code**. 

* **Scoring Mechanisms:** Scored entirely by independent checks, comprising:
  * **Hidden Acceptance Tests:** Written by a sceptic and sealed before any benchmark run begins. Their `sha256` manifest is committed first, and every subsequent scoring pass verifies this manifest.
  * **Code Hardener:** An external tool used to scan the application source code.
  * **ZAP and Nuclei:** Dynamic testing tools executed against the running application to evaluate security and operational status.
  * **Requirement Coverage:** Direct assessment against defined acceptance criteria without using an LLM judge.
* **Run Metrics:** For every run, the framework logs specific quantitative operational metrics, including wall clock time, token usage, completion status, and every human intervention.
* **Full Benchmark Transparency:** Reporting is fully objective; the output report displays every executed run, explicitly including runs where **Conductor** loses.

### Architecture and Repository Components

The repository is organized into distinct directories and utility scripts to handle documentation, test sealing, run recording, and verification:

| Path | Description |
| --- | --- |
| `docs/PLAN.md` | The task-level plan, featuring a done check per task. |
| `sealed/MANIFEST.sha256` | The hash slot for hidden tests (currently unsealed). |
| `sealed/README.md` | Explains how sealing works and defines who executes it. |
| `scripts/seal.sh` | Hashes a directory of hidden tests into the manifest; refuses if already sealed. |
| `scripts/verify-seal.sh` | Checks a test directory against the manifest; returns non-zero on mismatch or unsealed status. |
| `runs/` | Directory containing run outputs (one sub-directory per run; detailed in `runs/README.md`). |
| `runs/schema/run-record.schema.json` | Defines the structured JSON schema format for per-run records. |
| `tests/` | Contains test suites validating the seal scripts and JSON schema integrity. |

To maintain benchmark integrity while the evaluation remains open, hidden tests are never committed to the repository. The project `.gitignore` configuration explicitly blocks typical locations where test files could accidentally be copied.

### Installation, Usage, and Testing Execution

Executing the internal validation suite verifies the integrity of the sealing logic and run-record schema. Testing relies on native shell utilities and Python verification scripts:

* **Seal Script Test Command:**
  ```sh
  tests/test-seal.sh
  ```
  *System Requirements:* Standard `bash` environment requiring either `sha256sum` or `shasum`.

* **Schema Test Command:**
  ```sh
  python3 tests/test-schema.py
  ```
  *System Requirements:* Python 3 environment requiring the `jsonschema` package.

Both test scripts evaluate specific test scenarios, printing exactly one `PASS` or `FAIL` line per case and exiting with a non-zero code if any test case returns `FAIL`.

### Verification Logic and Negative Controls

The test validation layer incorporates strict negative controls to block compromised or invalid benchmark states. System tests explicitly enforce that the script must refuse execution under any of the following conditions:
1. An unsealed manifest slot.
2. A test file that has been changed, added, or removed.
3. A hand-edited `sealed/MANIFEST.sha256` file.
4. An attempt to execute a second seal operation on an already sealed directory.
5. An empty test directory.
6. The inclusion of a symlink within the test target directory.

### System Configuration, Limits, and Current Status

* **Status:** Current operational status is **Unsealed**. Zero hidden acceptance tests have been sealed, and zero evaluation runs have been executed to date.
* **Limits & Security Constraints:** The hidden acceptance tests themselves are strictly prohibited from being committed during open benchmark phases, safeguarded by `.gitignore` rules. Verification fails (exiting non-zero) whenever test files mismatch the initial manifest or when sealing operations are performed incorrectly.
* **Licensing:** Distributed under the **Apache-2.0** license (refer to `LICENSE`).

---

## Important Quotes with Context

1. **Benchmark Core Purpose**
   > *"A head-to-head benchmark: the same PRDs built with Conductor and with plain Claude Code, scored only by checks Conductor does not control."*
   * **Context:** Found in the main header of `bulletproof-evals-README.md`, defining the fundamental objective of comparing **Conductor** against **Claude Code** through impartial third-party metrics.

2. **Test Sealing Integrity**
   > *"Hidden acceptance tests, written by a sceptic and sealed before any run : their sha256 manifest is committed first, and every scoring pass verifies it."*
   * **Context:** Located under the architectural overview section, detailing how pre-run cryptographic commits prevent test tampering or LLM over-fitting.

3. **Evaluation Objectivity**
   > *"Requirement coverage against the acceptance criteria. No LLM judge."*
   * **Context:** Highlights that target software scoring relies entirely on deterministic criteria and external tools (**Code Hardener**, **ZAP**, **Nuclei**) rather than subjective AI-based evaluation.

4. **Transparent Reporting**
   > *"The report shows every run, including the ones Conductor loses."*
   * **Context:** Emphasizes absolute reporting transparency across all test runs without filtering negative results.

5. **Operational Status**
   > *"Unsealed. No hidden tests have been sealed and no runs have been made."*
   * **Context:** Positioned under the **Status** section, establishing the baseline state of the repository prior to formal benchmark initiation.

---

## Actionable Insights

* **Dependency Preparation:** Prior to running system validation tests, ensure the local environment contains standard hashing tooling (`sha256sum` or `shasum`) for `tests/test-seal.sh` alongside the Python `jsonschema` library for `python3 tests/test-schema.py`.
* **Verification Workflow:** Utilize `scripts/verify-seal.sh` within automated pipelines to ensure test files match `sealed/MANIFEST.sha256` before authorizing any scoring pass, taking advantage of the non-zero exit code on unsealed or modified tests.
* **Task Management Alignment:** Refer to `docs/PLAN.md` to track implementation progress against task-level plan checklists.
* **Handling Test Artifacts:** Adhere strictly to the repository security protocols by avoiding manual commits of hidden test files or bypasses of `.gitignore`, ensuring that test directories avoid symlinks, modifications, or empty structures that trigger negative control failures.