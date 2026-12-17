#  DRUID – Intelligent Multi-Format File Security Scanner and Analysis System

DRUID is a Python static analysis tool that inspects suspicious files **without executing them**. It explains its findings, gives a risk score and produces downloadable reports.

## Problem

People often receive files such as documents, installers, archives and scripts without knowing whether they are safe to open. A file's extension can be misleading, and many tools give a verdict without explaining it.

DRUID offers an offline first check that shows **what** looks suspicious, **why** it matters and **how much** it adds to the risk score.

## Core Features

1. **File identification:** Detects the real file type, flags extension mismatches and generates MD5 and SHA-256 hashes.
2. **Multi-format static analysis:** Inspects APK, PDF, ZIP, EXE, DLL, Python and JavaScript files.
3. **Explainable risk scoring:** Scores files from 0 to 100, shows each finding's contribution and avoids duplicate scoring.
4. **Interactive dashboard:** Streamlit interface with charts, severity-wise findings and session scan history.
5. **Downloadable reports:** PDF, HTML and JSON reports with metadata, hashes, findings and recommendations.

## Folder Structure

DRUID/
│
├── app.py
├── README.md
│
├── .streamlit/
│ └── config.toml
│
├── .venv/
│
├── analyzers/
│ ├── apk_analyzer.py/
│ ├── common.py/
│ ├── javascript_analyzer.py/
│ ├── pdf_analyzer.py/
│ ├── pe_analyzer.py/
│ ├── python_analyzer.py/
│ └── zip_analyzer.py/
│
├── core/
│ ├── config.py
│ ├── file_identifier.py/
│ ├── hashing.py/
│ ├── metadata.py/
│ ├── models.py/
│ ├── risk_engine.py/
│ └── scanner.py/
│
├── documents/
│ ├── .github/
│ ├── requirements.txt
│ ├── .gitignore
│ │
│ └── docs/
│ ├── plan.md
│ ├── requirements.md
│ ├── security.md/
│ ├── system-setup.md/
│ ├── threat_model.md/
│ └── userguide.md/
│
├── reports/
│ ├── html_report.py/
│ ├── json_report.py/
│ └── pdf_report.py/
│
├── tests/
│ ├── conftest.py
│ ├── test_analyzer.py/
│ ├── test_file_identifier.py/
│ ├── test_hashing.py/
│ ├── test_reports.py/
│ └── test_risk_engine.py/
│
├── utils/
│ ├── helpers.py/
│ └── validators.py/
│
├── __pycache__/
├── pytest.ini
└── .pytest_cache/

## Setup

Requires Python 3.11 or newer. Commands are for Windows PowerShell, run from the project folder.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If activation is blocked, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned` first.

On Linux or macOS, activate with `source .venv/bin/activate`.

## Run

```powershell
streamlit run app.py
```

Open http://localhost:8501 in your browser. Scanning works offline once dependencies are installed.

## Test

```powershell
python -m pytest
```

Tests use harmless synthetic files. No real malware is included.

## Usage Demo

1. Create a file named `demo.py` containing the text below. **Do not run it**; DRUID only reads it.

   ```python
   import os
   os.system("echo harmless")
   ```

2. Start DRUID, upload `demo.py` and press **Scan file**.
3. The expected result is a **HIGH** severity "Shell command execution" finding and a score of 25/100 (**GUARDED**).
4. Review the tabs, then download a PDF, HTML or JSON report.

## Screenshots

_Add images to a `screenshots/` folder using these names._

| View | Screenshot |
|---|---|
| Overview | ![Overview](screenshots/overview.png) |
| Findings | ![Findings](screenshots/findings.png) |
| File information | ![File information](screenshots/file-info.png) |
| Report | ![Report](screenshots/report.png) |

## Limitations

- DRUID is a heuristic scanner, not an antivirus. Findings are indicators, not proof of malware.
- A low score does not guarantee that a file is safe.
- False positives and missed threats are possible, especially with obfuscated code.
- There is no dynamic analysis, sandbox or signature database.
- JavaScript analysis uses text patterns, not a full parser.
- Digital signatures are not verified.
- The upload limit is 50 MB.

## Future Scope

- YARA rule support.
- A JavaScript syntax-tree parser.
- Batch and folder scanning.
- Persistent scan history.
- Parsers running in an isolated process with time and memory limits.
- A command-line interface.
- Dynamic analysis.

## AI Tools Used

- **IBM Bob:** used for debugging.
- **Claude (Anthropic):** used to generate the architecture, source code, tests and documentation.

## License

Released under the MIT License. See [LICENSE](LICENSE).


