# SENTINEL FIM
## Project Requirements & Software Requirements Specification (SRS)

**Project:** File Integrity Monitoring & Tamper Detection System
**Version:** 1.0
**Development Level:** Beginner to Intermediate
**Primary Language:** Python 3.11+
**Target Platforms:** Windows and Linux
**Application Type:** Defensive Cybersecurity Tool

### 1. Project Objective

Develop a modular, reliable and security-focused File Integrity Monitoring (FIM) application that monitors selected files and directories, detects unexpected filesystem changes, verifies file integrity using SHA-256 cryptographic hashes, and generates security alerts and reports.

### 2. Core Functional Requirements

- Directory and recursive file monitoring.
- Multiple directory support.
- SHA-256 file fingerprint generation.
- Initial baseline creation and management.
- File modification detection.
- File deletion detection.
- New file detection.
- File rename and movement detection.
- Real-time monitoring using Watchdog.
- Periodic integrity verification.
- Alert generation and event classification.
- SQLite-based event storage.
- JSON, CSV and Markdown reporting.
- Configuration and exclusion management.
- Baseline integrity verification using HMAC-SHA-256.

### 3. Technical Requirements

- Python 3.11+
- hashlib
- pathlib
- os
- watchdog
- SQLite
- json
- csv
- logging
- argparse
- pytest
- GitHub Actions

### 4. Security Requirements

- Protect baseline integrity.
- Keep the HMAC secret separate from the baseline.
- Validate filesystem paths.
- Handle symbolic links safely.
- Avoid following untrusted links outside configured monitoring boundaries.
- Never modify monitored files.
- Never automatically trust unexpected file changes.
- Record baseline update operations.
- Handle permission errors securely.
- Prevent sensitive runtime data from entering Git commits.

### 5. Development Phases

1. Project Foundation
2. Cryptographic Hashing Engine
3. Baseline Management
4. Change Detection Engine
5. Real-Time Monitoring
6. Alerts and Reporting
7. Security Hardening and Testing
8. Final Audit and Documentation

### 6. Testing Requirements

Test all major file events, baseline modification, permission failures, empty directories, large files, concurrent changes, event duplication, and cross-platform behavior.

### 7. Final Deliverables

- Modular Python source code.
- Professional README.
- Architecture diagram.
- Automated unit and integration tests.
- GitHub Actions CI.
- Sample security reports.
- Installation and usage guide.
- Security limitations documentation.
- Five to six genuine screenshots.
- Final implementation report.
- Final testing and security audit report.

### 8. Completion Criteria

The application must satisfy all core functional requirements, pass its automated test suite, correctly detect controlled filesystem changes, verify baseline integrity, generate accurate reports, and provide reproducible installation instructions.

### 9. Development Rules

- Follow the eight development phases sequentially.
- Prepare a phase-specific implementation plan before coding.
- Review existing code before modifying it.
- Never fabricate test results or screenshots.
- Never claim unsupported security capabilities.
- Preserve working functionality.
- Do not commit, push, merge or modify the main branch without explicit authorization.
- Provide a completion report after every development phase.