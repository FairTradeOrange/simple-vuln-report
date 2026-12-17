---
name: validate-report
description: Validate generated Nessus HTML reports after changes.
---

# Report validation

1. Run all existing unit tests.

2. Generate reports from both Nessus sample files.

3. Verify that:
   - Asset counts match the XML export.
   - Finding counts match the XML export.
   - Plugin groups contain the expected findings.
   - Every internal link has a valid target.
   - Only one report pane is visible.
   - Plugin output is correctly escaped.
   - No external resources are required.

4. Test desktop and mobile layouts.

5. Report any regressions and failed checks.