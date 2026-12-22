# AGENTS.md

## Project overview

This project converts Nessus XML exports into standalone,
interactive HTML reports for vulnerability management.

The primary goal is to support vulnerability assessment,
remediation planning and asset analysis.

See [docs/decisions.md](docs/decisions.md) for the module boundaries,
design decisions and open questions. Usage examples are in README.md.

## Architecture

- Python handles XML parsing and data aggregation.
- Jinja2 renders the HTML report.
- Vanilla JavaScript provides client-side interaction.
- CSS defines the visual appearance.
- All resources are embedded into the generated HTML.

## Design requirements

- Preserve the single-file HTML architecture.
- Keep direct report generation independent of SQLite and network services.
- Keep the optional local web interface read-only and bound to loopback.
- Reuse the report templates for web views and standalone downloads.
- Every archived scan must be exportable as a standalone offline HTML file.
  With the same renderer version, verify byte equality against a direct export.
- Reports must work completely offline.
- Do not introduce external CDNs or remote resources.
- Only one report view should be visible at a time.
- Preserve existing URL fragments and navigation.
- Keep the report UI in English.
- Follow the existing visual design.

## Data handling

- Treat all imported XML content as untrusted data.
- Preserve HTML escaping.
- Never commit real scan reports or credentials.
- Use synthetic or approved sample data for testing.
- Preserve duplicate finding instances.
- Identify assets using their report-local asset ID.
- Distinguish missing values from zero values.

## Development

- Use Python 3.14 and the project virtual environment.
- Prefer existing dependencies.
- Keep parsing, aggregation and presentation separate.
- Add regression tests for bug fixes.
- Update documentation when changing user-facing behavior.

## Validation

Run the test suite:

    .venv/bin/python -m unittest discover -s tests -v

Include the optional API transport tests with:

    uv run --locked --all-extras python -m unittest discover -s tests -v

Generate a sample report:

    .venv/bin/python -m nessus_scan_report.nessus_report \
        input_samples/example_v2.nessus \
        -o output/example.html

Ensure the output directory exists before generation.

For UI changes, verify navigation, filters, direct links
and responsive layouts.

## Git workflow

- Use descriptive English commit messages.
- Keep unrelated changes separate.
- Do not commit generated reports.
- Push only when explicitly requested.

## Reporting semantics

- Only Low, Medium, High and Critical findings count
  towards vulnerability statistics.
- Informational findings remain available for inventory
  and technical analysis.
- Do not use plugin counts as a risk metric.
- Preserve individual finding instances.
- Count affected assets by their report-local asset ID.
- Keep original remediation guidance traceable.
- Treat missing remediation guidance separately.
- Never generate undocumented remediation instructions.

## API integration

- API support must remain optional.
- Local report generation must work without API access.
- Never include credentials in generated reports.
- Preserve TLS certificate verification.
- Use mocked API responses for automated tests.

## Export requirements

- Preserve active table filters when exporting.
- Escape untrusted spreadsheet values.
- Keep all export functionality available offline.
