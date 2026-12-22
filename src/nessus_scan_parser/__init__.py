"""Shared parser for Nessus XML reports."""

from .nessus_scan_parser import NessusXMLParser, parse_scan

__all__ = ["NessusXMLParser", "parse_scan"]
