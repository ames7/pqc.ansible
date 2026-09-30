# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

"""Shared PQC version and algorithm checks for collection modules."""

import re

_OPENSSL_VERSION = re.compile(r'OpenSSL\s+(\d+)\.(\d+)\.(\d+)')

# Marker, then whether the match must end on a non-letter.
# Short names such as "bike" must not match the start of a longer word.
_PQC_MARKERS = (
    (r'm-?l-?k-?e-?m', False),
    (r'k-?y-?b-?e-?r', False),
    (r's-?n-?t-?r-?u-?p', False),
    (r'd-?i-?l-?i-?t-?h-?i-?u-?m', False),
    (r'm-?l-?d-?s-?a', False),
    (r's-?p-?h-?i-?n-?c-?s', False),
    (r's-?l-?h-?d-?s-?a', False),
    (r'f-?a-?l-?c-?o-?n', False),
    (r'f-?r-?o-?d-?o-?k-?e-?m', False),
    (r'm-?c-?e-?l-?i-?e-?c-?e', False),
    (r'b-?i-?k-?e', True),
    (r'h-?q-?c', True),
)


def _marker_pattern(body, bounded):
    """Build a token-boundary pattern for one algorithm marker."""
    tail = r'(?:[^a-z]|$)' if bounded else r''
    return r'(?:^|[^a-z])(?:' + body + r')' + tail


_PQC_ALGORITHM = re.compile(
    '|'.join(_marker_pattern(body, bounded) for body, bounded in _PQC_MARKERS),
    re.IGNORECASE,
)


def parse_openssl_version(version_string):
    """Return (major, minor, patch) from an OpenSSL version line, or None."""
    match = _OPENSSL_VERSION.search(version_string)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def openssl_version_at_least(version_string, minimum):
    """Return True when the OpenSSL version tuple is >= minimum."""
    parsed = parse_openssl_version(version_string)
    if parsed is None:
        return False
    return parsed >= minimum


def algorithm_is_pqc(algorithm_string):
    """Return True when a crypto string names a PQC algorithm token.

    Matches mlkem, sntrup, kyber, and the NIST signature names on token
    boundaries. The bare word "pqc" is not an algorithm and does not match,
    so a filesystem path that contains that word is not treated as ready.
    """
    if not algorithm_string:
        return False
    return _PQC_ALGORITHM.search(algorithm_string) is not None


def profile_enables_pqc(profile):
    """Return True when a crypto-policy profile has a PQC subpolicy component.

    Components are split on ':'. Only an exact component named "pqc" counts,
    so "NOPQC" and override file paths do not pass.
    """
    if not profile:
        return False
    components = [part.strip().lower() for part in str(profile).split(':')]
    return 'pqc' in components
