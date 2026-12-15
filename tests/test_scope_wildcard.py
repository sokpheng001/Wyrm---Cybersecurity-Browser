#------------------------------------------------------------------------------
# Wyrm — tests/test_scope_wildcard.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan
#------------------------------------------------------------------------------
"""Engagement scope: one '*.domain.com' alias puts the apex domain AND every subdomain in scope, so a whole
target can be covered with a single line instead of listing each host."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm.security.store import host_in_scope


def test_wildcard_covers_apex_and_all_subdomains():
    scope = ["*.domain.com"]
    assert host_in_scope("domain.com", scope)            # the apex itself
    assert host_in_scope("sub.domain.com", scope)        # a subdomain
    assert host_in_scope("a.b.domain.com", scope)        # a deep subdomain
    assert not host_in_scope("domain.com.evil.com", scope)   # suffix trick, not in scope
    assert not host_in_scope("notdomain.com", scope)
    assert not host_in_scope("other.com", scope)


def test_bare_host_is_only_that_host():
    scope = ["domain.com"]
    assert host_in_scope("domain.com", scope)
    assert not host_in_scope("sub.domain.com", scope)    # a bare host does NOT include subdomains


def test_exclusion_overrides_wildcard():
    scope = ["*.domain.com", "!admin.domain.com"]
    assert host_in_scope("app.domain.com", scope)
    assert not host_in_scope("admin.domain.com", scope)  # excluded even though the wildcard would include it


def test_middle_wildcard():
    assert host_in_scope("api-2.domain.com", ["api-*.domain.com"])
    assert not host_in_scope("web.domain.com", ["api-*.domain.com"])
