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

from wyrm.security.store import host_in_scope, scope_tokens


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


def test_several_targets_on_one_line():
    """A user who types scope entries separated by commas/spaces/semicolons (like other tools accept) must still
    match — the whole line used to become one broken pattern that matched nothing."""
    assert host_in_scope("sub.example.com", ["*.example.com, *.test.com"])
    assert host_in_scope("api.test.com", ["*.example.com, *.test.com"])
    assert host_in_scope("api.test.com", ["*.example.com *.test.com"])        # spaces
    assert host_in_scope("api.test.com", ["*.example.com;*.test.com"])        # semicolons
    # exclusion still wins when bundled on one line
    assert not host_in_scope("admin.example.com", ["*.example.com, !admin.example.com"])
    assert host_in_scope("app.example.com", ["*.example.com, !admin.example.com"])


def test_scope_tokens_splits_and_keeps_cidr():
    assert scope_tokens(["*.a.com, *.b.com"]) == ["*.a.com", "*.b.com"]
    assert scope_tokens(["10.0.0.0/24"]) == ["10.0.0.0/24"]          # CIDR slash is not a separator
    assert scope_tokens("*.a.com *.b.com") == ["*.a.com", "*.b.com"]  # accepts a bare string too
