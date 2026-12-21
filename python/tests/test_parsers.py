from __future__ import annotations

import json
from pathlib import Path

import pytest

from bigtechdetector._engine import (
    _ascii_lower,
    _email_domain,
    _matcher,
    parse_git_user_email,
    parse_krb5_default_realm,
    parse_resolv_conf,
)


class TestResolvConf:
    def test_search_and_domain_all_lines(self):
        text = "domain a.example\nsearch b.example. C.Example\nsearch d.example\n"
        assert parse_resolv_conf(text) == ["a.example", "b.example", "c.example", "d.example"]

    @pytest.mark.parametrize("comment", ["#", ";", "   #"])
    def test_comments(self, comment):
        assert parse_resolv_conf(f"{comment} search google.com\n") == []

    def test_keyword_must_be_first_token(self):
        assert parse_resolv_conf("nameserver 1.1.1.1 search google.com\noptions search\n") == []

    def test_keyword_is_case_sensitive_like_libc(self):
        assert parse_resolv_conf("SEARCH google.com\n") == []

    def test_tabs_crlf_and_empty(self):
        assert parse_resolv_conf("\r\nsearch\tx.example\t\ty.example\r\n\n") == ["x.example", "y.example"]

    def test_bare_keyword(self):
        assert parse_resolv_conf("search\ndomain\n") == []

    def test_root_dot_dropped(self):
        assert parse_resolv_conf("search .\n") == []


class TestKrb5:
    def test_basic(self):
        assert parse_krb5_default_realm("[libdefaults]\n default_realm = ANT.AMAZON.COM\n") == "ANT.AMAZON.COM"

    def test_only_libdefaults(self):
        assert parse_krb5_default_realm("[realms]\ndefault_realm = A.COM\n") is None

    def test_first_wins(self):
        assert parse_krb5_default_realm("[libdefaults]\ndefault_realm = A\ndefault_realm = B\n") == "A"

    def test_comments_and_whitespace(self):
        text = "# x\n; y\n  [ libdefaults ]  \n\tdefault_realm=EX.COM\t\n"
        assert parse_krb5_default_realm(text) == "EX.COM"

    def test_similar_key(self):
        assert parse_krb5_default_realm("[libdefaults]\ndefault_realms = A\n") is None

    def test_empty_value(self):
        assert parse_krb5_default_realm("[libdefaults]\ndefault_realm =\n") is None


class TestGitConfig:
    def test_basic(self):
        assert parse_git_user_email("[user]\n\temail = a@b.com\n") == "a@b.com"

    def test_case_insensitive_names_and_quotes(self):
        assert parse_git_user_email('[USER]\nEMAIL = "a@b.com"\n') == "a@b.com"

    def test_last_wins(self):
        assert parse_git_user_email("[user]\nemail=a@x.com\n[core]\n[user]\nemail=b@y.com\n") == "b@y.com"

    def test_subsection_ignored(self):
        assert parse_git_user_email('[user "work"]\nemail = a@b.com\n') is None

    def test_other_section(self):
        assert parse_git_user_email("[sendemail]\nemail = a@b.com\n") is None

    def test_key_on_header_line(self):
        assert parse_git_user_email("[user] email = a@b.com\n") == "a@b.com"

    def test_broken_header(self):
        assert parse_git_user_email("[user\nemail = a@b.com\n") is None

    @pytest.mark.parametrize("email,domain", [
        ("a@Google.COM", "google.com"),
        ("a@b@c.com", "c.com"),
        ("no-at-sign", None),
        ("a@", None),
        ("a@corp.google.com.", "corp.google.com"),
        (None, None),
    ])
    def test_email_domain(self, email, domain):
        assert _email_domain(email) == domain


class TestMatchers:
    @pytest.mark.parametrize("value,ok", [
        ("x.com", True), ("corp.x.com", True), ("a.b.x.com", True), ("X.COM", True),
        ("box.com", False), ("x.com.evil", False), ("xx.com", False), ("com", False), ("", False),
        (".x.com", True),
    ])
    def test_domain(self, value, ok):
        assert _matcher("domain", True)(value, "x.com") is ok

    def test_case_sensitive_by_default(self):
        assert _matcher("equals", False)("google", "Google") is False
        assert _matcher("equals", True)("GOOGLE", "google") is True

    def test_ascii_only_case_folding(self):
        # Unicode-aware lowering would turn the Kelvin sign into "k"; the spec forbids that.
        assert _ascii_lower("\u212a") == "\u212a"
        assert _ascii_lower("ÄBC") == "Äbc"
        assert _matcher("equals", True)("\u212a", "k") is False


VECTORS = json.loads((Path(__file__).resolve().parents[2] / "spec" / "parsers.json").read_text(encoding="utf-8"))
PARSERS = {"resolv_conf": parse_resolv_conf, "krb5_default_realm": parse_krb5_default_realm,
           "git_user_email": parse_git_user_email, "email_domain": _email_domain}


@pytest.mark.parametrize("kind,text,expected", [(k, t, e) for k in PARSERS for t, e in VECTORS[k]])
def test_shared_parser_vectors(kind, text, expected):
    assert PARSERS[kind](text) == expected


@pytest.mark.parametrize("match,ci,value,pattern,expected", VECTORS["match"])
def test_shared_matcher_vectors(match, ci, value, pattern, expected):
    ci = ci or match == "domain"
    assert _matcher(match, ci)(value, _ascii_lower(pattern) if ci else pattern) is expected
