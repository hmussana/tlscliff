from __future__ import annotations

from tlscliff.redaction import AccountAliaser


def test_arn_account_aliased_stably() -> None:
    aliaser = AccountAliaser()
    a = "arn:aws:acm:eu-central-1:111122223333:certificate/abc"
    b = "arn:aws:acm:us-east-1:111122223333:certificate/def"
    c = "arn:aws:acm:eu-central-1:999988887777:certificate/ghi"
    assert aliaser.redact_text(a) == "arn:aws:acm:eu-central-1:acct_1:certificate/abc"
    assert aliaser.redact_text(b) == "arn:aws:acm:us-east-1:acct_1:certificate/def"
    assert aliaser.redact_text(c) == "arn:aws:acm:eu-central-1:acct_2:certificate/ghi"


def test_redact_nested_object() -> None:
    aliaser = AccountAliaser()
    obj = {
        "arn": "arn:aws:kms:eu-central-1:123456789012:key/abcd",
        "nested": ["arn:aws:acm:eu-central-1:123456789012:certificate/x"],
    }
    out = aliaser.redact_obj(obj)
    assert "123456789012" not in str(out)
    assert "acct_1" in out["arn"]
