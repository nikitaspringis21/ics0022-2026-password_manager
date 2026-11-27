"""Input-validation edge cases for every entry field and the user name."""
import pytest

from pwmanager import validation as v
from pwmanager.models import Entry


@pytest.mark.parametrize("title", ["", "   ", "a" * 101, "bad\x1b[2Jtitle", "nul\x00", "tab\there",
                                   "new\nline", "rtl‮override", 123, None])
def test_bad_titles_rejected(title):
    with pytest.raises(v.ValidationError):
        v.clean_title(title)


def test_title_is_stripped_and_normalised():
    assert v.clean_title("  GitHub  ") == "GitHub"
    assert v.clean_title("café") == "café"  # NFD -> NFC
    assert v.clean_title("a" * 100) == "a" * 100     # boundary accepted
    assert v.clean_title("Paß wörter ☃") == "Paß wörter ☃"


@pytest.mark.parametrize("url", ["javascript:alert(1)", "file:///etc/passwd", "ftp://x.org",
                                 "https://", "http://exa mple.com", "example.com",
                                 "https://" + "a" * 2050, "data:text/html,<script>"])
def test_bad_urls_rejected(url):
    with pytest.raises(v.ValidationError):
        v.clean_url(url)


@pytest.mark.parametrize("url", ["", "https://github.com", "http://localhost:8080/login?x=1",
                                 "HTTPS://EXAMPLE.ORG"])
def test_good_urls_accepted(url):
    assert v.clean_url(url) == url


def test_notes_allow_newlines_but_not_escapes():
    assert v.clean_notes("line1\nline2\tx") == "line1\nline2\tx"
    with pytest.raises(v.ValidationError):
        v.clean_notes("\x1b]0;evil\x07")
    with pytest.raises(v.ValidationError):
        v.clean_notes("x" * 4097)
    assert len(v.clean_notes("x" * 4096)) == 4096


@pytest.mark.parametrize("pw", ["", "a\x00b", "x" * 1025, None, b"bytes"])
def test_bad_passwords_rejected(pw):
    with pytest.raises(v.ValidationError):
        v.clean_password(pw)


def test_password_whitespace_preserved():
    assert v.clean_password("  spaced  ") == "  spaced  "


@pytest.mark.parametrize("user", ["", "a" * 33, "../bob", "al ice", "bob\n", "名前", None])
def test_bad_user_names(user):
    with pytest.raises(v.ValidationError):
        v.clean_user(user)


def test_username_field_rejects_control_chars():
    with pytest.raises(v.ValidationError):
        v.clean_username("alice\r\nInjected: header")


def test_error_message_never_contains_value():
    secret = "S3cret\x00Value"
    with pytest.raises(v.ValidationError) as exc:
        v.clean_password(secret)
    assert secret not in str(exc.value) and "S3cret" not in str(exc.value)


def test_master_password_length_cap():
    v.check_master_password_length("x" * 1024)
    with pytest.raises(v.ValidationError):
        v.check_master_password_length("x" * 1025)


def test_entry_from_dict_validates_untrusted_data():
    good = Entry(title="ok", username="u", password="p", owner="alice").to_dict()
    assert Entry.from_dict(good).title == "ok"
    for bad in ({**good, "title": "\x1b[31m"}, {**good, "password": 5},
                {**good, "url": "javascript:x"}, {**good, "owner": "../x"}, "not a dict"):
        with pytest.raises((v.ValidationError, TypeError)):
            Entry.from_dict(bad)
