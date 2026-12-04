"""Classical-only key exchange that a config file proves on its own."""

import pytest

from src.scanner.config_parser import ConfigParser
from src.utils.i18n import _STRINGS

ECDHE = "ECDHE-RSA-AES256-GCM-SHA384"


def _key_exchange(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content)
    result = ConfigParser().scan_file(str(path))
    return [f.algorithm for f in result.findings if f.component == "Key Exchange"]


@pytest.mark.parametrize(("name", "content"), [
    ("nginx.conf", f"server {{ ssl_protocols TLSv1.2; ssl_ciphers {ECDHE}; }}"),
    ("httpd.conf", "SSLProtocol -all +TLSv1.2\n"),
    ("httpd.conf", "SSLProtocol TLSv1.2\n"),
    ("httpd.conf", "SSLProtocol all -TLSv1.3\n"),
    ("haproxy.cfg", "global\n  ssl-default-bind-options ssl-max-ver TLSv1.2\n"),
    ("haproxy.cfg", "frontend f\n  bind :443 ssl crt a.pem no-tlsv13\n"),
])
def test_disabled_tls13_is_reported(tmp_path, name, content):
    assert _key_exchange(tmp_path, name, content) == ["TLS 1.3 disabled"]


@pytest.mark.parametrize(("name", "content"), [
    # TLS 1.3 negotiates the hybrid group whatever the TLS 1.2 suites are.
    ("nginx.conf", f"server {{ ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers {ECDHE}; }}"),
    ("nginx.conf", f"# ssl_protocols TLSv1.2;\nserver {{ ssl_ciphers {ECDHE}; }}"),
    ("httpd.conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n"),
    ("httpd.conf", "SSLProtocol -all +TLSv1.2 +TLSv1.3\n"),
    ("httpd.conf", "#SSLProtocol TLSv1.2\nSSLProtocol all\n"),
    ("haproxy.cfg", "global\n  ssl-default-bind-options ssl-min-ver TLSv1.2\n"),
    ("haproxy.cfg", "backend b\n  server s 10.0.0.1:443 ssl ssl-max-ver TLSv1.2\n"),
])
def test_tls13_left_enabled_is_not_reported(tmp_path, name, content):
    assert _key_exchange(tmp_path, name, content) == []


@pytest.mark.parametrize("suite", ["AES256-SHA", "AES128-GCM-SHA256", "DES-CBC3-SHA"])
def test_static_rsa_suites_are_reported_once(tmp_path, suite):
    content = f"server {{ ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers {ECDHE}:{suite}:AES128-SHA; }}"
    assert _key_exchange(tmp_path, "nginx.conf", content) == ["RSA key exchange"]


def test_excluded_static_rsa_suite_is_not_reported(tmp_path):
    content = f"server {{ ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers {ECDHE}:!AES256-SHA; }}"
    assert _key_exchange(tmp_path, "nginx.conf", content) == []


def test_no_findings_does_not_claim_safety():
    messages = _STRINGS["no_findings"]
    assert "safe" not in messages["en"]
    assert "có vẻ an toàn" not in messages["vi"]
