"""Model endpoints behind an internal certificate authority, and the messages of the endpoint test."""
from __future__ import annotations

import datetime
import ipaddress
import os
import socket
import ssl
import threading
from http.server import ThreadingHTTPServer

import pytest

from agents import gateway
from evals import mock_llm


class _QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):   # a refused handshake is the point of some tests
        pass


@pytest.fixture(scope="module")
def https_endpoint(tmp_path_factory):
    """The mock model served over HTTPS with a certificate signed by nobody the machine trusts."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    folder = tmp_path_factory.mktemp("tls")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Internal CA"),
                      x509.NameAttribute(NameOID.COMMON_NAME, "test-llm.local")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                   .not_valid_after(now + datetime.timedelta(days=2))
                   .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
                   .sign(key, hashes.SHA256()))
    cert_file, key_file = folder / "internal-ca.pem", folder / "server.key"
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = _QuietServer(("127.0.0.1", port), mock_llm.Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"https://127.0.0.1:{port}/v1", str(cert_file)
    server.shutdown()


@pytest.fixture(autouse=True)
def only_process_environment(monkeypatch):
    """Settings come from the test's own environment, never from the real .env."""
    monkeypatch.setattr(gateway, "env_value", lambda name: (os.getenv(name) or "").strip())
    for name in ("LLM_CA_BUNDLE", "LLM_VERIFY_TLS"):
        monkeypatch.delenv(name, raising=False)


def endpoint(url: str, **settings) -> gateway.Endpoint:
    return gateway.Endpoint(name="Internal model", url=url, id="t1", **settings)


# ---- certificates -------------------------------------------------------------------------------
def test_untrusted_internal_certificate_fails_with_a_plain_explanation(https_endpoint):
    url, _ = https_endpoint
    health = gateway.probe(endpoint(url), timeout=10)
    assert not health.ok and "certificate" in health.error.lower()
    assert "does not trust" in health.problem and "Test Internal CA" in health.problem     # names the issuer
    assert "CA bundle file" in health.fix and "LLM_CA_BUNDLE" in health.fix and "Check the TLS certificate" in health.fix


def test_the_endpoints_own_ca_bundle_makes_it_trusted(https_endpoint):
    url, ca_file = https_endpoint
    health = gateway.probe(endpoint(url, ca_bundle=ca_file), timeout=10)
    assert health.ok and "ENDPOINT_OK" in health.answer and health.problem == ""


def test_one_shared_ca_bundle_covers_every_endpoint_including_llm_base_url(https_endpoint, monkeypatch):
    url, ca_file = https_endpoint
    monkeypatch.setenv("LLM_CA_BUNDLE", ca_file)
    assert gateway.probe(endpoint(url), timeout=10).ok
    from_environment = gateway.Endpoint(name="LLM_BASE_URL", url=url, id="environment", source=gateway.ENV_SOURCE)
    assert gateway.probe(from_environment, timeout=10).ok


def test_the_check_can_be_switched_off_per_endpoint_and_for_llm_base_url(https_endpoint, monkeypatch):
    url, _ = https_endpoint
    assert gateway.probe(endpoint(url, verify_tls=False), timeout=10).ok
    monkeypatch.setenv("LLM_BASE_URL", url)
    monkeypatch.setattr("agents.base_agent.dotenv_values", lambda *a, **k: {})
    assert gateway.environment_endpoint().verify_tls is True               # on unless told otherwise
    monkeypatch.setenv("LLM_VERIFY_TLS", "false")
    environment = gateway.environment_endpoint()
    assert environment.verify_tls is False and gateway.probe(environment, timeout=10).ok


def test_a_missing_or_broken_ca_file_is_reported_not_ignored(https_endpoint, tmp_path, monkeypatch):
    url, _ = https_endpoint
    health = gateway.probe(endpoint(url, ca_bundle=str(tmp_path / "nope.pem")), timeout=10)
    assert not health.ok and "does not exist where the app runs" in health.error
    assert "cannot be used" in health.problem
    broken = tmp_path / "broken.pem"
    broken.write_text("this is not a certificate", encoding="utf-8")
    monkeypatch.setenv("LLM_CA_BUNDLE", str(broken))
    assert "not a readable PEM" in gateway.probe(endpoint(url), timeout=10).error


# ---- messages -------------------------------------------------------------------------------------
@pytest.mark.parametrize("error, status, expected_problem, expected_fix", [
    ("could not connect: [Errno -2] Name or service not known", None, "could not be found (DNS)", "Check the URL"),
    ("could not connect: [Errno 111] Connection refused", None, "refused the connection", "port"),
    ("no answer within 60 s", None, "No answer arrived in time", "firewall"),
    ("HTTP 404: Not Found", 404, "nothing exists at this URL path", "/v1/chat/completions"),
    ("HTTP 400: Invalid model name passed in model=foo", 400, "does not know the model name", "model name"),
    ("HTTP 429: slow down", 429, "rate-limiting", "Wait"),
    ("HTTP 503: upstream unavailable", 503, "internal error", "logs"),
    ("it answered, but not with ENDPOINT_OK", None, "reachable and answered", "model name"),
    ("the answer has no choices[0].message", None, "format", "style"),
    ("could not connect: certificate verify failed: Hostname mismatch, certificate is not valid for 'x'", None,
     "different host name", "host name"),
])
def test_each_kind_of_failure_gets_its_own_explanation(error, status, expected_problem, expected_fix):
    problem, fix = gateway.explain(error, endpoint("http://127.0.0.1:9/v1"), status)
    assert expected_problem in problem and expected_fix in fix


def test_a_rejected_key_points_at_the_missing_variable(monkeypatch):
    keyed = endpoint("http://127.0.0.1:9/v1", api_key_env="LITELLM_API_KEY")
    monkeypatch.delenv("LITELLM_API_KEY", raising=False)
    problem, fix = gateway.explain("HTTP 401: Authentication Error", keyed, 401)
    assert "LITELLM_API_KEY" in problem and "is not set where the app runs" in problem and "environment variables" in fix
    monkeypatch.setenv("LITELLM_API_KEY", "set-for-the-test")
    problem, _ = gateway.explain("HTTP 401: Authentication Error", keyed, 401)
    assert "rejected the API key" in problem


def test_the_llm_base_url_endpoint_is_told_to_use_variables_not_the_page():
    from_environment = gateway.Endpoint(name="LLM_BASE_URL", url="https://127.0.0.1:9/v1", source=gateway.ENV_SOURCE)
    _, fix = gateway.explain("could not connect: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
                             "self signed certificate in certificate chain", from_environment)
    assert "LLM_CA_BUNDLE" in fix and "LLM_VERIFY_TLS=false" in fix and "'CA bundle file'" not in fix
