"""Tests for the sizes, names and rates reported by the benchmarks."""

import sys
from types import SimpleNamespace

import pytest

from src.benchmarker import throughput_bench
from src.benchmarker.encaps_bench import bench_kem_encaps_classical
from src.benchmarker.keygen_bench import bench_sign_keygen_pqc
from src.benchmarker.sign_bench import bench_sign_pqc
from src.benchmarker.tls_handshake_bench import (
    bench_tls_handshake_classical,
    bench_tls_handshake_pqc,
)

ML_KEM_768_PUBLIC_KEY = 1184
ML_KEM_768_CIPHERTEXT = 1088
ML_DSA_65_SIGNATURE = 3309


class _FakeKEM:
    def __init__(self, name):
        self.name = name

    def generate_keypair(self):
        return b"p" * ML_KEM_768_PUBLIC_KEY

    def encap_secret(self, public_key):
        return b"c" * ML_KEM_768_CIPHERTEXT, b"s" * 32


class _FakeSignature:
    def __init__(self, name):
        self.name = name

    def generate_keypair(self):
        return b"p" * 1952

    def export_secret_key(self):
        return b"k" * 4032

    def sign(self, message):
        return b"s" * ML_DSA_65_SIGNATURE

    def verify(self, message, signature, public_key):
        return True


@pytest.fixture
def fake_oqs(monkeypatch):
    """A liboqs that only knows the standardized algorithm names."""
    fake = SimpleNamespace(
        KeyEncapsulation=_FakeKEM,
        Signature=_FakeSignature,
        get_enabled_kem_mechanisms=lambda: ["ML-KEM-768"],
        get_enabled_sig_mechanisms=lambda: ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
    )
    monkeypatch.setitem(sys.modules, "oqs", fake)
    return fake


def test_pqc_handshake_counts_public_key_and_ciphertext(fake_oqs):
    pqc, hybrid = bench_tls_handshake_pqc(iterations=1, warmup=0)

    assert pqc.kex_bytes == ML_KEM_768_PUBLIC_KEY + ML_KEM_768_CIPHERTEXT
    assert pqc.total_bytes == pqc.kex_bytes + ML_DSA_65_SIGNATURE
    assert hybrid.kex_bytes == 2 * 32 + ML_KEM_768_PUBLIC_KEY + ML_KEM_768_CIPHERTEXT
    assert hybrid.to_dict()["total_bytes"] == hybrid.kex_bytes


def test_classical_handshake_reports_total_bytes():
    results = bench_tls_handshake_classical(iterations=1, warmup=0)

    # RSA used to be dropped: PSS.AUTO is only valid when verifying.
    assert [r.kex_algorithm for r in results] == ["ECDHE-P256", "X25519", "RSA-2048"]
    for result in results:
        assert result.to_dict()["total_bytes"] == result.kex_bytes + result.auth_bytes > 0


@pytest.mark.parametrize("bench", [bench_sign_keygen_pqc, bench_sign_pqc])
def test_signature_benchmarks_find_standardized_names(fake_oqs, bench):
    results = bench(iterations=1, warmup=0)

    assert [r.algorithm for r in results] == ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]


def test_ecdh_rows_report_the_public_share():
    sizes = {
        r.algorithm: r.ciphertext_bytes
        for r in bench_kem_encaps_classical(iterations=1, warmup=0)
    }

    assert sizes["ECDH-P256"] == 65
    assert sizes["X25519"] == 32


def test_throughput_uses_elapsed_time(monkeypatch):
    clock = SimpleNamespace(now=0.0)
    monkeypatch.setattr(
        throughput_bench, "time", SimpleNamespace(perf_counter=lambda: clock.now),
    )

    def ten_ms_operation():
        clock.now += 0.010

    rate = throughput_bench.measure_ops_per_second(ten_ms_operation, duration_seconds=0.001)

    assert rate == pytest.approx(100)
