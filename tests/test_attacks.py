"""Pytest suite verifying all security-analysis attacks and mitigations."""

from __future__ import annotations

from attacks import biased_nonce, malleability, nonce_reuse, replay


def test_nonce_reuse_recovers_private_key() -> None:
    forced_k, recovered_k, real_d, recovered_d = nonce_reuse.run_demo()
    assert recovered_k == forced_k
    assert recovered_d == real_d


def test_malleability_accepted_before_fix_and_rejected_after() -> None:
    results = malleability.run_demo()
    assert results["mall_accepted_before"] is True
    assert results["insecure_chain_valid"] is True
    assert results["mall_verify_after"] is False
    assert results["mall_accepted_after"] is False
    assert results["low_accepted_after"] is True
    assert results["hardened_chain_valid"] is True


def test_replay_accepted_before_nonce_check_and_rejected_after() -> None:
    results = replay.run_demo()
    assert results["replay_accepted_no_nonce"] is True
    assert results["vuln_valid"] is True
    assert results["vuln_alice_bal"] == 40
    assert results["replay_accepted_with_nonce"] is False
    assert results["safe_valid_after_forced_replay"] is False


def test_biased_nonce_hnp_lll_recovers_private_key() -> None:
    real_d, recovered_d = biased_nonce.run_demo(bias_bits=64, num_signatures=6)
    assert recovered_d == real_d
