from posture import (
    AssetMeta,
    Finding,
    classify_services,
    compute_verdict,
    parse_pq_algorithms,
    parse_shors_output,
    summarise_asset,
    summary_counts,
)

UUID = "00000000-0000-0000-0000-000000000001"


def f(pid, port=443, output="", proto="TCP"):
    return Finding(asset_uuid=UUID, plugin_id=pid, port=port, protocol=proto, output=output)


def verdict(findings):
    return summarise_asset(AssetMeta(uuid=UUID), findings)["verdict_key"]


# ─── verdicts ────────────────────────────────────────────────────────────────
def test_hybrid_service_with_classical_fallback_is_pq():
    # 277653 and 298387 on the same port is the normal hybrid setup.
    assert verdict([f(277653, output="X25519MLKEM768"), f(298387)]) == "pq_kex"


def test_service_without_pq_is_not_safe():
    assert verdict([f(277650), f(298387)]) == "not_safe"


def test_shors_alone_is_not_safe():
    assert verdict([f(298387, port=22)]) == "not_safe"


def test_one_pq_port_and_one_classical_port_is_partial():
    assert verdict([f(277653, port=443, output="X25519MLKEM768"), f(277650, port=22)]) == "partial"


def test_weakness_without_core_plugins_needs_review():
    assert verdict([f(104743)]) == "unscanned"


def test_inventory_only_is_no_data():
    # SSL Cipher Suites Supported fires on nearly every TLS host; it is not a weakness.
    assert verdict([f(21643), f(10863), f(138330)]) == "no_data"


def test_pre_standard_kyber_only_counts_as_classical():
    assert verdict([f(277653, output="X25519Kyber768Draft00")]) == "not_safe"


def test_compute_verdict_with_no_services():
    assert compute_verdict([], has_weakness=False) == "no_data"


# ─── algorithm parsing ───────────────────────────────────────────────────────
def test_hybrid_ssh_name_does_not_also_count_as_pure_mlkem():
    algs = parse_pq_algorithms("Port 22: mlkem768x25519-sha256, sntrup761x25519-sha512@openssh.com")
    assert [(a["name"], a["kind"]) for a in algs] == [
        ("mlkem768x25519-sha256", "hybrid"),
        ("sntrup761x25519-sha512@openssh.com", "non_nist"),
    ]


def test_pure_mlkem_alongside_hybrid_is_reported():
    kinds = {a["kind"] for a in parse_pq_algorithms("X25519MLKEM768\nMLKEM1024")}
    assert kinds == {"hybrid", "pure"}


def test_unknown_output_yields_no_algorithms_and_a_note():
    rec = summarise_asset(AssetMeta(uuid=UUID), [f(277653, output="something new")], detail=True)
    assert rec["verdict_key"] == "pq_kex"
    assert any("named no algorithm" in n for n in rec["notes"])


# ─── 298387 output ───────────────────────────────────────────────────────────
def test_shors_output_current_format():
    out = (
        "The TLS service on port 443/TLSv1.2 offers these ciphers vulnerable to Shor's:\n"
        "        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA\n"
        "        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n"
    )
    [svc] = parse_shors_output(out)
    assert (svc["port"], svc["tls_version"], len(svc["ciphers"])) == (443, "TLSv1.2", 2)


def test_shors_output_compact_format():
    [svc] = parse_shors_output("Port 8443/tcp :\n  TLSv1.3\n  TLS_AES_128_GCM_SHA256\n")
    assert (svc["port"], svc["tls_version"], svc["ciphers"]) == (8443, "TLSv1.3", ["TLS_AES_128_GCM_SHA256"])


# ─── services and summary ────────────────────────────────────────────────────
def test_services_are_split_by_port_and_flag_classical_fallback():
    services = classify_services([f(277653, output="X25519MLKEM768"), f(298387), f(277650, port=22)])
    assert [(s["key"], s["status"], s["classical_fallback"]) for s in services] == [
        ("22/tcp", "classical", False),
        ("443/tcp", "pq", True),
    ]


def test_detail_recommends_ssh_and_tls_fixes_for_classical_services():
    rec = summarise_asset(AssetMeta(uuid=UUID), [f(277650, port=22), f(277650, port=443)], detail=True)
    titles = [r["title"] for r in rec["recommendations"]]
    assert titles[:2] == ["Enable hybrid ML-KEM key exchange on TLS services", "Enable mlkem768x25519-sha256 on SSH"]


def test_summary_counts_include_legacy_keys():
    assets = [summarise_asset(AssetMeta(uuid=str(i)), fs) for i, fs in enumerate([
        [f(277650)], [f(277653, output="X25519MLKEM768")], [f(104743)], [],
    ])]
    s = summary_counts(assets)
    assert (s["not_safe"], s["pq_kex"], s["unscanned"], s["no_data"], s["total"]) == (1, 1, 1, 1, 4)
    assert (s["total_at_risk"], s["quantum_safe"], s["review"]) == (1, 1, 1)
