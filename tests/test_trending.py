"""Trending-exploit classification — driven by CISA KEV + EPSS fields, offline."""
import datetime as dt

from wyrm.security import trending


def _cve(cid, *, kev=None, epss=None, percentile=None, score=None):
    return {"id": cid, "kev": kev, "epss": epss, "percentile": percentile, "score": score}


def test_kev_is_always_trending():
    c = _cve("CVE-2024-3400", kev={"cveID": "CVE-2024-3400", "dateAdded": "2024-04-12"})
    reasons, rank = trending.why_trending(c, now=dt.date(2026, 1, 1))
    assert reasons and rank >= 1000
    assert any("CISA KEV" in r for r in reasons)


def test_ransomware_and_recent_kev_rank_higher():
    now = dt.date(2026, 12, 12)
    plain = _cve("CVE-A", kev={"cveID": "CVE-A", "dateAdded": "2020-01-01"})
    rans = _cve("CVE-B", kev={"cveID": "CVE-B", "dateAdded": "2026-12-01",
                              "knownRansomwareCampaignUse": "Known"})
    _, r_plain = trending.why_trending(plain, now=now)
    reasons_b, r_rans = trending.why_trending(rans, now=now)
    assert r_rans > r_plain
    assert any("ransomware" in r for r in reasons_b)
    assert any("newly weaponised" in r for r in reasons_b)


def test_high_epss_without_kev_is_trending():
    c = _cve("CVE-C", epss=0.72)
    reasons, rank = trending.why_trending(c)
    assert reasons and rank > 0
    assert any("EPSS 72%" in r for r in reasons)


def test_high_percentile_without_kev_is_trending():
    c = _cve("CVE-D", epss=0.10, percentile=0.97)
    reasons, _ = trending.why_trending(c)
    assert any("most likely to be exploited" in r for r in reasons)


def test_low_signal_cve_is_not_trending():
    c = _cve("CVE-E", epss=0.02, percentile=0.40, score=5.0)
    reasons, rank = trending.why_trending(c)
    assert reasons == [] and rank == 0.0


def test_classify_filters_and_ranks():
    cves = [
        _cve("quiet", epss=0.01),
        _cve("hot-epss", epss=0.9),
        _cve("kev-ransom", kev={"cveID": "kev-ransom", "dateAdded": "2026-12-10",
                                "knownRansomwareCampaignUse": "Known"}),
        _cve("kev-old", kev={"cveID": "kev-old", "dateAdded": "2019-01-01"}),
    ]
    out = trending.classify(cves, now=dt.date(2026, 12, 12))
    ids = [t.id for t in out]
    assert "quiet" not in ids
    assert ids[0] == "kev-ransom"   # KEV + ransomware + recent ranks first
    assert set(ids) == {"hot-epss", "kev-ransom", "kev-old"}


def test_summarize_counts():
    cves = [
        _cve("k1", kev={"cveID": "k1", "dateAdded": "2026-12-10",
                        "knownRansomwareCampaignUse": "Known"}),
        _cve("e1", epss=0.8),
    ]
    out = trending.classify(cves, now=dt.date(2026, 12, 12))
    s = trending.summarize(out)
    assert "2 actively-exploited" in s
    assert "1 on CISA KEV" in s
    assert "1 used in ransomware" in s


def test_summarize_empty():
    assert trending.summarize([]) == ""


def test_malformed_kev_date_does_not_crash():
    c = _cve("CVE-F", kev={"cveID": "CVE-F", "dateAdded": "not-a-date"})
    reasons, rank = trending.why_trending(c)
    assert any("CISA KEV" in r for r in reasons)
    assert not any("newly weaponised" in r for r in reasons)


def test_nuclei_trending_preset_registered():
    from wyrm.security import pdtools
    t = pdtools.TOOLS_BY_KEY.get("nuclei-trending")
    assert t is not None and t.exe == "nuclei"
    assert "-severity" in t.args and "critical,high" in t.args
    assert "cve" in t.args
