from src.utils.url import has_mixed_script, brand_lookalike_score


def test_mixed_script():
    assert has_mixed_script('раypal.com') # Cyrillic p


def test_brand_sim():
    assert brand_lookalike_score('paypai.com') > 0.85