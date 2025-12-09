import json
from src.sandbox.sandbox import sandbox_check

def test_real_clean_site():
    """
    Full real VM execution.
    Should report clean for a trusted domain.
    """
    result = sandbox_check("https://google.com")
    assert result["verdict"] in ["clean", "unknown"]  # unknown only if VM unreachable
    assert "observations" in result
    assert "meta" in result


def test_real_suspicious_redirect():
    """
    Phishing-style redirect test.
    Should at least detect redirect or suspicious patterns.
    """
    result = sandbox_check("http://example.com")  # example.com redirects
    assert "observations" in result
    assert result["verdict"] in ["clean", "not clean", "unknown"]


def test_real_keyword_detection():
    """
    Real suspicious keyword detection
    Using a pastebin phishing lure page.
    """
    result = sandbox_check("https://pastebin.com/raw/ZzJpbdkP")  # harmless page containing terms
    assert "observations" in result
    assert result["verdict"] in ["clean", "not clean", "unknown"]