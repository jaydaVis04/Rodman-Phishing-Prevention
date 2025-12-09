from .gemini import gemini

def test_gemini_phishing():
    url = "αpple.com"
    result = gemini(url)
    assert "attack detected" in result

def test_gemini_clean():
    url = "apple.com"
    result = gemini(url)
    assert "clean" in result