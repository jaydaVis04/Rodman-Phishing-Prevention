from .google_safe_browse import google_safe_browse
from .virustotal import check_virustotal

def test_google_phishing():
    url = "http://testsafebrowsing.appspot.com/s/phishing.html"
    result = google_safe_browse(url)
    assert "SOCIAL_ENGINEERING" in result

def test_google_clean():
    url = "https://apple.com"
    result = google_safe_browse(url)
    assert result == []

def test_vt_phishing():
    url = "http://testsafebrowsing.appspot.com/s/phishing.html"
    result = check_virustotal(url)
    assert result["malicious"] > 0

def test_vt_clean():
    url = "https://apple.com"
    result = check_virustotal(url)
    assert result.get("malicious", 0) == 0