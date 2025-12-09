import os
from .parallel import is_url_safe

def test_parallel_clean():
    url = "https://apple.com"
    result = is_url_safe(url)
    
    # Check all results exist
    assert result == True

def test_parallel_phishing():
    url = "http://evil.com"
    result = is_url_safe(url)
    
    # Should be flagged by Google Safe Browse
    assert result == False