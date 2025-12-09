# Rodman
Three separate API keys are needed for this project:
- Google Cloud SafeBrowse API (No instance or billing needed, just a free project)
- Gemini API (Free tier is fine)
- VirusTotal API (Free tier is fine)

## Secrets:
- Structure (Can change to environment variables later):
    - /rodman
      - /secrets
        - /gc_api_key.txt
        - /gemini_api_key.txt
        - /virustotal_api_key.txt
- Read from files, not hardcoded

## Testing:
- All directories inside src (except for gui) have a testing file that uses the pytest framework
- To use, add a test_functions.py file to the directory if there isn't one
- Testing format is:
        
        1.  def test_*Function Name*_phishing():
                url = *Bad URL*
                result = *Function Name*(url)
                assert *Expected Result* in result
        
        2.  def test_*Function Name*_clean():
                url = *Good URL*
                result = *Function Name*(url)
                assert *Expected Result* in result

- Add line inside src/test.py, formatted:
    os.system("pytest backend/src/*Directory Name* -v")
- Run test.py file at the rodman level for complete coverage

## AI Lookup:
- Uses Gemini-2.5-Flash with a prompt to detect any text manipulation attack on URLs
    - ex. αpple.com vs apple.com
- Returns attack detected or clean

## Database Lookup:
- Uses Google SafeBrowse API as well as VirusTotal Free Tier API
- Can detect host malware, phishing pages, and unwanted software
- Google SafeBrowse:
    - Returns types of malicious if detected, or an empty array if none found
- VirusTotal:
    - Returns counts of malicious types, or a small JSON that indicates none found

## Sandbox Analysis:
- 

## Parallelization:
- 

## Using Web Hook:
- 