from backend.src.database_lookup.google_safe_browse import google_safe_browse
from backend.src.database_lookup.virustotal import check_virustotal
from backend.src.ai_lookup.gemini import gemini
from backend.src.sandbox.linux.sandbox_linux import sandbox_check_linux
from backend.src.sandbox.mac.sandbox_mac import sandbox_check_mac
from backend.src.sandbox.windows.sandbox_windows import sandbox_check_windows
from backend.src.sandbox.sandbox import sandbox_check
from backend.src.parallel_func.parallel import is_url_safe