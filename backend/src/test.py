import os

os.system("pytest backend/src/ai_lookup -v")
os.system("pytest backend/src/database_lookup -v")
os.system("pytest backend/src/sandbox -v")
os.system("pytest backend/src/parallel_func -v")