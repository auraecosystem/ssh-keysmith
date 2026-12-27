from pathlib import Path

def safe_write(path, content):
    p = Path(path)
    p.write_text(content)
    return True
