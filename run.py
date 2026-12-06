#!/usr/bin/env python3
"""MySecure başlatıcı.

Kullanım:
  python3 run.py              # sunucuyu başlatır ve pencereyi açar
  python3 run.py --no-open    # yalnızca sunucu (adres terminalde yazar)
  python3 run.py --port 8765  # sabit port
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mysecure.server import serve  # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="MySecure - Mac sağlık ve güvenlik tarayıcısı")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--no-open", action="store_true")
    ap.add_argument("--stay", action="store_true", help="pencere kapansa da sunucuyu açık tut")
    ap.add_argument("--parent", type=int, default=0, help="bu PID kapanınca motoru da kapat (yerel uygulama kabuğu)")
    a = ap.parse_args()
    if a.parent:
        import threading
        import time

        def _watch(pid):
            while True:
                time.sleep(2)
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    os._exit(0)
                except PermissionError:
                    pass
        threading.Thread(target=_watch, args=(a.parent,), daemon=True).start()
    serve(a.port, open_window=not a.no_open, stay=a.stay or a.no_open)
