# Собирает docs/index.html: вставляет учебные файлы из test_files в страницу.
# Запуск: python docs/build.py
import base64
import json
import pathlib

here = pathlib.Path(__file__).resolve().parent
test_files = here.parent / "test_files"
names = ["normal_program.exe", "math_library.dll",
         "suspicious_test.exe", "packed_program.exe"]

src = (here / "index.src.html").read_text(encoding="utf-8")
samples = {n: base64.b64encode((test_files / n).read_bytes()).decode()
           for n in names}
out = src.replace("/*SAMPLES*/", json.dumps(samples))
(here / "index.html").write_text(out, encoding="utf-8")
print("Готово:", here / "index.html")
