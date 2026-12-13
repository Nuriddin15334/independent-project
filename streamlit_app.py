"""
PE Import/Export Analyzer – веб-приложение на Streamlit.

Использует тот же модуль анализа, что и консольная и оконная версии
(pe_analyzer.py), поэтому результаты полностью совпадают.

Локальный запуск:
    pip install -r requirements.txt
    streamlit run streamlit_app.py
"""

import os

import pandas as pd
import streamlit as st

import pe_analyzer as pa

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES_DIR = os.path.join(HERE, "test_files")
EXAMPLES = ["suspicious_test.exe", "normal_program.exe",
            "math_library.dll", "packed_program.exe"]

LEVEL_COLORS = {pa.HIGH: "#f8d7da", pa.MEDIUM: "#fff3cd", pa.LOW: "#e2f0d9"}

st.set_page_config(page_title="Анализатор PE-файлов",
                   page_icon=":material/search:", layout="wide")


@st.cache_data(show_spinner="Анализ файла…", max_entries=20)
def analyze(data, name):
    """Анализ файла (результат кешируется, чтобы не повторять его)."""
    return pa.analyze_bytes(data, name)


def fit(n):
    """Короткие таблицы показываем целиком, длинные – с прокруткой."""
    return "content" if n <= 25 else "auto"


def table(rows):
    """Таблица без столбца с номерами строк."""
    st.dataframe(pd.DataFrame(rows), hide_index=True,
                 width="stretch", height=fit(len(rows)))


def color_by_level(df):
    """Подсветка строк по уровню риска (столбец «Уровень»)."""
    return df.style.apply(
        lambda row: [f"background-color: {LEVEL_COLORS.get(row['Уровень'], '')}"
                     ] * len(row), axis=1)


# ----------------------------------------------------------------------
# Выбор файла
# ----------------------------------------------------------------------

st.title("Анализатор PE-файлов")
st.write("Показывает таблицы импорта и экспорта файлов Windows "
         "(.exe, .dll, .sys) и находит подозрительные функции. "
         "Файл **не запускается**: выполняется только статический анализ.")

left, right = st.columns([3, 2])
with left:
    uploaded = st.file_uploader(
        "Выберите или перетащите файл",
        type=["exe", "dll", "sys", "ocx", "cpl", "scr", "drv", "efi"],
        help="Файл обрабатывается в памяти и не сохраняется на сервере.")
with right:
    example = st.radio("…или откройте учебный пример проекта", EXAMPLES,
                       disabled=uploaded is not None)

if uploaded is not None:
    name, data = uploaded.name, uploaded.getvalue()
else:
    name = example
    with open(os.path.join(EXAMPLES_DIR, example), "rb") as f:
        data = f.read()

try:
    r = analyze(data, name)
except ValueError as error:
    st.error(f"Не удалось проанализировать «{name}»: {error}")
    st.stop()

# ----------------------------------------------------------------------
# Итог
# ----------------------------------------------------------------------

st.divider()
st.header(name)
st.caption(" · ".join(r.info[k] for k in ("Тип файла", "Формат", "Процессор")))

verdict = {"high": (st.error, "Высокий риск", ":material/warning:"),
           "medium": (st.warning, "Требует внимания", ":material/error:"),
           "ok": (st.success, "Подозрительного не найдено",
                  ":material/check_circle:")}
show, title, icon = verdict[r.risk]
show(f"**{title}.** {r.verdict}", icon=icon)

count = {lvl: sum(1 for f in r.findings if f.level == lvl)
         for lvl in (pa.HIGH, pa.MEDIUM, pa.LOW)}
c1, c2, c3, c4 = st.columns(4)
c1.metric("Библиотек в импорте", len(r.imports))
c2.metric("Импортируемых функций", r.import_function_count)
c3.metric("Экспортируемых функций", len(r.exports))
c4.metric("Подозрительных функций", len(r.findings),
          help=f"Высокий риск: {count[pa.HIGH]}, средний: {count[pa.MEDIUM]}, "
               f"низкий: {count[pa.LOW]}")

base = os.path.splitext(name)[0]
d1, d2, _ = st.columns([2, 2, 3])
d1.download_button("Скачать отчёт (.txt)", pa.format_text_report(r),
                   file_name=f"report_{base}.txt", mime="text/plain",
                   icon=":material/download:", width="stretch")
d2.download_button("Скачать отчёт (.html)", pa.format_html_report(r),
                   file_name=f"report_{base}.html", mime="text/html",
                   icon=":material/download:", width="stretch")

# ----------------------------------------------------------------------
# Вкладки с подробностями
# ----------------------------------------------------------------------

tabs = st.tabs([
    "Общие сведения",
    f"Секции ({len(r.sections)})",
    f"Импорт ({r.import_function_count})",
    f"Экспорт ({len(r.exports)})",
    f"Подозрительные функции ({len(r.findings)})",
    f"Замечания ({len(r.notes)})",
])

with tabs[0]:
    table([{"Параметр": k, "Значение": v} for k, v in r.info.items()])

with tabs[1]:
    st.caption("Права: R – чтение, W – запись, X – выполнение. "
               "Энтропия, близкая к 8, означает сжатые или зашифрованные данные.")
    table([{"Имя": s.name, "RVA": pa.hex32(s.virtual_address),
            "Вирт. размер": s.virtual_size, "Размер в файле": s.raw_size,
            "Права": s.rights, "Энтропия": round(s.entropy, 2)}
           for s in r.sections])

with tabs[2]:
    if not r.imports:
        st.info("Таблица импорта отсутствует.")
    else:
        query = st.text_input("Поиск функции или библиотеки",
                              placeholder="например, Process").strip().lower()
        for dll in r.imports:
            functions = dll.functions
            if query and query not in dll.name.lower():
                functions = [f for f in functions if query in f.name.lower()]
            if not functions:
                continue
            suspicious = sum(1 for f in dll.functions if pa.lookup_api(f.name))
            label = f"**{dll.name}** – функций: {len(dll.functions)}"
            if dll.delayed:
                label += " · отложенный импорт"
            if suspicious:
                label += f" · подозрительных: {suspicious}"
            with st.expander(label, expanded=bool(query) or len(r.imports) <= 3):
                rows = []
                for f in functions:
                    match = pa.lookup_api(f.name)
                    rows.append({"IAT RVA": pa.hex32(f.iat_rva),
                                 "Hint": "" if f.hint is None else str(f.hint),
                                 "Функция": f.name,
                                 "Уровень": match[0] if match else ""})
                st.dataframe(color_by_level(pd.DataFrame(rows)),
                             hide_index=True, width="stretch",
                             height=fit(len(rows)))

with tabs[3]:
    if not r.exports:
        st.info("Таблица экспорта отсутствует – файл не предоставляет "
                "функций другим программам.")
    else:
        st.write(f"Имя библиотеки: `{r.export_dll_name}`")
        table([{"Ординал": e.ordinal,
                "RVA": "—" if e.forwarder else pa.hex32(e.rva),
                "Имя": e.name or "(без имени, только по ординалу)",
                "Перенаправление": e.forwarder} for e in r.exports])

with tabs[4]:
    if not r.findings:
        st.info("Подозрительных функций не найдено.")
    else:
        st.caption(pa.DISCLAIMER)
        df = pd.DataFrame([{"Уровень": f.level, "Функция": f.function,
                            "Библиотека": f.dll, "Категория": f.category,
                            "Описание": f.description} for f in r.findings])
        st.dataframe(color_by_level(df), hide_index=True,
                     width="stretch", height=fit(len(df)))

with tabs[5]:
    if not r.notes:
        st.info("Дополнительных замечаний нет: признаков упаковки, "
                "секций RWX и импорта по ординалу не найдено.")
    for note in r.notes:
        st.markdown(f"- {note}")

st.divider()
st.caption(f"{pa.APP_NAME} {pa.APP_VERSION} · {pa.DISCLAIMER}")
