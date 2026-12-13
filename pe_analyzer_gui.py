"""
PE Import/Export Analyzer – графический интерфейс.

Окно программы для анализа таблиц импорта и экспорта PE-файлов.
Вся логика анализа находится в модуле pe_analyzer.py, здесь – только
отображение результатов.

Запуск:  python pe_analyzer_gui.py
         python pe_analyzer_gui.py <путь к файлу>   (сразу открыть файл)
"""

import os
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import pe_analyzer as core

# Цвета для уровней риска
LEVEL_COLORS = {core.HIGH: "#f8d7da", core.MEDIUM: "#fff3cd", core.LOW: "#e2f0d9"}
BANNER_COLORS = {"high": "#c0392b", "medium": "#d68910", "ok": "#27ae60",
                 "empty": "#7f8c8d"}


class AnalyzerApp(tk.Tk):
    """Главное окно программы."""

    def __init__(self):
        super().__init__()
        self.title(f"{core.APP_NAME} {core.APP_VERSION}")
        self.geometry("1000x650")
        self.minsize(800, 500)
        self.result = None  # результат последнего анализа

        # На Windows используется стандартная тема системы, на других ОС – «clam»
        style = ttk.Style(self)
        if "vista" not in style.theme_names():
            style.theme_use("clam")

        self._create_toolbar()
        self._create_banner()
        self._create_tabs()
        self._create_statusbar()

    # ---------------- создание элементов окна ----------------

    def _create_toolbar(self):
        bar = ttk.Frame(self, padding=(10, 8))
        bar.pack(fill="x")
        ttk.Button(bar, text="Открыть файл…",
                   command=self.open_file).pack(side="left")
        self.save_button = ttk.Button(bar, text="Сохранить отчёт…",
                                      command=self.save_report,
                                      state="disabled")
        self.save_button.pack(side="left", padx=8)
        self.path_label = ttk.Label(bar, text="Файл не выбран",
                                    foreground="#555")
        self.path_label.pack(side="left", padx=8)

    def _create_banner(self):
        """Цветная полоса с итоговым выводом."""
        self.banner = tk.Label(self, anchor="w", padx=12, pady=8,
                               fg="white", font=("Segoe UI", 10, "bold"),
                               wraplength=950, justify="left")
        self._set_banner("Откройте файл .exe, .dll или .sys для анализа.",
                         "empty")
        self.banner.pack(fill="x", padx=10)

    def _create_tabs(self):
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=10, pady=8)

        self.info_table = self._add_table(
            "Общие сведения", [("Параметр", 220), ("Значение", 700)])
        self.sections_table = self._add_table(
            "Секции", [("Имя", 100), ("RVA", 110), ("Вирт. размер", 110),
                       ("Размер в файле", 120), ("Права", 70),
                       ("Энтропия", 90)])
        self.imports_table = self._add_table(
            "Импорт", [("Hint", 80), ("IAT RVA", 120)],
            tree_heading="Библиотека / функция")
        self.exports_table = self._add_table(
            "Экспорт", [("Ординал", 80), ("Имя", 250), ("RVA", 110),
                        ("Перенаправление", 300)])
        self.findings_table = self._add_table(
            "Подозрительные функции",
            [("Уровень", 90), ("Функция", 200), ("Библиотека", 130),
             ("Категория", 170), ("Описание", 380)])
        for level, color in LEVEL_COLORS.items():
            self.findings_table.tag_configure(level, background=color)

        notes_frame = ttk.Frame(self.tabs, padding=10)
        self.notes_text = tk.Text(notes_frame, wrap="word", height=10,
                                  font=("Segoe UI", 10), relief="flat")
        self.notes_text.pack(fill="both", expand=True)
        self.tabs.add(notes_frame, text="Замечания")

    def _add_table(self, title, columns, tree_heading=None):
        """Создаёт вкладку с таблицей (Treeview) и полосой прокрутки."""
        frame = ttk.Frame(self.tabs)
        names = [c[0] for c in columns]
        show = "tree headings" if tree_heading else "headings"
        table = ttk.Treeview(frame, columns=names, show=show)
        if tree_heading:
            table.heading("#0", text=tree_heading, anchor="w")
            table.column("#0", width=380)
        for name, width in columns:
            table.heading(name, text=name, anchor="w")
            table.column(name, width=width, anchor="w")

        scroll = ttk.Scrollbar(frame, orient="vertical", command=table.yview)
        table.configure(yscrollcommand=scroll.set)
        table.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tabs.add(frame, text=title)
        return table

    def _create_statusbar(self):
        self.status = ttk.Label(self, text="Готово", relief="sunken",
                                anchor="w", padding=(8, 2))
        self.status.pack(fill="x", side="bottom")

    # ---------------- действия пользователя ----------------

    def open_file(self, path=None):
        if path is None:
            path = filedialog.askopenfilename(
                title="Выберите PE-файл",
                filetypes=[("Исполняемые файлы", "*.exe *.dll *.sys *.ocx"),
                           ("Все файлы", "*.*")])
            if not path:
                return  # пользователь нажал «Отмена»

        self.status.config(text="Анализ файла…")
        self.update_idletasks()
        try:
            self.result = core.analyze_file(path)
        except FileNotFoundError:
            messagebox.showerror("Ошибка", f"Файл не найден:\n{path}")
            self.status.config(text="Ошибка")
            return
        except (ValueError, OSError) as error:  # не PE-файл или нет доступа
            messagebox.showerror("Ошибка", str(error))
            self.status.config(text="Ошибка")
            return

        self.show_result(self.result)
        self.path_label.config(text=self.result.path)
        self.save_button.config(state="normal")

    def save_report(self):
        if self.result is None:
            return
        name = os.path.splitext(self.result.info["Имя файла"])[0]
        path = filedialog.asksaveasfilename(
            title="Сохранить отчёт",
            initialfile=f"report_{name}.html",
            defaultextension=".html",
            filetypes=[("HTML-отчёт", "*.html"), ("Текстовый отчёт", "*.txt")])
        if path:
            core.save_report(self.result, path)
            self.status.config(text=f"Отчёт сохранён: {path}")

    # ---------------- вывод результатов ----------------

    def show_result(self, r):
        for table in (self.info_table, self.sections_table, self.imports_table,
                      self.exports_table, self.findings_table):
            table.delete(*table.get_children())

        for key, value in r.info.items():
            self.info_table.insert("", "end", values=(key, value))

        for s in r.sections:
            self.sections_table.insert("", "end", values=(
                s.name, core.hex32(s.virtual_address), s.virtual_size,
                s.raw_size, s.rights, f"{s.entropy:.2f}"))

        # Импорт: библиотека – родительская строка, функции – вложенные
        for dll in r.imports:
            kind = "  [отложенный импорт]" if dll.delayed else ""
            parent = self.imports_table.insert(
                "", "end", open=True,
                text=f"{dll.name}  ({len(dll.functions)}){kind}")
            for f in dll.functions:
                hint = "" if f.hint is None else f.hint
                self.imports_table.insert(parent, "end", text=f.name,
                                          values=(hint, core.hex32(f.iat_rva)))

        for e in r.exports:
            rva = "—" if e.forwarder else core.hex32(e.rva)
            self.exports_table.insert("", "end", values=(
                e.ordinal, e.name or "(только по ординалу)", rva, e.forwarder))

        for f in r.findings:
            self.findings_table.insert("", "end", tags=(f.level,), values=(
                f.level, f.function, f.dll, f.category, f.description))

        self.notes_text.config(state="normal")
        self.notes_text.delete("1.0", "end")
        for note in r.notes or ["Дополнительных замечаний нет."]:
            self.notes_text.insert("end", f"•  {note}\n\n")
        self.notes_text.insert("end", core.DISCLAIMER)
        self.notes_text.config(state="disabled")

        # Подписи вкладок с количеством элементов
        self.tabs.tab(2, text=f"Импорт ({r.import_function_count})")
        self.tabs.tab(3, text=f"Экспорт ({len(r.exports)})")
        self.tabs.tab(4, text=f"Подозрительные функции ({len(r.findings)})")
        self.tabs.tab(5, text=f"Замечания ({len(r.notes)})")

        self._set_banner(r.verdict, r.risk)
        self.status.config(text=(
            f"Библиотек в импорте: {len(r.imports)}  |  "
            f"импортируемых функций: {r.import_function_count}  |  "
            f"экспортируемых функций: {len(r.exports)}  |  "
            f"подозрительных функций: {len(r.findings)}"))

    def _set_banner(self, text, style):
        self.banner.config(text=text, bg=BANNER_COLORS[style])


def main():
    app = AnalyzerApp()
    if len(sys.argv) > 1:           # файл передан в командной строке
        app.after(100, app.open_file, sys.argv[1])
    app.mainloop()


if __name__ == "__main__":
    main()
