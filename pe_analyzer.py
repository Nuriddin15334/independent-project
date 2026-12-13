"""
PE Import/Export Analyzer
=========================

Программа для анализа таблиц импорта и экспорта исполняемых файлов
Windows (формат PE: .exe, .dll, .sys).

Что делает программа:
  1. Читает общую информацию о файле (тип, разрядность, процессор, хеши).
  2. Выводит список секций файла.
  3. Выводит таблицу импорта: какие библиотеки (DLL) и функции использует файл.
  4. Выводит таблицу экспорта: какие функции файл предоставляет другим программам.
  5. Ищет подозрительные функции, которые часто используются вредоносным ПО.
  6. Сохраняет отчёт в файл .txt или .html.

Файл НЕ запускается – выполняется только статический анализ, поэтому
программа безопасна даже для подозрительных файлов.

Запуск из командной строки:
  python pe_analyzer.py <путь к файлу>
  python pe_analyzer.py <путь к файлу> -o report.html

Графический интерфейс: python pe_analyzer_gui.py

Требуется библиотека pefile:  pip install pefile
"""

import argparse
import datetime
import hashlib
import html
import os
import sys
from dataclasses import dataclass, field

try:
    import pefile
except ImportError:
    print("Ошибка: не установлена библиотека pefile.")
    print("Установите её командой:  pip install pefile")
    sys.exit(1)


APP_NAME = "PE Import/Export Analyzer"
APP_VERSION = "1.0"


# ----------------------------------------------------------------------
# Структуры данных с результатами анализа
# ----------------------------------------------------------------------

@dataclass
class ImportedFunction:
    """Одна импортируемая функция."""
    name: str          # имя функции (или "#ординал", если импорт по номеру)
    ordinal: int       # ординал (только для импорта по номеру, иначе None)
    hint: int          # подсказка Hint (только для импорта по имени)
    iat_rva: int       # RVA ячейки в таблице адресов импорта (IAT)


@dataclass
class ImportedDll:
    """Одна библиотека из таблицы импорта и её функции."""
    name: str
    functions: list
    delayed: bool = False  # True – отложенный импорт (Delay Import)


@dataclass
class ExportedFunction:
    """Одна экспортируемая функция."""
    ordinal: int
    name: str          # имя или пустая строка (экспорт только по ординалу)
    rva: int           # RVA функции (0 для перенаправленного экспорта)
    forwarder: str     # строка перенаправления, например "NTDLL.RtlAllocateHeap"


@dataclass
class Section:
    """Одна секция PE-файла."""
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    rights: str        # права доступа: R – чтение, W – запись, X – выполнение
    entropy: float


@dataclass
class Finding:
    """Найденная подозрительная функция."""
    function: str
    dll: str
    category: str
    description: str
    level: str         # "Высокий", "Средний" или "Низкий"


@dataclass
class AnalysisResult:
    """Полный результат анализа одного файла."""
    path: str
    info: dict = field(default_factory=dict)       # общая информация
    sections: list = field(default_factory=list)
    imports: list = field(default_factory=list)
    exports: list = field(default_factory=list)
    export_dll_name: str = ""
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)      # дополнительные замечания
    packed: bool = False                           # есть признаки упаковки
    risk: str = "ok"                               # "high", "medium" или "ok"
    verdict: str = ""                              # итоговый вывод

    @property
    def import_function_count(self):
        return sum(len(dll.functions) for dll in self.imports)


# ----------------------------------------------------------------------
# Справочник подозрительных функций Windows API
# ----------------------------------------------------------------------
# Важно: наличие этих функций НЕ доказывает, что файл вредоносный.
# Многие обычные программы тоже их используют. Это лишь повод
# для более внимательной проверки.

HIGH, MEDIUM, LOW = "Высокий", "Средний", "Низкий"

SUSPICIOUS_APIS = [
    # (уровень, категория, описание, список функций)
    (HIGH, "Внедрение кода",
     "Выделение памяти, запись и запуск кода в чужом процессе",
     ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
      "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread",
      "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection",
      "ZwUnmapViewOfSection", "NtWriteVirtualMemory"]),
    (HIGH, "Перехват клавиатуры",
     "Установка глобальных перехватчиков событий (кейлоггеры)",
     ["SetWindowsHookEx"]),
    (HIGH, "Загрузка файлов",
     "Скачивание файла из интернета на диск",
     ["URLDownloadToFile", "URLDownloadToCacheFile"]),
    (MEDIUM, "Опрос клавиатуры",
     "Чтение состояния клавиш (может использоваться для слежки)",
     ["GetAsyncKeyState", "GetKeyboardState"]),
    (MEDIUM, "Сетевая активность",
     "Подключение к серверам и передача данных по сети",
     ["InternetOpen", "InternetOpenUrl", "InternetConnect",
      "InternetReadFile", "HttpOpenRequest", "HttpSendRequest",
      "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest",
      "WSAStartup", "connect", "socket", "send", "recv"]),
    (MEDIUM, "Автозапуск и реестр",
     "Изменение реестра и создание служб (закрепление в системе)",
     ["RegSetValueEx", "RegCreateKeyEx", "RegSetValue", "RegCreateKey",
      "CreateService"]),
    (MEDIUM, "Запуск программ",
     "Запуск других процессов и команд",
     ["CreateProcess", "ShellExecute", "ShellExecuteEx", "WinExec"]),
    (MEDIUM, "Противодействие отладке",
     "Проверка, не находится ли программа под отладчиком",
     ["CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
      "ZwQueryInformationProcess"]),
    (MEDIUM, "Повышение привилегий",
     "Изменение привилегий процесса",
     ["AdjustTokenPrivileges"]),
    (MEDIUM, "Чтение памяти процессов",
     "Чтение памяти другого процесса",
     ["ReadProcessMemory"]),
    (LOW, "Работа с процессами",
     "Получение списка процессов и доступ к ним",
     ["OpenProcess", "CreateToolhelp32Snapshot", "Process32First",
      "Process32Next", "OpenProcessToken", "LookupPrivilegeValue"]),
    (LOW, "Противодействие отладке",
     "Простая проверка наличия отладчика (часто есть в обычных программах)",
     ["IsDebuggerPresent", "OutputDebugString"]),
    (LOW, "Шифрование",
     "Шифрование данных (используется, в том числе, вымогателями)",
     ["CryptEncrypt", "CryptDecrypt", "CryptAcquireContext",
      "CryptGenKey", "BCryptEncrypt", "BCryptDecrypt"]),
    (LOW, "Динамическая загрузка",
     "Загрузка библиотек и поиск функций во время работы",
     ["LoadLibrary", "LoadLibraryEx", "GetProcAddress", "LdrLoadDll"]),
    (LOW, "Изменение памяти",
     "Выделение памяти и изменение прав доступа к ней",
     ["VirtualAlloc", "VirtualProtect", "VirtualProtectEx"]),
]

# Словарь для быстрого поиска: "имя функции в нижнем регистре" -> описание
_API_LOOKUP = {}
for _level, _category, _description, _names in SUSPICIOUS_APIS:
    for _name in _names:
        _API_LOOKUP[_name.lower()] = (_level, _category, _description)

LEVEL_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}

MACHINE_NAMES = {
    0x014C: "Intel x86 (32-бит)",
    0x8664: "AMD64 / x64 (64-бит)",
    0xAA64: "ARM64 (64-бит)",
    0x01C4: "ARM Thumb-2 (32-бит)",
}

SUBSYSTEM_NAMES = {
    1: "Native (драйвер или системный компонент)",
    2: "Windows GUI (оконное приложение)",
    3: "Windows CUI (консольное приложение)",
    10: "EFI-приложение",
}


# ----------------------------------------------------------------------
# Вспомогательные функции
# ----------------------------------------------------------------------

def to_text(value):
    """Преобразует bytes из pefile в обычную строку."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("ascii", errors="replace")
    return str(value)


def hex32(value):
    """Число в формате 0x00001234."""
    return f"0x{value:08X}"


def lookup_api(function_name):
    """Ищет функцию в справочнике подозрительных функций.

    В Windows у многих функций есть две версии: с окончанием A (ANSI)
    и W (Unicode), например CreateProcessA и CreateProcessW.
    Поэтому, если точного совпадения нет, пробуем убрать последнюю букву.
    """
    key = function_name.lower()
    if key in _API_LOOKUP:
        return _API_LOOKUP[key]
    if key.endswith(("a", "w")) and key[:-1] in _API_LOOKUP:
        return _API_LOOKUP[key[:-1]]
    return None


def explain_pe_error(message):
    """Переводит сообщение pefile об ошибке на понятный язык."""
    if "truncated" in message:
        return "файл слишком маленький или обрезан"
    if "DOS Header magic" in message:
        return "в начале файла нет сигнатуры MZ (это не программа Windows)"
    if "e_lfanew" in message:
        return "неверный адрес PE-заголовка (поле e_lfanew)"
    if "NT Headers" in message:
        return "не найдена сигнатура PE"
    return message


def section_rights(characteristics):
    """Переводит флаги секции в строку вида 'R-X'."""
    read = "R" if characteristics & 0x40000000 else "-"
    write = "W" if characteristics & 0x80000000 else "-"
    execute = "X" if characteristics & 0x20000000 else "-"
    return read + write + execute


# ----------------------------------------------------------------------
# Анализ файла
# ----------------------------------------------------------------------

def analyze_file(path):
    """Анализирует PE-файл и возвращает объект AnalysisResult.

    Исключения:
      FileNotFoundError  – файл не найден;
      ValueError         – файл не является корректным PE-файлом.
    """
    if os.path.isdir(path):
        raise ValueError("Указана папка, а не файл")
    with open(path, "rb") as f:
        data = f.read()
    return analyze_bytes(data, path)


def analyze_bytes(data, path):
    """Анализирует содержимое PE-файла, уже прочитанное в память.

    Используется веб-приложением (streamlit_app.py), где файл
    загружается через браузер и не сохраняется на диск.
    path – имя файла для отчёта.
    """
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as error:
        raise ValueError("Файл не является PE-файлом Windows: "
                         + explain_pe_error(str(error)))

    # Разбираем только нужные каталоги данных – так быстрее
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
    ])

    result = AnalysisResult(
        path=os.path.abspath(path) if os.path.exists(path) else path)
    result.info = read_general_info(pe, data, path)
    result.sections = read_sections(pe)
    result.imports = read_imports(pe)
    result.export_dll_name, result.exports = read_exports(pe)
    result.findings = find_suspicious(result.imports)
    result.packed = bool(detect_packing(result))
    result.notes = make_notes(result)
    result.risk, result.verdict = make_verdict(result)

    pe.close()
    return result


def read_general_info(pe, data, path):
    """Общая информация о файле."""
    file_header = pe.FILE_HEADER
    optional_header = pe.OPTIONAL_HEADER

    if pe.is_dll():
        file_type = "DLL (динамическая библиотека)"
    elif pe.is_driver():
        file_type = "SYS (драйвер)"
    else:
        file_type = "EXE (программа)"

    is_64bit = optional_header.Magic == 0x20B
    timestamp = datetime.datetime.fromtimestamp(
        file_header.TimeDateStamp, tz=datetime.timezone.utc)

    try:
        imphash = pe.get_imphash() or "—"
    except Exception:
        imphash = "—"

    machine = file_header.Machine
    return {
        "Имя файла": os.path.basename(path),
        "Размер": f"{len(data):,} байт".replace(",", " "),
        "MD5": hashlib.md5(data).hexdigest(),
        "SHA-256": hashlib.sha256(data).hexdigest(),
        "Тип файла": file_type,
        "Формат": "PE32+ (64-бит)" if is_64bit else "PE32 (32-бит)",
        "Процессор": MACHINE_NAMES.get(machine, f"Неизвестный ({hex(machine)})"),
        "Подсистема": SUBSYSTEM_NAMES.get(optional_header.Subsystem,
                                          str(optional_header.Subsystem)),
        "Дата компиляции (UTC)": timestamp.strftime("%d.%m.%Y %H:%M:%S"),
        "Базовый адрес (ImageBase)": f"0x{optional_header.ImageBase:X}",
        "Точка входа (RVA)": hex32(optional_header.AddressOfEntryPoint),
        "Количество секций": str(file_header.NumberOfSections),
        "Imphash": imphash,
    }


def read_sections(pe):
    """Список секций файла."""
    sections = []
    for s in pe.sections:
        sections.append(Section(
            name=to_text(s.Name).rstrip("\x00"),
            virtual_address=s.VirtualAddress,
            virtual_size=s.Misc_VirtualSize,
            raw_size=s.SizeOfRawData,
            rights=section_rights(s.Characteristics),
            entropy=s.get_entropy(),
        ))
    return sections


def read_imports(pe):
    """Таблица импорта (обычный и отложенный импорт)."""
    image_base = pe.OPTIONAL_HEADER.ImageBase
    result = []

    sources = [
        (getattr(pe, "DIRECTORY_ENTRY_IMPORT", []), False),
        (getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []), True),
    ]
    for entries, delayed in sources:
        for entry in entries:
            functions = []
            for imp in entry.imports:
                if imp.name:   # импорт по имени
                    name, ordinal, hint = to_text(imp.name), None, imp.hint
                else:          # импорт по ординалу (номеру)
                    name, ordinal, hint = f"#{imp.ordinal}", imp.ordinal, None
                iat_rva = imp.address - image_base if imp.address else 0
                functions.append(ImportedFunction(name, ordinal, hint, iat_rva))
            result.append(ImportedDll(to_text(entry.dll), functions, delayed))
    return result


def read_exports(pe):
    """Таблица экспорта. Возвращает (имя библиотеки, список функций)."""
    export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if export_dir is None:
        return "", []

    exports = []
    for symbol in export_dir.symbols:
        exports.append(ExportedFunction(
            ordinal=symbol.ordinal,
            name=to_text(symbol.name),
            rva=0 if symbol.forwarder else symbol.address,
            forwarder=to_text(symbol.forwarder),
        ))
    exports.sort(key=lambda x: x.ordinal)
    return to_text(export_dir.name), exports


def find_suspicious(imports):
    """Ищет в таблице импорта функции из справочника SUSPICIOUS_APIS."""
    findings = []
    for dll in imports:
        for function in dll.functions:
            match = lookup_api(function.name)
            if match:
                level, category, description = match
                findings.append(Finding(function.name, dll.name,
                                        category, description, level))
    # Сначала функции высокого риска, затем среднего и низкого
    findings.sort(key=lambda f: (LEVEL_ORDER[f.level], f.category, f.function))
    return findings


def detect_packing(result):
    """Ищет признаки упаковки (сжатия или шифрования) файла.

    Упакованный файл хранит настоящий код в сжатом виде и распаковывает
    его при запуске, поэтому его таблица импорта почти пуста и
    не показывает реальных возможностей программы.
    Возвращает список найденных признаков (пустой – признаков нет).
    """
    signs = []
    names = {f.name for dll in result.imports for f in dll.functions}
    count = result.import_function_count

    # Очень мало импортов + LoadLibrary/GetProcAddress
    loads_dynamically = any(n.startswith("LoadLibrary") for n in names) \
        and "GetProcAddress" in names
    if count == 0 and not result.exports:
        signs.append("Таблица импорта пуста. Это необычно для программы "
                     "и может означать, что файл упакован или зашифрован.")
    elif count <= 10 and loads_dynamically:
        signs.append("Очень мало импортируемых функций, но есть LoadLibrary "
                     "и GetProcAddress. Это частый признак упакованного файла: "
                     "настоящий список функций скрыт и загружается при запуске.")

    # Секции с именами UPX0, UPX1... создаёт известный упаковщик UPX
    upx_sections = [s.name for s in result.sections
                    if s.name.upper().startswith("UPX")]
    if upx_sections:
        signs.append(f"Найдены секции {', '.join(upx_sections)} – файл, "
                     f"вероятно, упакован упаковщиком UPX.")

    # Высокая энтропия – данные, похожие на сжатые или зашифрованные
    for s in result.sections:
        if s.entropy > 7.2 and s.raw_size > 0:
            signs.append(f"Секция {s.name} имеет высокую энтропию "
                         f"({s.entropy:.2f} из 8). Возможно, она содержит "
                         f"сжатые или зашифрованные данные.")
    return signs


def make_notes(result):
    """Дополнительные замечания по результатам анализа."""
    notes = detect_packing(result)

    # Секция, доступная одновременно для записи и выполнения
    for s in result.sections:
        if s.rights == "RWX":
            notes.append(f"Секция {s.name} доступна одновременно для записи "
                         f"и выполнения (RWX). Это нетипично для обычных программ.")

    by_ordinal = sum(1 for dll in result.imports for f in dll.functions
                     if f.ordinal is not None)
    if by_ordinal:
        notes.append(f"Функций, импортируемых по ординалу (без имени): "
                     f"{by_ordinal}.")

    forwarded = sum(1 for e in result.exports if e.forwarder)
    if forwarded:
        notes.append(f"Перенаправленных (forwarded) экспортов: {forwarded}. "
                     f"Их код находится в другой библиотеке.")
    return notes


def make_verdict(result):
    """Краткий итоговый вывод. Возвращает (уровень, текст).

    Уровень: "high", "medium" или "ok" – используется для цвета в окне.
    """
    high = sum(1 for f in result.findings if f.level == HIGH)
    medium = sum(1 for f in result.findings if f.level == MEDIUM)

    if high:
        return "high", (f"Обнаружено функций высокого риска: {high}, "
                        f"среднего: {medium}. Файл требует дополнительной "
                        f"проверки (антивирус, динамический анализ "
                        f"в изолированной среде).")
    if result.packed:
        return "medium", ("Файл, вероятно, упакован. Его таблица импорта "
                          "не отражает реальных возможностей программы – "
                          "для анализа файл нужно сначала распаковать.")
    if medium:
        return "medium", (f"Обнаружено функций среднего риска: {medium}. "
                          f"Такие функции часто используются и обычными "
                          f"программами, но на них стоит обратить внимание.")
    return "ok", "Функций высокого и среднего риска не обнаружено."


# ----------------------------------------------------------------------
# Формирование отчётов
# ----------------------------------------------------------------------

DISCLAIMER = ("Наличие подозрительных функций не доказывает, что файл "
              "вредоносный, – это лишь повод для дополнительной проверки.")


def format_text_report(r):
    """Текстовый отчёт (выводится в консоль и сохраняется в .txt)."""
    line = "=" * 78
    thin = "-" * 78
    out = []
    add = out.append

    add(line)
    add(f" {APP_NAME} {APP_VERSION} – отчёт об анализе файла")
    add(line)

    add("\n[1] ОБЩАЯ ИНФОРМАЦИЯ")
    add(thin)
    width = max(len(k) for k in r.info)
    for key, value in r.info.items():
        add(f"  {key:<{width}} : {value}")

    add("\n[2] СЕКЦИИ")
    add(thin)
    add(f"  {'Имя':<9}{'RVA':>12}{'Вирт. размер':>15}{'Размер в файле':>17}"
        f"{'Права':>8}{'Энтропия':>11}")
    for s in r.sections:
        add(f"  {s.name:<9}{hex32(s.virtual_address):>12}"
            f"{s.virtual_size:>15}{s.raw_size:>17}{s.rights:>8}"
            f"{s.entropy:>11.2f}")

    add(f"\n[3] ТАБЛИЦА ИМПОРТА: библиотек – {len(r.imports)}, "
        f"функций – {r.import_function_count}")
    add(thin)
    if not r.imports:
        add("  Таблица импорта отсутствует.")
    for dll in r.imports:
        kind = " [отложенный импорт]" if dll.delayed else ""
        add(f"  {dll.name}{kind} – функций: {len(dll.functions)}")
        add(f"      {'IAT RVA':<12}{'Hint':>6}   Функция")
        for f in dll.functions:
            hint = "" if f.hint is None else str(f.hint)
            add(f"      {hex32(f.iat_rva):<12}{hint:>6}   {f.name}")
        add("")

    add(f"[4] ТАБЛИЦА ЭКСПОРТА: функций – {len(r.exports)}")
    add(thin)
    if not r.exports:
        add("  Таблица экспорта отсутствует (файл не экспортирует функций).")
    else:
        add(f"  Имя библиотеки: {r.export_dll_name}")
        add(f"  {'Ординал':>8}   {'RVA':<12}Имя / перенаправление")
        for e in r.exports:
            name = e.name or "(без имени, только по ординалу)"
            if e.forwarder:
                add(f"  {e.ordinal:>8}   {'—':<12}{name} -> {e.forwarder}")
            else:
                add(f"  {e.ordinal:>8}   {hex32(e.rva):<12}{name}")

    add(f"\n[5] ПОДОЗРИТЕЛЬНЫЕ ФУНКЦИИ: найдено – {len(r.findings)}")
    add(thin)
    if not r.findings:
        add("  Подозрительных функций не найдено.")
    for f in r.findings:
        add(f"  [{f.level:^8}] {f.function}  ({f.dll})")
        add(f"             {f.category}: {f.description}")

    add("\n[6] ЗАМЕЧАНИЯ И ИТОГ")
    add(thin)
    for note in r.notes:
        add(f"  * {note}")
    add(f"  ИТОГ: {r.verdict}")
    add(f"  {DISCLAIMER}")
    add(line)
    return "\n".join(out)


def format_html_report(r):
    """HTML-отчёт: удобно открыть в браузере или распечатать."""
    e = html.escape  # защита от спецсимволов в именах

    def table(headers, rows, row_classes=None):
        head = "".join(f"<th>{e(h)}</th>" for h in headers)
        body = []
        for i, row in enumerate(rows):
            css = f' class="{row_classes[i]}"' if row_classes else ""
            cells = "".join(f"<td>{e(str(c))}</td>" for c in row)
            body.append(f"<tr{css}>{cells}</tr>")
        return f"<table><tr>{head}</tr>{''.join(body)}</table>"

    parts = [f"<h1>{e(APP_NAME)}: отчёт об анализе</h1>",
             f"<p class='file'>{e(r.path)}</p>"]

    parts.append("<h2>1. Общая информация</h2>")
    parts.append(table(["Параметр", "Значение"], r.info.items()))

    parts.append("<h2>2. Секции</h2>")
    parts.append(table(
        ["Имя", "RVA", "Вирт. размер", "Размер в файле", "Права", "Энтропия"],
        [(s.name, hex32(s.virtual_address), s.virtual_size, s.raw_size,
          s.rights, f"{s.entropy:.2f}") for s in r.sections]))

    parts.append(f"<h2>3. Таблица импорта ({len(r.imports)} библиотек, "
                 f"{r.import_function_count} функций)</h2>")
    if not r.imports:
        parts.append("<p>Таблица импорта отсутствует.</p>")
    for dll in r.imports:
        kind = " (отложенный импорт)" if dll.delayed else ""
        parts.append(f"<h3>{e(dll.name)}{kind} – {len(dll.functions)}</h3>")
        parts.append(table(
            ["IAT RVA", "Hint", "Функция"],
            [(hex32(f.iat_rva), "" if f.hint is None else f.hint, f.name)
             for f in dll.functions]))

    parts.append(f"<h2>4. Таблица экспорта ({len(r.exports)} функций)</h2>")
    if not r.exports:
        parts.append("<p>Таблица экспорта отсутствует.</p>")
    else:
        parts.append(f"<p>Имя библиотеки: <b>{e(r.export_dll_name)}</b></p>")
        parts.append(table(
            ["Ординал", "Имя", "RVA", "Перенаправление"],
            [(x.ordinal, x.name or "(только по ординалу)",
              hex32(x.rva) if not x.forwarder else "—", x.forwarder)
             for x in r.exports]))

    parts.append(f"<h2>5. Подозрительные функции ({len(r.findings)})</h2>")
    if not r.findings:
        parts.append("<p>Подозрительных функций не найдено.</p>")
    else:
        level_css = {HIGH: "high", MEDIUM: "medium", LOW: "low"}
        parts.append(table(
            ["Уровень", "Функция", "Библиотека", "Категория", "Описание"],
            [(f.level, f.function, f.dll, f.category, f.description)
             for f in r.findings],
            [level_css[f.level] for f in r.findings]))

    parts.append("<h2>6. Замечания и итог</h2><ul>")
    parts.extend(f"<li>{e(n)}</li>" for n in r.notes)
    parts.append(f"</ul><p class='verdict'>{e(r.verdict)}</p>")
    parts.append(f"<p class='note'>{e(DISCLAIMER)}</p>")

    style = """
      body { font-family: Segoe UI, Arial, sans-serif; margin: 30px;
             color: #222; max-width: 1100px; }
      h1 { color: #1f4e79; } h2 { color: #1f4e79; border-bottom: 2px solid
           #1f4e79; padding-bottom: 4px; margin-top: 32px; }
      h3 { margin-bottom: 6px; font-family: Consolas, monospace; }
      table { border-collapse: collapse; margin-bottom: 12px; }
      th { background: #1f4e79; color: white; text-align: left; }
      th, td { border: 1px solid #ccc; padding: 4px 10px;
               font-family: Consolas, monospace; font-size: 13px; }
      tr.high { background: #f8d7da; } tr.medium { background: #fff3cd; }
      tr.low { background: #e2f0d9; }
      .file { font-family: Consolas, monospace; color: #555; }
      .verdict { font-weight: bold; font-size: 16px; }
      .note { color: #666; font-style: italic; }
    """
    return ("<!DOCTYPE html><html lang='ru'><head><meta charset='utf-8'>"
            f"<title>Отчёт: {e(r.info.get('Имя файла', ''))}</title>"
            f"<style>{style}</style></head><body>{''.join(parts)}"
            "</body></html>")


def save_report(result, output_path):
    """Сохраняет отчёт. Формат выбирается по расширению: .html или .txt."""
    if output_path.lower().endswith((".html", ".htm")):
        content = format_html_report(result)
    else:
        content = format_text_report(result)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)


# ----------------------------------------------------------------------
# Запуск из командной строки
# ----------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description=f"{APP_NAME} – анализ таблиц импорта и экспорта PE-файлов")
    parser.add_argument("file", nargs="?",
                        help="путь к файлу .exe, .dll или .sys")
    parser.add_argument("-o", "--output",
                        help="сохранить отчёт в файл (.txt или .html)")
    args = parser.parse_args()

    path = args.file
    if not path:  # если путь не указан – спрашиваем у пользователя
        path = input("Введите путь к файлу (.exe, .dll, .sys): ").strip('" ')
    if not path:
        print("Путь к файлу не указан.")
        return 1

    try:
        result = analyze_file(path)
    except FileNotFoundError:
        print(f"Ошибка: файл не найден: {path}")
        return 1
    except (ValueError, OSError) as error:   # не PE-файл или нет доступа
        print(f"Ошибка: {error}")
        return 1

    print(format_text_report(result))

    if args.output:
        save_report(result, args.output)
        print(f"\nОтчёт сохранён в файл: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
