/*
 * math_library.c – учебная динамическая библиотека (DLL).
 * Экспортирует несколько функций для проверки таблицы экспорта:
 *   - функции, экспортируемые по имени;
 *   - функцию, экспортируемую только по ординалу (без имени);
 *   - перенаправленные (forwarded) экспорты – см. файл math_library.def.
 */
#include <windows.h>

int Add(int a, int b)      { return a + b; }
int Subtract(int a, int b) { return a - b; }
int Multiply(int a, int b) { return a * b; }

const char *GetLibraryVersion(void) { return "1.0"; }

/* Эта функция экспортируется только по номеру (ординалу) */
int SecretFunction(void) { return 42; }

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    return TRUE;
}
