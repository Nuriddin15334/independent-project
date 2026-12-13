/*
 * suspicious_test.c – БЕЗОПАСНЫЙ учебный тестовый файл.
 *
 * Программа НЕ выполняет никаких вредоносных действий. Она только
 * сохраняет адреса «подозрительных» функций в массив, чтобы эти функции
 * попали в таблицу импорта. Так можно проверить, что анализатор их находит.
 * При запуске программа просто выводит сообщение и завершается.
 */
#include <windows.h>
#include <urlmon.h>
#include <tlhelp32.h>
#include <stdio.h>

static void *const volatile functions[] = {
    (void *)VirtualAllocEx,          /* внедрение кода   */
    (void *)WriteProcessMemory,
    (void *)CreateRemoteThread,
    (void *)SetWindowsHookExW,       /* перехват клавиатуры */
    (void *)GetAsyncKeyState,
    (void *)URLDownloadToFileW,      /* загрузка файлов  */
    (void *)RegSetValueExW,          /* автозапуск       */
    (void *)RegCreateKeyExW,
    (void *)CheckRemoteDebuggerPresent, /* антиотладка   */
    (void *)IsDebuggerPresent,
    (void *)CreateToolhelp32Snapshot,
    (void *)OpenProcess,
};

int main(void)
{
    printf("Учебный тестовый файл. Никаких действий не выполняется.\n");
    unsigned count = 0;
    for (unsigned i = 0; i < sizeof(functions) / sizeof(functions[0]); i++)
        if (functions[i] != NULL)
            count++;
    printf("Функций в таблице: %u\n", count);
    return 0;
}
