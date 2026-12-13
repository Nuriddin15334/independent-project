/*
 * normal_program.c – обычная (безопасная) учебная программа.
 * Показывает окно с сообщением и записывает текстовый файл.
 * Используется для проверки анализатора на «нормальном» файле.
 */
#include <windows.h>
#include <stdio.h>

int main(void)
{
    SYSTEMTIME time;
    GetLocalTime(&time);

    char text[128];
    sprintf(text, "Текущее время: %02d:%02d:%02d",
            time.wHour, time.wMinute, time.wSecond);

    HANDLE file = CreateFileA("time.txt", GENERIC_WRITE, 0, NULL,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written;
        WriteFile(file, text, (DWORD)strlen(text), &written, NULL);
        CloseHandle(file);
    }

    MessageBoxA(NULL, text, "Учебная программа", MB_OK | MB_ICONINFORMATION);
    return 0;
}
