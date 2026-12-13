#!/bin/sh
# Сборка тестовых файлов (компилятор MinGW-w64 и упаковщик UPX).
# Запускать из папки test_files:  sh source/build.sh
i686-w64-mingw32-gcc -O2 -s -o normal_program.exe source/normal_program.c
x86_64-w64-mingw32-gcc -O2 -s -shared -Wl,--image-base,0x180000000 -Wl,--subsystem,windows \
    -o math_library.dll source/math_library.c source/math_library.def
x86_64-w64-mingw32-gcc -O2 -s -o suspicious_test.exe source/suspicious_test.c -lurlmon
upx -q -o packed_program.exe normal_program.exe
