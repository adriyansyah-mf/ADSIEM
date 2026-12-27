@echo off
rem Builds siem_amsi.dll with MSVC (run from a "x64 Native Tools" prompt or after vcvars64.bat).
rem CI and the release use build.sh (MinGW-w64); both produce the same exports.
cl /nologo /O2 /W4 /WX /GS /guard:cf /MT /LD siem_amsi.c /link /DEF:siem_amsi.def /GUARD:CF /DYNAMICBASE /NXCOMPAT kernel32.lib ole32.lib advapi32.lib /OUT:siem_amsi.dll
