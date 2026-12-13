# CTF corpus detection report

**PASS 8/8**

| Name | Expected | Format/arch | Language | Compiler/runtime | Stripped | Packing | Family | Pass |
|---|---|---|---|---|---|---|---|---|
| frog | python | pe/i386 | python | pyinstaller | true | 0.965 | pyinstaller | PASS |
| checksum | go | pe/x86_64 | go | go | false | 0.15 | go-runtime | PASS |
| fullspeed | csharp | pe/x86_64 | csharp | dotnet-aot | true | 0.15 | dotnet-aot | PASS |
| x86perm | c | elf/x86_64 | c | gcc | false | 0.719 | encrypted | PASS |
| aray | yara | text/unknown | yara | unknown | N/A | 0.0 | - | PASS |
| mememaker | html | text/unknown | html | unknown | N/A | 0.0 | - | PASS |
| clearlyfake | javascript | text/unknown | javascript | unknown | N/A | 0.0 | - | PASS |
| ilovecrackmes | cpp | elf/x86_64 | cpp | gcc | true | 0.0 | - | PASS |
