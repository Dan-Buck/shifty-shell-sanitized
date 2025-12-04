rule Detect_PyInstaller
{
    meta:
        description = "Detects PyInstaller packed executables"
        author = "ChatGPT"
        date = "2025-07-19"

    strings:
        $pyinstaller_magic_1 = "MEIPASS" ascii nocase
        $pyinstaller_magic_2 = "pyi_" ascii nocase
        $pyinstaller_magic_3 = "PYTHON27.DLL" ascii nocase
        $pyinstaller_magic_4 = "PYTHON36.DLL" ascii nocase
        $pyinstaller_magic_5 = "PYTHON38.DLL" ascii nocase
        $pyinstaller_magic_6 = "PK\x03\x04"  // Zip local file header signature (PyInstaller bundles ZIP archive)

    condition:
        any of ($pyinstaller_magic_*) 
}
