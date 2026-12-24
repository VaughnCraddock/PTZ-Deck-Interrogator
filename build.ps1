# Build PTZ Deck Interrogator into a single windowed exe.
# Run from the project root on the Windows PC:
#   powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = 'Stop'
$env:PYTHONIOENCODING = 'utf-8'
$env:PYTHONUTF8 = '1'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

if (-not (Test-Path '.venv\Scripts\python.exe')) {
    py -3.14 -m venv .venv
}
$py = Join-Path $root '.venv\Scripts\python.exe'

& $py -m pip install --upgrade pip
& $py -m pip install pyinstaller

& $py -m PyInstaller --noconfirm --clean --onefile --windowed `
    --name 'PTZ-Deck-Interrogator' main.py

$exe = Join-Path $root 'dist\PTZ-Deck-Interrogator.exe'
if (-not (Test-Path $exe)) { throw 'exe was not produced' }

# Measure the PE subsystem - must be 2 (Windows GUI) for a windowed build.
& $py -c @"
import struct
data = open(r'$exe','rb').read()
pe = struct.unpack_from('<I', data, 0x3C)[0]
assert data[pe:pe+4] == b'PE\0\0'
opt = pe + 24
magic = struct.unpack_from('<H', data, opt)[0]
subsystem = struct.unpack_from('<H', data, opt + 68)[0]
size = len(data)
import hashlib
print('exe:', r'$exe')
print('size:', size)
print('sha256:', hashlib.sha256(data).hexdigest())
print('optional-header magic: 0x%X' % magic)
print('PE subsystem:', subsystem, '(2 = Windows GUI)')
"@
