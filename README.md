# Phoenix Patcher
A minimal, unofficial Windows installer for Discord Phoenix, written in Python.

## Features
- Automatic download from official Discord servers.
- SHA-256 integrity and Authenticode signature verification.
- Automatic installation and binary patching.
- Reuse of existing installations.
- Lightweight graphical interface.
- No telemetry or background services.

## Requirements
- Windows 10 or 11 (x64)
- Python 3.10 or later
- Internet connection

## Installation
Clone the repository or download the source code.

```sh
python -m pip install -r requirements.txt
python main.py
```

To launch without a console window:
```sh
pythonw main.py
```

Select an installation directory, click **Install**, and launch the application when installation is complete.

## Disclaimer
This project is unofficial and is not affiliated with or endorsed by Discord Inc.
No Discord binaries are distributed with this repository. The installer downloads the official development build and modifies its executable locally.
Using modified clients may violate Discord's Terms of Service and result in account restrictions. Future Discord updates may break compatibility.
Windows compatibility has not been comprehensively tested. Use at your own risk.