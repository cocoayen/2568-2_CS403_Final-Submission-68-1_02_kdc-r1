# VMI Malware Detector

Hybrid Virtual Machine Introspection (VMI) tool for analysist with polymorphic Python
malware. 

---

## 1. Directory Tree

```
vmi-detector/
|-- requirements.txt           # Python dependencies
|-- vmi_config.toml            # VM / hypervisor configuration
|-- app/                       # Application source
|   |-- __init__.py
|   |-- main.py                # FastAPI entry point (uvicorn target)
|   |-- models.py              # Pydantic models (Report, Finding, ...)
|   |-- storage.py             # Upload + report persistence (uploads/, reports/)
|   |
|   |-- analyzer/              # Detection engine
|   |   |-- __init__.py
|   |   |-- pipeline.py        # Orchestrates static + dynamic -> final verdict
|   |   |-- static.py          # AST walker (S001-S007)
|   |   |-- rules.py           # Rule definitions and scoring
|   |
|   |-- vm/                    # Hypervisor / guest control
|   |   |-- __init__.py
|   |   |-- config.py          # Loads vmi_config.toml into VMConfig
|   |   |-- vmrun.py           # Wrapper around `vmrun` (revert / start / copy / run)
|   |   |-- orchestrator.py    # Per-sample VM workflow (revert -> push -> run -> pull)
|   |   |-- agent.py           # In-guest runner: PEP 578 audit hook + decoy hash
|   |
|   |-- templates/             # Jinja2 HTML
|   |   |-- index.html         # Upload form + report list
|   |   |-- report.html        # Per-sample report view
|   |
|   |-- static/
|       |-- style.css
|
|-- tests/
|   |-- __init__.py
|   |-- run_samples.py         # Runs static (or --vm) over uploads/
|
|-- uploads/                   # Submitted .py samples (saved by the web UI)
|-- reports/                   # JSON reports, one file per sample
```

---

## 2. Install VMware (host hypervisor)

Dynamic analysis requires a VMware hypervisor with a working `vmrun` binary and
a Windows 11 guest.

### 2.1. VMware Fusion or VMware Workstation

1. Download and install **VMware Fusion**:
   https://www.vmware.com/products/fusion.html
2. Launch VMware Fusion once so it registers `vmrun` at
`/Applications/VMware Fusion.app/Contents/Public/vmrun`.
3. Create a **Windows 11** VM as guestOS.
4. Inside the guest, install **VMware Tools** (Virtual Machine ->
   Install VMware Tools).

### 2.2. Install python in the guestOS

Inside the Windows guest:

1. Install **Python 3.14** with Microsoft Store or python.org
2. Take a snapshot and name it, for example, `Snapshot 1`.

### 2.3. Configure `vmi_config.toml`

Edit `vmi-detector/vmi_config.toml`:

**VMware Fusion (MacOS) example**

```toml
[vm]
enabled = true

vmrun_path = "/Applications/VMware Fusion.app/Contents/Public/vmrun"
vmx_path   = "/Users/<YourUserName>/Virtual Machines.localized/VMWIsoImages/Windows 11 64-bit Arm.vmwarevm/Windows 11 64-bit Arm.vmx"

encryption_password = "<vmx encryption password or empty>"

guest_username = "<guestOS username>"
guest_password = "<guestOS password>"

clean_snapshot = "Snapshot 1"

guest_python  = "C:\\Users\\<GuestOS_username>\\AppData\\Local\\Programs\\Python\\pythoncore-3.14-64\\python.exe"
guest_workdir = "C:\\sandbox"

sample_timeout_seconds = 12
```

**VMware Workstation (Windows) example**

```toml
[vm]
enabled = true

vmrun_path = "C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe"
vmx_path   = "C:\\Users\\<YourUserName>\\Documents\\Virtual Machines\\Win11\\Win11.vmx"

encryption_password = ""

guest_username = "<windows user>"
guest_password = "<windows password>"

clean_snapshot = "Snapshot 3"

guest_python  = "C:\\Users\\<GuestOS_username>\\AppData\\Local\\Programs\\Python\\Python314\\python.exe"
guest_workdir = "C:\\sandbox"

sample_timeout_seconds = 12
```

---

## 3. Install Requirements


### macOS

```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
brew install python@3.14

cd vmi-detector
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Windows

```cmd
winget install Python.Python.3

cd vmi-detector
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

`requirements.txt` pulls in: `fastapi`, `uvicorn[standard]`, `jinja2`,
`python-multipart`, `pydantic`.

---

## 4. Using VMI-Detector

```bash
cd vmi-detector

source .venv/bin/activate #for macOS
.venv\Scripts\activate #for Windows

uvicorn app.main:app --reload 
```

Open http://127.0.0.1:8000.

