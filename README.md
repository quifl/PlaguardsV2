# PlaguardsV2

<p align="center">
  <img src="plaguardsv2/PlagWeb/static/assets/PlaguardsBanner.png" width="620" alt="The PlaguardsV2 logo: a plague doctor and the word Plaguards v2">
</p>

<p align="center"><b>Static deobfuscation and indicator triage for blue teams.<br>It reads a script. It never runs the script.</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB" alt="Python 3.12 or newer">
  <img src="https://img.shields.io/badge/Platform-Windows_%7C_Linux_%7C_macOS_%7C_Docker-555555" alt="Runs on Windows, Linux, macOS, and Docker">
  <img src="https://img.shields.io/badge/Analysis-static_only-2e7d32" alt="Static analysis only">
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#start-it-again">Start It Again</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="#troubleshooting">Troubleshooting</a>
</p>

<p align="center">
  <img src="plaguardsv2/PlagWeb/static/assets/tutorial/overview.png" width="760" alt="The result page of PlaguardsV2 for the example script. The left side lists the decoding steps. The right side lists the findings.">
</p>

## Overview

PlaguardsV2 reads a suspicious script and shows what the script hides. It removes the layers of encoding, lists the indicators of compromise (IOCs), and makes a report. It works on your computer and never runs the script.

| Problem | Solution | Target user |
|---|---|---|
| Malware scripts hide URLs, IP addresses, and commands under layers of encoding. | PlaguardsV2 opens each layer with text rules only. It lists the indicators and makes a report. | Blue-team analysts, SOC staff, and incident responders who triage scripts. |

## Table of Contents

- [Features](#features)
- [Supported Detections](#supported-detections)
- [How It Works](#how-it-works)
- [Quick Start](#quick-start)
- [Installation](#installation)
- [Usage](#usage)
- [Example Output](#example-output)
- [Configuration](#configuration)
- [Project Structure](#project-structure)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Disclaimer](#disclaimer)
- [License and Credit](#license-and-credit)

## Features

| Feature | What it does |
|---|---|
| Static analysis | Never runs the input. It only changes text and reads bytes. |
| Languages | Reads PowerShell, batch, JScript, VBScript, HTA, WSF, SCT, and XSL files. |
| Decoding and layers | Decodes Base64, hex, URL encoding, and compression. Opens each nested stage as its own layer. |
| Encrypted stages | Opens stages that use a key that the script holds (AES, 3DES, DES, RC4, and XOR). |
| Interpreter | Reads loops, functions, and tables. It stops when it cannot be sure. |
| Files inside scripts | Describes carried files (PE, ELF, ZIP, PDF, RTF, OLE, and gzip) and gives their hashes. |
| Detections | Reports 28 types of finding. Applies 42 rules that map to MITRE ATT&CK. |
| Assessment | Gives a score from 0 to 100 and lists every factor. |
| Lookups | Asks 7 threat-intel services about the indicators and finds IP locations. Both are optional. |
| Reports | Makes PDF and HTML reports. Exports Excel, CSV, JSON, STIX 2.1, and MISP files. |
| Dashboard, command line, and AI assistant | The dashboard and the command line share one engine. The AI assistant is optional. |

## Supported Detections

| Group | What it finds |
|---|---|
| Network | IPv4 and IPv6 addresses, addresses with ports, domains, URLs, email addresses, and Tor v3 names |
| Hashes | MD5, SHA-1, and SHA-256 values, and the hash of each file inside the script |
| Host artifacts | Registry keys, mutexes, named pipes, scheduled tasks, services, file paths, UNC paths, User-Agent strings, and CVE ids |
| Crypto wallets | Bitcoin, Ethereum, and Monero addresses |
| Detection rules | 42 rules, for example for dynamic code, download cradles, persistence, changes to security tools, theft of credentials, process injection, and deletion of backups |
| Files inside a script | PE, ELF, ZIP, PDF, RTF, OLE, and gzip files, and the keys that open encrypted stages |
| Left-over data | Base64 text that no step can open. It marks where the analysis stops. |

## How It Works

```mermaid
flowchart LR
    A["Input"] --> B["Find the language"]
    B --> C["Decode and clean"]
    C --> D{"Nested stage?"}
    D -- Yes --> B
    D -- No --> E["Find indicators and rules"]
    E --> F["Ask services (optional)"]
    F --> G["Score and report"]
```

The tool checks every change. If a check fails, it rolls the change back. Limits stop input that is too large or too deep.

## Quick Start

You need Git and Python 3.12 or newer. Docker is optional.

**Windows (PowerShell)**

```powershell
git clone https://github.com/quifl/PlaguardsV2.git
cd PlaguardsV2
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

**Linux and macOS**

```bash
git clone https://github.com/quifl/PlaguardsV2.git
cd PlaguardsV2
bash install.sh
```

The installer opens your browser at `http://localhost:8000`. Click **Run the example script**. If you close the server or restart your computer, see [Start It Again](#start-it-again).

## Installation

### Prerequisites

| Tool | Needed? | Check the version |
|---|---|---|
| Git | Yes | `git --version` |
| Python 3.12 or newer | Yes, unless you use Docker | `python --version` (Linux and macOS: `python3 --version`) |
| Docker with Compose | No | `docker compose version` |

On Windows, select **Add python.exe to PATH** when you install Python. Start Docker Desktop before you run the installer.

### Setup

1. **Get the code.**

   ```console
   git clone https://github.com/quifl/PlaguardsV2.git
   cd PlaguardsV2
   ```

   Or download the ZIP file from GitHub and unpack it.

2. **Run the installer for your system.**

   <details>
   <summary><b>Windows</b></summary>

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1
   ```

   The option `-ExecutionPolicy Bypass` applies to this one command only. It lets the installer run when Windows blocks scripts. The installer uses Docker if Docker runs. If not, it makes the `.venv` folder, installs the packages, starts the server, and opens your browser.

   </details>

   <details>
   <summary><b>Linux and macOS</b></summary>

   ```bash
   bash install.sh
   ```

   The installer uses Docker if the `docker` command exists. If not, it makes the `.venv` folder, installs the packages, starts the server in the background, and opens your browser.

   </details>

   <details>
   <summary><b>Docker only</b></summary>

   ```console
   cp .env.example .env
   docker compose up --build -d
   ```

   On Windows, use `copy` instead of `cp`. On Linux, if the `data` folder exists, run `chown 10001 data`.

   </details>

3. **Open the dashboard.** Open `http://localhost:8000`. The installer opens it for you.

### Verify the installation

1. Open `http://localhost:8000/health`. The page shows `{"status":"ok"}`.
2. Open `http://localhost:8000` and click **Run the example script**. The result page shows the decoded script and the findings.
3. Run the command line (optional):

   ```console
   python plaguardsv2-cli.py analyze samples/example-analysis.ps1 --no-intel --no-store
   ```

In this README, `python` means the Python in the `.venv` folder. On Windows, use `.venv\Scripts\python`. On Linux and macOS, use `.venv/bin/python`. If you installed with Docker only, make the folder first: run `python -m venv .venv`, then `.venv/bin/pip install -r requirements.txt` (Windows: `.venv\Scripts\pip`).

### Start It Again

The server does not start by itself. It stops when you restart the computer or close its window. Your data stays in the `data` folder.

1. Open `http://localhost:8000/health`. If the page shows `{"status":"ok"}`, the server runs. Do nothing more.
2. Open a terminal in the `PlaguardsV2` folder. On Windows, open the folder in File Explorer, click the address bar, type `powershell`, and press Enter.
3. Start the server:

   | System | Start | Stop |
   |---|---|---|
   | Windows | `powershell -ExecutionPolicy Bypass -File .\install.ps1` | `Get-NetTCPConnection -LocalPort 8000 -State Listen \| ForEach-Object { Stop-Process -Id $_.OwningProcess }` |
   | Linux and macOS | `./.venv/bin/gunicorn -b 127.0.0.1:8000 -w 2 --daemon wsgi:app` | `pkill -f 'gunicorn.*wsgi:app'` |
   | Docker | `docker compose up -d` | `docker compose stop` |

4. Open `http://localhost:8000`.

If the `.venv` folder does not exist, the installer used Docker. Use the Docker row. On Windows, you can start the server in a window that you watch: `.\.venv\Scripts\python.exe -m waitress --listen=127.0.0.1:8000 wsgi:app`.

## Usage

<details>
<summary><b>Basic usage</b></summary>

**In the dashboard**

<p align="center"><img src="plaguardsv2/PlagWeb/static/assets/tutorial/analyze.png" width="600" alt="The Analyze page of the dashboard"></p>


1. Open `http://localhost:8000`.
2. Paste a script, or click **Choose files**, or drop files on the page. To stay offline, select **Skip threat-intel lookups**.
3. Click **Analyze**.
4. Read the result page. Click **View Report** or **Download Report** for the PDF. Open **More exports** for the other formats.


<p align="center"><img src="plaguardsv2/PlagWeb/static/assets/tutorial/findings.png" width="600" alt="The findings list on the result page"></p>

The sidebar has four pages: **Analyze**, **History**, **Tutorial**, and **Settings**.

**On the command line**

<p align="center"><img src="plaguardsv2/PlagWeb/static/assets/tutorial/cli.png" width="700" alt="The command line output for the example script"></p>


```console
python plaguardsv2-cli.py analyze samples/example-analysis.ps1
```

The command prints the decoded script, the findings, and the assessment. It saves the analysis in the database. The database keeps the newest 10 analyses. Add `--no-intel` to stay offline.

</details>

<details>
<summary><b>Options and flags</b></summary>

| Option | What it does |
|---|---|
| `--no-intel` | Skips all threat-intel and location lookups. |
| `--no-store` | Does not save the analysis in the database. |
| `--pdf FILE` | Writes a PDF report. |
| `--json FILE` | Writes the full result as JSON. |
| `--redact-iocs` | Replaces the indicator values in the PDF with tokens. It writes a key file next to the PDF. It needs `--pdf`. |
| `--export-dir DIRECTORY` | Writes JSON, STIX, MISP, indicator lists, and layer files. |
| `--triage` | Asks you to mark each finding as threat, false positive, undetermined, or skip. |
| `--explain` | Prints the layer tree. |
| `--max-depth N` | Sets the deepest layer to open. The default is 12. |
| `--time-budget SECONDS` | Stops the layer search after this time. |
| `--db-path FILE` | Sets the database file. The default is `data/plaguardsv2.db`. |
| `--legacy-pipeline` | Uses the old engine. It has known defects. |

Other commands: `list` shows the saved analyses. `ai` sets up the AI assistant (see [Configuration](#configuration)). Add `--help` to any command for the full list of options.

</details>

<details>
<summary><b>Advanced examples</b></summary>

| Goal | Command |
|---|---|
| Read a script and save nothing | `python plaguardsv2-cli.py analyze samples/example-analysis.ps1 --no-intel --no-store` |
| Save a PDF report and the JSON result | `python plaguardsv2-cli.py analyze samples/example-analysis.ps1 --no-intel --pdf report.pdf --json result.json` |
| Write all exports to one folder | `python plaguardsv2-cli.py analyze samples/example-analysis.ps1 --no-intel --no-store --export-dir exports` |
| Make a PDF to share without indicator values | `python plaguardsv2-cli.py analyze samples/example-analysis.ps1 --no-intel --no-store --pdf shared.pdf --redact-iocs` |
| See how the tool reached each layer | `python plaguardsv2-cli.py analyze samples/example-analysis.ps1 --no-intel --no-store --explain` |
| Mark each finding yourself | `python plaguardsv2-cli.py analyze samples/example-analysis.ps1 --no-intel --triage` |
| List the saved analyses | `python plaguardsv2-cli.py list` |

</details>

## Example Output

<details>
<summary><b>Show the example</b></summary>

<p align="center"><img src="plaguardsv2/PlagWeb/static/assets/tutorial/deobfuscation.png" width="600" alt="The decoded script and the list of decoding steps"></p>


The command is `python plaguardsv2-cli.py analyze samples/example-analysis.ps1 --no-intel --no-store`. This is a part of the input:

```powershell
$dom = "example.invalid"; $dom = "malicious." + $dom
$c2 = "http://" + $dom + "/payload.ps1"
$ip = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("MTk4LjUxLjEwMC40Mg=="))
```

This is a part of the output:

```text
--- Deobfuscated script ---
$dom = 'example.invalid';
$dom = 'malicious.example.invalid'
$c2 = 'http://malicious.example.invalid/payload.ps1'
$ip = '198.51.100.42'

--- 31 finding(s) ---
[HIGH] signature   Remote download cradle        mitre=T1105 verdict=not_checked
[MEDIUM] url       http://malicious.example.invalid/payload.ps1   mitre=- role="download source" verdict=not_checked
[LOW] ip_port      198.51.100.42:4444            mitre=- verdict=not_checked
...

--- Assessment (an aid, not a verdict) ---
Score 70 of 100 (high). Stages: powershell
  +35  Downloads content from the network and runs it
```

The script never runs. The tool joins the strings, decodes the Base64 text, and replaces the variables. Your numbers can differ a little after an update.

</details>

## Configuration

The installer makes `.env` from [.env.example](.env.example). Every setting is optional. Restart the server after you change `.env`. A key that you save on the **Settings** page wins over the same key in `.env`.

| Variable | Default | What it does |
|---|---|---|
| `PLAGUARDSV2_BIND` | `127.0.0.1:8000` | Address and port of the server. Any other address needs a token. |
| `PLAGUARDSV2_ACCESS_TOKEN` | none | A token of 16 or more characters. It turns on a sign-in page. |
| `PLAGUARDSV2_DB` | `data/plaguardsv2.db` | Path of the database file. |
| `VT_API_KEY`, `ABUSECH_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `SHODAN_API_KEY`, `GREYNOISE_API_KEY`, `PULSEDIVE_API_KEY`, `IPINFO_TOKEN` | empty | Keys for the threat-intel services and for ipinfo.io. |
| `GEOIP_CITY_DB_PATH`, `GEOIP_COUNTRY_DB_PATH`, `GEOIP_ASN_DB_PATH` | empty | Paths of the free GeoLite2 databases from MaxMind. They give IP locations on your computer. |

Each key field on the **Settings** page has a **Get a key** link. Without keys, the tool still decodes scripts and finds indicators. The lookups show **not_checked**.

### What leaves your computer

| Data | Does it leave? |
|---|---|
| The script text | No. Only the AI assistant can get it, and only after you press a button. |
| An indicator value (IP, domain, URL, or hash) | Only to a threat-intel service that has a key. Not if you skip the lookups. |
| A file or a decoded file | Only its SHA-256 hash. |
| Private and local addresses | Never. |
| The host name of an IP address (reverse DNS) | Only if you turn it on in **Settings**. It is off by default. |

### AI assistant (optional)

A model can explain an analysis. The AI assistant is optional.

- It is off until you add a profile in **Settings**.
- It sends nothing until you press a button on a result page. For a model on the internet, the dashboard shows what it will send and asks you to confirm.
- It works with hosted models and local models (Ollama, LM Studio, llama.cpp, and vLLM). The command `python plaguardsv2-cli.py ai presets` lists the 34 presets.
- The tool marks each answer as "not verified". The answer is never part of the findings or the score.

## Project Structure

```text
PlaguardsV2/
├── install.ps1          Installer for Windows
├── install.sh           Installer for Linux and macOS
├── docker-compose.yml   Docker start (port 127.0.0.1:8000)
├── .env.example         Template for .env
├── plaguardsv2-cli.py   The command line
├── wsgi.py              Entry point of the web server
├── plaguardsv2/         The program: engine, rules, lookups, reports, and dashboard
├── samples/             A harmless example script
├── bridges/             Bridge for the AI assistant
├── tools/               fetch_cyberchef.py installs the optional offline CyberChef
└── CHANGELOG.md         What changed, newest first
```

The tool makes `.venv/`, `data/`, and `.env` on your computer. They are not in Git.

## Troubleshooting

| Problem | Fix |
|---|---|
| Windows shows `running scripts is disabled on this system`. | Run `powershell -ExecutionPolicy Bypass -File .\install.ps1`. |
| `Python was not found on PATH` | Install Python 3.12 or newer. Select **Add python.exe to PATH**. Open a new terminal and run the installer again. |
| `Permission denied` for `./install.sh` | Run `bash install.sh`. |
| The browser opens, but the page does not load. Or it stopped after a restart. | The server is not running. Follow [Start It Again](#start-it-again). On Windows, read `data\waitress.err.log` to see the reason. |
| `WinError 10013`, or the port is in use. | Another program uses port 8000. Close it. Or set `PLAGUARDSV2_BIND=127.0.0.1:8001` in `.env` and start the server again. For Docker, change the first `8000` in `docker-compose.yml`. |
| The page shows **Unknown host name**. | Open `http://localhost:8000`. Other names need a token (see the FAQ). |
| A form says that the security token is missing or has expired. | Reload the page and send the form again. |
| The server stops with `would be reachable beyond this computer without an access token`. | Set `PLAGUARDSV2_ACCESS_TOKEN` (16 or more characters). Or use the default address. |
| Findings show **not_checked**. | There is no API key, or you skipped the lookups. Enter keys in **Settings**. Clear **Skip threat-intel lookups**. |
| **Upload too large**, or a file shows `(unsupported type)`. | The upload is over a limit, or the file type is not supported. See "Which files can it read?" in the FAQ. |
| Your antivirus removes a file of this project. | The rules and decoders are similar to the tricks that malware uses. Add an exclusion for the project folder. |

## FAQ

<details>
<summary><b>Does PlaguardsV2 run my script?</b></summary>

No. It only changes text and reads bytes. There is no `eval`, no sandbox, and no PowerShell process.

</details>

<details>
<summary><b>Is it safe to analyze real malware?</b></summary>

PlaguardsV2 does not run the sample. But the file stays on your disk, and other programs can open it. Work on an isolated machine or a virtual machine. Your antivirus can remove the file.

</details>

<details>
<summary><b>Which files can it read?</b></summary>

It reads PowerShell, batch, JScript, VBScript, HTA, WSF, SCT, and XSL files, and ZIP files that hold them. The dashboard accepts these extensions:

`.ps1` `.psm1` `.psd1` `.txt` `.vbs` `.vbe` `.js` `.jse` `.hta` `.wsf` `.sct` `.bat` `.cmd` `.log` `.zip`

The dashboard takes up to 200 files, 5 MB for each file, and 100 MB in total. The command line does not use these limits.

</details>

<details>
<summary><b>Do I need API keys? Does it work offline?</b></summary>

You do not need keys. Without keys, the tool decodes scripts and finds indicators in the same way. After the install, the tool works offline. Only the optional lookups and the optional AI assistant use the network.

</details>

<details>
<summary><b>What leaves my computer?</b></summary>

See the table [What leaves your computer](#what-leaves-your-computer). The script text does not leave your computer, unless you ask the AI assistant.

</details>

<details>
<summary><b>Can other computers open the dashboard?</b></summary>

Not by default. The server listens on `127.0.0.1`. To let other computers in, set `PLAGUARDSV2_BIND` and `PLAGUARDSV2_ACCESS_TOKEN` in `.env`, and start the server again. The server refuses to start without the token. For a host name other than `localhost`, set `PLAGUARDSV2_ALLOWED_HOSTS` too.

</details>

<details>
<summary><b>Where is my data? How do I delete it?</b></summary>

The database, the secret key, and the logs are in the `data` folder. To delete all data, stop the server and delete the `data` folder. **Clear All History** in **Settings** deletes the analyses only. Your keys in `.env` stay until you edit or delete `.env`.

</details>

<details>
<summary><b>How do I share a report without live indicators?</b></summary>

Reports show defanged values by default. For a report without values, use **Redact IOC values** on the result page, or `--redact-iocs` on the command line. Keep the key file apart from the report.

</details>

<details>
<summary><b>How do I update or remove it?</b></summary>

To update, stop the server, run `git pull` in the project folder, and run the installer again. For Docker, run `docker compose up --build -d`. Your data stays.

To remove it, stop the server. For Docker, run `docker compose down`. Then delete the project folder. This deletes the `data` folder too, so copy it first if you need the data.

</details>

<details>
<summary><b>What does the score mean?</b></summary>

The score from 0 to 100 adds up the behaviours that the tool saw. The assessment lists every factor. It is an aid and not a verdict.

</details>

<details>
<summary><b>Can I use my own AI model?</b></summary>

Yes. Add a profile in **Settings**. You can use a hosted model or a model on your computer. See [AI assistant](#ai-assistant-optional).

</details>

## Disclaimer

- PlaguardsV2 is an aid for analysts. Its results are not a verdict. The decoding is best effort.
- A severity shows the technique that the tool saw. It does not prove an attack.
- PlaguardsV2 does not run samples, but you must handle them with care.
- The software has no warranty. Use it at your own risk.

## License and Credit

**License.** This repository has no license file yet. Until the owner adds one, all rights stay with the owner. Ask the owner before you reuse the code.

**Credit.**

- Built by **quifl** ([github.com/quifl](https://github.com/quifl), [github.com/tkxldk](https://github.com/tkxldk)).
- The IP geolocation follows an idea from [HolmesGeo](https://github.com/jon-brandy/HolmesGeo).
- The optional offline decoder is [CyberChef](https://github.com/gchq/CyberChef) from GCHQ, under the Apache License 2.0. The tool downloads it when you ask. This repository does not include it.
- Bootstrap and Bootstrap Icons (MIT license) and the fonts Roboto, Raleway, and Poppins (SIL Open Font License 1.1) are in `plaguardsv2/PlagWeb/static/vendor/`. Their licenses are in the `licenses` folder there.
- The list of top-level domains is the IANA file [tlds-alpha-by-domain.txt](https://data.iana.org/TLD/tlds-alpha-by-domain.txt), unchanged. The technique names follow MITRE ATT&CK for Enterprise.
