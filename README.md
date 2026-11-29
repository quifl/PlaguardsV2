# PlaguardsV2

**Static deobfuscation and IOC triage for blue teams.**

<p align="center">
<img src="plaguardsv2/PlagWeb/static/assets/PlaguardsBanner.png" width="620" alt="PlaguardsV2">
</p>

<p align="center">
 <a href="#"><img src="https://img.shields.io/badge/Static_Deobfuscator-blue"></a>
 <a href="#"><img src="https://img.shields.io/badge/IOC_Lookup-red"></a>
 <a href="#"><img src="https://img.shields.io/badge/Automated_Reporting-white"></a>
 <a href="#"><img src="https://img.shields.io/badge/IP_Geolocation-2e7d32"></a>
 <a href="#"><img src="https://img.shields.io/badge/7_Threat_Intel_Providers-c81e4a"></a>
 <a href="https://github.com/baycysec/plaguards"><img src="https://img.shields.io/badge/Built_on-Plaguards_v1-640D5F"></a>
</p>

You give PlaguardsV2 a suspicious script. It gives you back the script in
readable form, the indicators hidden in it (URLs, IPs, domains, hashes and
more), what your threat-intel services know about them, and a report you can
hand to someone else. It runs on your own machine and never runs the script.

[Quick start](#quick-start) ·
[How it works](#how-it-works) ·
[What it can read](#what-it-can-read) ·
[Dashboard](#using-the-dashboard) ·
[Command line](#using-the-command-line) ·
[Optional setup](#optional-setup) ·
[Safety and privacy](#safety-and-privacy) ·
[Troubleshooting](#troubleshooting) ·
[Changelog](CHANGELOG.md)

> [!IMPORTANT]
> **Nothing you submit is ever executed.** PlaguardsV2 only rewrites text: no
> `eval`, no sandbox, no PowerShell process. Deobfuscation, extraction,
> storage and reporting all work offline. The only thing that leaves your
> machine is an indicator value (a hash, IP, domain or URL) sent to a
> threat-intel provider you configured yourself.

## Quick start

You need Python 3.12 or newer. Docker is optional: without it, the installer
sets up a local virtual environment instead. The app uses port 8000.

**1. Get the code.**

```console
git clone https://github.com/quifl/PlaguardsV2.git
cd PlaguardsV2
```

**2. Run the installer.**

```powershell
# Windows
.\install.ps1
```

```bash
# Linux / macOS
./install.sh
```

The installer creates `.env` from `.env.example` if it is missing, uses Docker
if a Docker daemon is running and a local virtual environment otherwise,
starts the app, and opens `http://localhost:8000`. The dashboard listens on
this computer only; see [Who can reach the dashboard](#who-can-reach-the-dashboard)
to change that.

**3. Try it.** On the dashboard, click **Run the example script**. It analyzes
the harmless demo script in `samples/` from start to finish, report included.

Threat-intel keys and geolocation databases are optional; see
[Optional setup](#optional-setup). Without them, deobfuscation and indicator
extraction work exactly the same.

## How it works

1. **It works out the language** of the input from its content (PowerShell,
   batch, JScript, VBScript or plain text). The file extension is only a weak
   hint: it decides when the content says too little (a one-line `.ps1`), and
   never overrides what the content shows.
2. **It undoes the obfuscation step by step.** Split strings are joined,
   encoded data is decoded, character codes become characters, variables are
   replaced with their values, and so on, until nothing more changes.
3. **Code handed to another interpreter becomes its own layer.** If the
   script passes a string to `Invoke-Expression`, runs `powershell -enc`,
   calls `cmd /c`, or uses `eval` / `Execute`, that code is taken out, read
   with the rules of its own language, and shown under its own header. The
   parent keeps a `<<layer N>>` marker where it was.
4. **It extracts indicators from every layer** and records which layer each
   one came from. When a script builds a value from pieces (`'http://ex' +
   'ample.com'`), only the whole value is reported: a piece that is found
   only in the obfuscated text and sits inside a whole one is left out, never
   looked up, and listed under `suppressed_fragments` in the JSON.
5. **It checks the indicators** with the threat-intel providers you set up and
   locates every IP address.

Here is a small example. The input:

```powershell
$u = 'https://example.net/outer'
iex ('Write-Host ' + 'https://example.com/inner')
```

What PlaguardsV2 shows:

```text
$u = 'https://example.net/outer'
Invoke-Expression <<layer 2>>

==== layer 2 | powershell | from layer 1 | HANDOFF: Invoke-Expression ====
Write-Host https://example.com/inner
```

`https://example.net/outer` is reported from layer 1 and
`https://example.com/inner` from layer 2 (shown as layer path `1/2`).

Every change is written to a transform log, so you can see exactly what was
done. Anything worked out from an assumption, such as a batch variable that is
never set or a stock Windows value like `%COMSPEC%`, is marked as assumed.

Each run has safety limits: 50 MB of input, 200 MB of decoded data, layers up
to 12 deep, and compressed data that would grow more than 100 times its size
is not unpacked. When a run hits a limit, the run notes say which one and
where. A run can also be given a time budget (`--time-budget` on the command
line; the dashboard sets one, see [Time limits](#time-limits)): when it is
spent no further layer is opened and the result so far is returned, marked
partial.

## What it can read

**PowerShell.** `-EncodedCommand` (including `-enc`, `-e`, `/enc` and
`-ArgumentList` arrays), Base64 with gzip or deflate stages, string
concatenation, `-join` / `-split` / `-replace`, the `-f` format operator,
`[char]` codes and arithmetic (`+ - * /`, `-bxor`), `$(...)` subexpressions,
`[Text.Encoding]::*.GetString`, `[byte[]]` arrays, backticks, `[string]`
casts, aliases (`iwr` becomes `Invoke-WebRequest`), typographic quotes and
dashes, and variables traced through reassignments. Loops (`foreach`, `for`,
`while`, `do`), `if`, `switch`, `try`, functions with positional parameters and
hashtables are read under a budget, so a decoder written as a loop or a
function gives its value (see [Limits of the interpreter](#limits-of-the-interpreter));
a variable that one of several conditions sets holds a set of up to eight
values, reported as conditional. `Invoke-Expression`,
`[ScriptBlock]::Create` and nested `powershell -Command` calls become layers,
and so does `cmd /c` (read as a batch command line), a script block run by
`Start-Job` or by `Invoke-Command` on another host, the command line given to WMI
process creation, and a variable that holds a here-string and is run with
`iex $s` or `$s | iex`.

**Batch and cmd.** Read in cmd.exe's own parsing order: `%var%` expansion
with substring (`%var:~start,len%`) and replace (`%var:str=repl%`) forms,
carets and quotes, delayed `!var!` expansion, `call set`, `set /a`, and
`FOR /F` over a literal string or `FOR /L` ranges. `cmd /c`, `mshta
javascript:` / `vbscript:` and `powershell` calls become layers. A `FOR /F`
over a command's output is recorded, never run.

**JScript.** `String.fromCharCode` with arithmetic, `atob`, `unescape`, hex
and unicode escapes, Base64, `split` / `reverse` / `join`, `replace`,
`substring` / `substr` / `slice` / `charAt`, `obj['name']` as `obj.name`, and
variable propagation. Loops, functions, closures, `charCodeAt`, `map`, `parseInt`
with a radix and a string array read through an accessor (also a rotated one) are
read under the same budget as PowerShell, and a script packed as
`eval(function(p,a,c,k,e,d){...}(...))` is unpacked without running its function.
`eval`, `new Function`, `setTimeout` with a string, and `execScript` become layers.

**VBScript.** `Chr()` with arithmetic, `&` and `+` concatenation,
`StrReverse`, `Replace`, `Split` / `Join`, `Mid` / `Left` / `Right`, `UCase` /
`LCase` / `Trim`, Base64, line continuations, and variable propagation.
`For`, `For Each`, `Do` and `While` loops, `If`, `Select Case`, functions and subs
with by-reference parameters, arrays and `Asc` / `Hex` / `CInt` / `InStr` are read
too, with the rules cscript follows (see [Limits of the interpreter](#limits-of-the-interpreter)).
`Execute`, `ExecuteGlobal` and `Eval` become layers.

**Containers and encoded scripts.** The scripts in an HTA, a web page, a WSF
job, an SCT scriptlet or an XSL style sheet (`<script>` blocks, inline handlers,
`javascript:` and `vbscript:` URLs) are layers in the language they name. A
script the Windows Script Encoder wrote (`.vbe`, `.jse`,
`language="VBScript.Encode"`) is decoded into a layer: the encoding has no key.
A script with a `src` is noted and never fetched.

**Droppers.** A JScript or VBScript file that starts `powershell -enc ...`,
`cmd /c ...` or `mshta vbscript:...` through `WScript.Shell` `.Run` or `.Exec`
gets that stage as its own layer.

**Stages kept behind a key.** A script that decrypts a stage carries what it
decrypts with, and PlaguardsV2 uses it: AES (128, 192 and 256 bit), TripleDES
and DES in CBC and ECB mode with PKCS7, zero or no padding, RC4 and a repeating
XOR. The key is read where the script writes it (a string, Base64 or hex text, a
list of byte values, a range such as `1..16`, the MD5, SHA-1 or SHA-256 of a
password string, a number next to `-bxor`), the data as Base64 (also wrapped),
hex or a list of bytes, and the IV from the front of the data, as zeros, as the
key or as a value the script holds. What a key opens counts only if it reads as
what a script carries: padding that is whole and exact, text that is nearly all
printable with no control characters, or a whole file, and long enough that
chance cannot make it (24 bytes for a block cipher, 32 for RC4 and XOR). The
layer is reached by a *decrypt* edge, the key and IV are listed as an *Embedded
key* finding in the layer that holds them, and the assessment says so. A
`SecureString` protected with `-Key` is opened the same way. A block between
`-----BEGIN ...-----` and `-----END ...-----` lines is decoded as `certutil
-decode` does when it holds text or a file (a real certificate holds neither),
and Base64 written with an alphabet of the script's own (a string of 64
different characters) is translated and decoded. A key the script does not
hold is not found: one it fetches, reads from a file or derives with a key
function (PBKDF2) leaves the data as written, and so does a `SecureString`
protected without a key (it opens only for the user and machine that made it).
RC4 and a repeating XOR are tried only where the script shows one (an XOR, the
name RC4 or ARCFOUR, the 256 of an RC4 table, a caret in JScript), and RC4 only
on bytes as evenly spread as encrypted ones; a script with none of those is not
searched for a stream cipher, which keeps a large script fast.

**Logs and raw data.** A line that is entirely a Base64 blob or a list of
character codes is decoded in place.

**Anything else encoded.** When the passes above are finished, a recipe search
modelled on CyberChef's Magic tries Base32/58/64/85, hex, decimal, octal,
binary, URL and HTML-entity encoding, escapes, quoted-printable,
gzip/zlib/deflate/bzip2/LZMA, UTF-16, single-byte XOR, ROT13/47 and reversal,
combined up to four steps deep. Every step is a real CyberChef operation, so
each recipe opens in CyberChef unchanged.

### Limits of the interpreter

Loops, functions and tables are read, not run: the reader uses the evaluator's
own string, number and array operations and nothing else, and a value it
reports is one PowerShell would produce. It gives up on a statement whole, and
the variables that statement could have written are forgotten, when it meets a
condition or a collection it cannot read (a command's output, a variable that
is not known), `throw`, `exit`, a label, a write into an array or table (they
may be shared with another name), a variable written with `$script:` or
`$global:`, code that is not shown (`Invoke-Expression` of something unread,
dot-sourcing), an alias or the function drive, a function with a typed or
defaulted parameter, a call with named arguments or a pipeline, or a `switch`
over a value it does not know. A budget (200,000 steps, 100,000 rounds of a
loop, 32 nested calls, two seconds for a layer) stops a loop that does not end:
the variable is then unknown, and a loop that takes close to two seconds may
finish on a faster machine than on a slow one. The call to a function is read
the way PowerShell reads a command line (`f $x+1` passes the text `5+1`), so
only plain arguments are followed.

JScript and VBScript are read the same way, with the same budget. The reader
gives up on a statement it cannot follow and forgets what it may have written:
an object's method (a plain variable passed to it is not believed afterwards,
except to the host methods known to take their arguments by value, such as
`Echo` and `Run`), `Execute`, `Eval` and `eval` (they may write anything), an
array method it does not model, `delete`, a script that changes what a built-in
does, and in VBScript a statement the real interpreter would stop on. In a
layer that was opened from another one (the string given to `Execute`), a name
that this layer never sets may be the other layer's, so it is unknown rather
than empty. Where cscript's answer depends on the machine (the decimal
separator, the words `True` and `False`, a character above 127 from `Chr`) the
value is left unknown.

A decryption is read without knowing the IV, and a wrong IV spoils only the
first block, so the IV is the one that makes that block read as text. If two
values the script holds both do, nothing is opened. DES and TripleDES have
blocks of eight bytes, so a text whose IV is in front of the data can have its
first eight bytes read with a wrong IV that gave printable bytes by chance (it
happened once in 99 such texts in the PowerShell check): the rest of the text is
right, and the layer says which IV it used.

A value reported as **conditional** is one of up to eight that a condition the
script does not decide could give; the others are listed beside it. It is a
lead, not a statement about what the script does.

### Indicators it finds

- IPv4 and IPv6 addresses, domains, URLs, email addresses, and MD5, SHA-1 and
  SHA-256 hashes, including defanged forms such as `1[.]2[.]3[.]4` and
  `hxxp://`. URLs may use `http`, `https`, `ftp`, `ftps`, `sftp`, `ws`, `wss`,
  `tcp`, `udp`, `smb`, `ldap`, `ssh` or `file`.
- Addresses written as numbers: `http://3325256709/`, `http://0xC6.0x33.0x64.0x05/`
  and `http://0306.063.0144.05/` are all reported as `198.51.100.5`.
- Endpoints named in a socket call, such as `TCPClient('203.0.113.7', 4444)`,
  as `ip:port`.
- Registry keys in all three spellings (`HKLM\...`, `HKCU:\...`,
  `Registry::HKEY_...`), mutexes, named pipes, User-Agents, crypto wallets,
  Windows and UNC paths, scheduled task and service names, CVE identifiers and
  version 3 onion names, including ones assembled while the script runs.
- 42 signatures, each with an id, a confidence and the languages it applies to,
  and each tagged with its MITRE ATT&CK technique: download cradles, in-memory
  execution, living-off-the-land binaries, persistence, AMSI references and
  hidden windows, process injection, credential dumping, recovery inhibition,
  event log clearing, firewall changes, account creation, WMI, UAC bypass,
  host, network and user discovery, virtual machine checks, keystroke and
  screen capture, public web services and remote commands over WinRM.
- The SHA-256 of the analysed file as it arrived, and of every file the script
  carries: an executable, archive or document written as Base64 (also wrapped
  over several lines), hex or a list of byte values, also compressed. A file
  counts only when it is whole: its header is known and its structure ends
  where it says (a PE's sections inside the bytes, an archive's end record), so
  a piece of a payload that a script splits over several strings gets no hash,
  rather than one that matches nothing. Providers are asked about these
  hashes; the files themselves are never sent anywhere.
- A whole file is also a layer of bytes in place of the blob, and an *Embedded
  file* finding says what it is: its kind, size and hashes, and what its own
  headers state (for a Windows executable the machine, compile time stamp,
  subsystem, whether it is a .NET assembly, its sections and any bytes after
  them; for an archive its entries; for a PDF, RTF or Office file the markers
  of active content). The ASCII and UTF-16 text it holds is scanned for URLs,
  hosts and the other indicators, and they belong to that layer. Nothing is
  written to disk, loaded or run, and a file is not said to run unless a script
  says so.
- For a signed script, one finding with the signer, issuer, serial number,
  validity and time stamp its Authenticode block states. The block is left out
  of every other scan. PlaguardsV2 reads the certificate; it does not verify
  the signature or the chain, and the finding is not a statement about trust.

**A shape is not enough.** `$file.Name`, `System.IO` and `payload.zip` have the
shape of a domain, `Version=4.0.0.0` the shape of an address, `HTTP/1.1` the
shape of a User-Agent. The scanner reads the text around a match before it
reports one:

- A dotted name is a domain when it ends in a top-level domain from the
  bundled IANA list and nothing next to it says property, method, type,
  namespace or file path. In JScript and VBScript it must sit in a string or a
  comment.
- Endings outside a short list of common ones (`.cyou`, `.click`, `.zone`)
  need evidence: the name is the host of a URL or an email address, a quoted
  value on its own, or on a line with a network command. In JScript a quoted
  name alone (`"suppress.click"` is an event name) gets low confidence and is
  not looked up. Endings that are also
  file extensions (`.zip`, `.mov`, `.py`, `.sh`) count only as the host of a
  URL or an email address, or as the name handed to a lookup or a connection.
- Four dotted numbers are not an address when they are part of a longer
  dotted number (an OID) or follow a version word.
- A hex run shorter than a digest is a partial hash only when it has letters
  and digits and the line, or the comment above it, talks about hashes.

**What a finding carries.** Besides its type, value, severity and technique,
each finding has a confidence (`high`, `medium`, `low`), the line it is on, how
often it occurs, which text produced it (the original, the deobfuscated text,
or a traced variable), the steps that led to its layer, and a role where the
script shows one: *download source*, *upload destination*, *socket endpoint*,
*persistence key*, *paste service*, *command and control or exfiltration
service* and others. These are in the JSON output; the command line prints the
role. Severity follows the role: a URL that is only named is informational, a
URL that is fetched is low, and a URL whose content is fetched and run is
medium. A registry key maps to ATT&CK by what it is (a Run key is T1547.001,
an Image File Execution Options key T1546.012, a service key T1543.003) and a
key of no known class is T1112 only when the script writes to it.

A value is reported only when it is whole. The pieces a script builds a value
from (`http://cdn.examp` and `le.invalid` kept in two variables, the stages of
a string that grows by `+=`) and the operands of a construction that could not
be resolved (`'http://t4' + $x`) are left out of the findings, listed under
`suppressed_fragments` in the JSON and in the run notes, and never looked up.
A URL with a part the script fills in at run time (`http://$server/x`,
`http://%HOST%/x`, `http://{0}/x`) is listed as a *URL template*.

## Using the dashboard

| Page | What you do there |
|---|---|
| **Analyze** | Paste a script, or drop files anywhere on the page: `.ps1 .psm1 .psd1 .txt .vbs .vbe .js .jse .hta .wsf .sct .bat .cmd .log` or a `.zip` (up to 200 files, 5 MB each, 100 MB per submission; a pasted script can be up to 5 MB, too). Several files can produce separate reports or one combined document. The second card, **Quick IOC Lookup**, checks a single indicator; leave the type on *Detect automatically*, or pick IP, Domain, URL, File hash or Malware signature / family (a family name such as `AgentTesla` can only be looked up by picking the type). |
| **Result** | An assessment (an aid, not a verdict: the stages, what the script was seen to do, a score and every factor in it, what could not be read), the readable script (a tab for each layer, a long text that loads when you ask, a side-by-side view against the original), the transform log, resolved variables, encoded runs with the recipe that opens each, and the original input on the left. Findings with context, MITRE mapping, threat intel, your verdict and a note on the right. The page opens as soon as the script is read; threat-intel answers arrive while it is open, and it reloads itself when they are in. Mark each finding Confirmed threat, False positive, Undetermined or Unreviewed, one at a time or for every finding of one type, and write your conclusion about the analysis. Reports and exports: the PDF, and under *More exports* an HTML report, Excel, CSV, the canonical JSON, indicator lists, STIX 2.1, a MISP event and the layers as text. |
| **History** | Past analyses, newest first, with completion time, duration and status. A batch upload is one entry you can expand. Search by file name, indicator or hash (a defanged value pasted from a report matches, and a hash matches by its first characters); each row says what it matched. Select rows to export a zip of PDFs, build one combined report, or delete them. How many analyses are kept is set in Settings. |
| **Tutorial** | Every page explained, plus a guided tour of the app. |
| **Settings** | API keys, what providers are told (Lookups), the three GeoLite2 database paths, the offline CyberChef status, how much history to keep, the analyst name printed on reports, the UTC offset for timestamps, and a button that clears stored history. |

**Reports.** The PDF has a cover, clickable contents with page numbers, a
disclaimer and a summary with charts. An *Assessment* page follows. It keeps
four things apart: the evidence (the stages the input went through, and what the
tool could not read), the observations (what the script was seen to do, with the
values that show it), the assessment (a score out of 100 that is the sum of the
factors listed under it) and the recommendations (what to do next, by kind of
finding), and it ends with your own conclusion. It is an aid, not a verdict, and
your triage changes it: a finding marked false positive counts for nothing in it
or in the ATT&CK table, and findings marked as a threat add a factor of their
own. Then come the findings table, a MITRE ATT&CK table (tactic, technique with
its name, and the evidence), the finding details with your notes, who recorded a
verdict and when, the transform log, resolved variables, the layers, a *Method
and limits* box (tool and rule-pack versions, the pipeline, how the lookups were
set up and when they last answered, the limits the run reached, and the SHA-256
of the canonical JSON) and both scripts. The summary gives the SHA-256, SHA-1 and
MD5 of the input as it arrived, its size and encoding; a pasted script, which has
no file, is hashed as the text the form sent and the report says so. Each
provider answer carries the time it was given. Severity describes the technique
observed, not confirmed impact. A combined report opens with the values several
of its files share ("seen in 2 of 3").

**Defanging and redaction.** Indicators are defanged everywhere in a report,
context snippets and appendices included, so nothing in it is clickable. A
redacted copy goes further: every indicator value is replaced by a token such as
`[REDACTED-URL-1]` wherever it appears and however it is spelled (as written,
defanged, in capitals, without its scheme), so the value is not in the document
at all, only the token. The key that maps the tokens back is a separate download
(*More exports*, or `.redaction-key.json` beside the PDF from the command line);
keep it apart from the report. Ticking *Exact text in appendices* prints the
appendices as written, with live indicators, and says so on the page; a redacted
copy stays redacted either way. A value the script only builds at run time and
the analysis could not resolve is not known to the redaction, and a snippet that
cuts a value in two loses the partial word at its edge.

**How big a report gets.** A report is bounded so that it takes seconds, not
minutes. An appendix prints its first 1,500 rows; the 150 most severe findings
get a detail table, and the rest, and every finding of a type with more than 150,
are rows of up to six roll-up tables of 300 rows; the resolved-variables table
prints 200 rows; and a combined report holds 30 analyses. Each says what it left
out, and the exports hold everything. On this machine a 200 KB script takes about
3 seconds, a 5 MB script about 3, and a report with a thousand findings about 20.
A finished PDF is kept and served again until the analysis, your triage, the
options or the tool change.

**Exports.** *More exports* on a result page offers the report as one
self-contained HTML file; the findings as Excel (Summary, Findings, Intel, ATT&CK,
Transforms and Layers sheets, with frozen headers and filters) or CSV; the
canonical JSON (exact values, evidence, findings with their role and confidence,
layers, transforms, assessment, method and both texts); a list of indicators, raw
or defanged; a STIX 2.1 bundle; a MISP event; and every layer as a text file in a
zip. The same analysis gives the same bytes. A finding you marked false positive,
a partial value and a rule's name are never exported as indicators, and a value
the scanner doubts is marked doubtful in STIX and MISP and left out of the plain
list. `--export-dir DIR` on the command line writes all of them.

The dashboard and the command line share one engine and one database: a
script analyzed in the terminal shows up in History, and a verdict recorded in
the browser appears in a report made later from the command line.

## Using the command line

```console
python plaguardsv2-cli.py analyze <path|->     # a file, or '-' (or nothing) for stdin
    --pdf out.pdf                              # write a PDF report
    --json out.json                            # write the results as JSON
    --redact-iocs                              # tokens for indicator values in the PDF; the key is written beside it
    --exact-text                               # print the PDF's appendices as written, indicators live
    --export-dir DIR                           # write the canonical JSON, STIX, MISP, indicator lists and layers
    --triage                                   # mark each finding interactively
    --no-intel                                 # skip all threat-intel providers
    --no-cache                                 # ignore the local threat-intel cache
    --intel-budget SECONDS                     # stop the lookups after this long (default: no limit)
    --intel-max N                              # send each provider at most N values (default: no limit)
    --no-store                                 # don't save this analysis
    --db-path FILE                             # use a different database file
    --explain                                  # print the layer tree and its provenance JSON
    --max-depth N                              # deepest layer to open (default 12)
    --time-budget SECONDS                      # stop reading layers after this long (default: no limit)
    --legacy-pipeline                          # the previous single-text engine, kept for comparison

python plaguardsv2-cli.py list                 # show past analyses
```

`--legacy-pipeline` is the engine PlaguardsV2 had before layers. It is kept so
two results can be compared, and it is frozen: it follows only plain
assignments (not `+=` or `++`), puts a variable's value into parameter lists
and loop headers, and answers with the first part of an expression it cannot
read whole. Use the default engine for triage.

## Optional setup

### Threat-intel providers

Add keys on the **Settings** page or in `.env`. A provider without a key is
skipped and its result is labelled `not_checked`.

| Provider | Env var | Get a key |
|---|---|---|
| VirusTotal | `VT_API_KEY` | https://www.virustotal.com/gui/my-apikey |
| abuse.ch (MalwareBazaar / ThreatFox / URLhaus) | `ABUSECH_API_KEY` | https://auth.abuse.ch/ |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | https://www.abuseipdb.com/account/api |
| AlienVault OTX | `OTX_API_KEY` | https://otx.alienvault.com/api |
| Shodan | `SHODAN_API_KEY` | https://account.shodan.io/ |
| GreyNoise (Community) | `GREYNOISE_API_KEY` | https://viz.greynoise.io/account/ |
| Pulsedive | `PULSEDIVE_API_KEY` | https://pulsedive.com/api/ |
| ipinfo.io *(geolocation)* | `IPINFO_TOKEN` | https://ipinfo.io/account/token |

Providers are queried in parallel, one request at a time each, so every
provider's rate limit is respected. VirusTotal's free tier allows 4 requests a
minute; with a premium key, set `VT_REQUESTS_PER_MINUTE` in `.env`. Answers are
cached for a day, so analyzing a sample again costs no quota, and every answer
keeps the time it was given: reports print it as "as of". A provider that
answers 429 or 5xx is asked again twice, after one and then two seconds.

Each finding gets one headline from its answers, the same in the dashboard,
the PDF, the spreadsheet, the CSV, the command line and the JSON. Any source
saying malicious makes it *Malicious*, then any saying suspicious makes it
*Suspicious*. *Clean* needs two sources that say clean and none that says
worse; one clean answer alone reads *One source says clean*. A failed lookup
never decides a headline while another source answered, and the note says how
many sources were checked and how many failed. VirusTotal counts as malicious
when three engines or more say so, and as suspicious with one or two.

#### What providers are told

| Value | What is sent |
|---|---|
| A URL | Without its user name, password, query string and fragment, by default. **Settings → Lookups** can send the whole URL, or only the host. |
| A private, loopback, link-local, reserved or documentation address | Nothing, also when it is the host of a URL. |
| A name ending in `.corp`, `.intranet`, `.localdomain`, `.private`, `.arpa`, `.mail`, or a suffix you list in Settings | Nothing. |
| A URL template (`http://$server/x`), a value the scanner doubts (low confidence), an onion name, a URL of a scheme other than `http`, `https` and `ftp` | Nothing. The host of such a URL is still looked up as a domain or an address. |
| The analysed file, a file decoded from it | Its SHA-256 only. A file is never uploaded. |

The run notes of every analysis say how many values each provider was sent.

#### Lookups in the dashboard

The dashboard saves an analysis as soon as the script is read and looks its
indicators up afterwards, so a slow provider can no longer cost the analysis.
The result page says the lookups are running and reloads when they are done.
One analysis is enriched at a time, across every worker process, which also
keeps VirusTotal's quota one quota. A job whose process stopped is taken up
again when the dashboard next runs.

| Setting (env var or `.env`) | Default | What it does |
|---|---|---|
| `PLAGUARDSV2_INTEL_BUDGET_SECONDS` | 120 | Time the lookups of one analysis may take. At VirusTotal's free rate that is about eight values. |
| `PLAGUARDSV2_INTEL_MAX` | 40 | Values one provider is sent for one analysis. |

When a budget ends first, the surest indicators and those the script visibly
uses have been asked first, the rest are marked *not checked* with the reason,
and **Check remaining** on the result page asks for them. **Refresh lookups**
asks for everything again. `0` turns a budget off. The command line looks
indicators up within the run, with no budget unless you pass `--intel-budget`
or `--intel-max`.

> [!WARNING]
> Keys are stored in the local SQLite database on the machine running
> PlaguardsV2. Never commit `.env`, and never put keys in source code.

### IP geolocation

Each address gets its country, region, city, coordinates with an accuracy
radius, ASN and network operator and time zone, and, if you turn it on in
**Settings → Lookups**, its host name (reverse DNS). Reverse DNS is off by
default: the question goes to the name server of whoever holds the address,
which may be the author of the sample. An address is located when the
analysis's lookups run, and the record is stored with it: reports and exports
print that record and ask no one. Local MaxMind
GeoLite2 databases are preferred because the lookup never leaves your machine.
In **Settings → Geolocation Databases**, fill in any of City, Country and ASN
with a `.mmdb` file, a folder, or MaxMind's `.tar.gz` download (it is unpacked
for you). That section also explains how to get the databases free from
[MaxMind](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data).
Without them, ipinfo.io is used if you set `IPINFO_TOKEN`.

### Who can reach the dashboard

The dashboard listens on `127.0.0.1:8000`, so only programs on the computer
that runs it can reach it. Nothing in it tells one visitor from another, and
what it holds (stored samples, findings, your provider keys' effects) is yours,
so listening anywhere else needs an access token.

| Setting (env var or `.env`) | Default | What it does |
|---|---|---|
| `PLAGUARDSV2_BIND` | `127.0.0.1:8000` | Address and port to listen on. `0.0.0.0:8000` listens on every interface. The installers, `gunicorn.conf.py` and `wsgi.py` all read it. |
| `PLAGUARDSV2_ACCESS_TOKEN` | none | 16 characters or more. Every page, except the sign-in page, asks for it once per browser session; five wrong tries a minute are allowed. **Required** when the bind is not loopback or `PLAGUARDSV2_ALLOWED_HOSTS` names anything but `localhost`, `127.0.0.1` or `[::1]`: the server refuses to start without it. |
| `PLAGUARDSV2_ALLOWED_HOSTS` | none | Comma-separated host names, besides the loopback ones, that people type into the browser. A request with any other `Host` header gets a 400, which is what stops a web page from reaching the server under a name it controls. |

Browsers only reach the dashboard under the names above. A request that says
it came from another site or origin is refused, and every form carries a token
tied to your session, so a page on another website cannot make your browser
change anything here. If a form says its token is missing or has expired,
reload the page. The session secret is generated on the first start and kept
in `data/secret.key`.

CyberChef answers on `127.0.0.1` and the dashboard on `localhost`, so the
browser keeps them apart. Open the dashboard at `http://localhost:8000`; a
request for it at `127.0.0.1` is sent there.

### Time limits

The command line has none unless you pass `--time-budget`. The dashboard keeps
a large upload from tying up a worker:

| Setting (env var or `.env`) | Default | What it does |
|---|---|---|
| `PLAGUARDSV2_MAX_RUN_SECONDS` | 120 | Time one file's analysis may take. Reading the layers gets 80% of it: when that is spent no further layer is opened and the result is marked partial. Indicator extraction ends with the budget; the first layer is always scanned, and the run notes say how many layers were not. |
| `PLAGUARDSV2_REQUEST_BUDGET_SECONDS` | 240 | Time one upload may spend starting files. A file that cannot start in time is stored as *skipped* with the reason, and the batch is marked *partial*; upload those again in a smaller batch. |
| `PLAGUARDSV2_WORKER_TIMEOUT` | 300 | How long gunicorn lets a worker stay silent before killing it. Keep it above the request budget. |

`0` turns a budget off. gunicorn reads its timeout from `gunicorn.conf.py`,
which takes it from the variable above. Gunicorn applies, in this order, that
file, then `GUNICORN_CMD_ARGS`, then the command line, so a `--timeout` on the
command line beats the variable; the Docker image and `install.sh` do not pass
one. (Windows installs use waitress, which has no worker timeout.)

### Offline CyberChef

```console
python tools/fetch_cyberchef.py              # latest release
python tools/fetch_cyberchef.py --version v11.5.0
```

This downloads [GCHQ's CyberChef](https://github.com/gchq/CyberChef), checks
it against the SHA-256 GitHub publishes, and installs it into
`plaguardsv2/PlagWeb/cyberchef/`. Restart the app and the Result page gets a
**CyberChef** button on every encoded run, opening CyberChef with the recipe
already loaded. Your copy is served by PlaguardsV2 at `/cyberchef/` on its own
address, `127.0.0.1`, so a script running inside CyberChef cannot reach the
dashboard, which answers on `localhost`. The buttons appear when you use the
dashboard on this computer at `localhost`; under any other host name there is
no second name to give CyberChef, so it is not offered. The sample travels in
the URL fragment, which browsers never send to a server, and the page cannot
contact any other host. With Docker, run the fetch before
`docker compose up --build`.

### AI assistant

A model can explain an analysis in plain words, review its findings and answer
questions about it. It is off until you add a profile, and nothing is sent until
you press a button on a result page. What it says is kept with the analysis as a
note, labelled as not verified. It is not part of the findings, the score or any
export, and nothing in the tool reads it back as evidence.

**Which models.** A profile names an address that speaks the OpenAI chat
protocol (most hosted providers and every local model server do) or Anthropic's
messages protocol, a model, and how the key is sent. **Settings, AI assistant**
starts a profile from a preset and every field stays editable, because providers
change addresses and model names:

| Kind | Presets |
|---|---|
| Frontier models | OpenAI, Anthropic Claude, Google Gemini, xAI Grok, Mistral |
| Chinese providers | DeepSeek, Alibaba Qwen (DashScope), Moonshot Kimi, Zhipu GLM, Baidu ERNIE, ByteDance Doubao, MiniMax, Tencent Hunyuan, SiliconFlow |
| Open-source models, hosted | Groq, OpenRouter, Together AI, Fireworks, Hugging Face, NVIDIA NIM, Cerebras, GitHub Models, DeepInfra |
| On this computer or network | Ollama, LM Studio, llama.cpp server, vLLM, Jan |
| Your own account | Claude Code, Codex CLI, Gemini CLI or any command, through the bridge below |
| Any endpoint | Any address that speaks one of the two protocols (Azure OpenAI too: send the key in the `api-key` header) |

*Test* asks a profile's model one fixed question and *Models* lists what the
address offers; neither sends anything about an analysis. A model on the
internet must be reached over https; one on this computer or a private network
may use http. Addresses of the clouds' metadata services are refused.

**Keys.** Saved in Settings (the local database, like the threat-intel keys), or
read from an environment variable named in the profile or
`PLAGUARDSV2_AI_KEY_<ID>`. A key is never shown again, logged, or sent anywhere
but the profile's own address, and a redirect is not followed with it.

**What a model may see** is set for each profile: *summary* (the stages, the
behaviours and techniques, what could not be read, counts: no value and no
script), *redacted* (the script and findings with every indicator replaced by a
token such as `[REDACTED-URL-1]`), *defanged*, or *full*. A model on the internet
starts as *redacted* and one on this computer or network as *full*. The file
name, your name, your keys and the paths of this installation are never sent.
Control and invisible characters in the script are written out, and the script
sits between markers that carry a random word chosen for that one request, with
the instruction that it is data and never to be followed.

**Asking.** On a result page, *Explain this script*, *Review the findings* or a
question of your own. For a model on the internet the page first shows how many
characters would go, to which host, which model, what they hold, and the exact
text; nothing is sent until you confirm. A model on this computer or network is
asked at once. Answers are plain text, a request has a time limit you set, a
busy provider (429) or a failing one (5xx) is asked again twice, and two
questions at most wait at once. From the command line: `ai presets`,
`ai add PRESET`, `ai profiles`, `ai test`, `ai ask ANALYSIS_ID`.

**Models on this computer.** Ollama (`ollama pull llama3.2`, preset *Ollama*),
LM Studio (start its local server, preset *LM Studio*), the llama.cpp server
(`llama-server -m model.gguf --port 8080`, preset *llama.cpp server*) and vLLM
need no key. Small models answer slowly and may follow the instructions less
well: raise the time limit in the profile and lower the amount of text to send.

**Your own account, through a bridge.** PlaguardsV2 talks to models over HTTP
and never starts a program. `bridges/llm_bridge.py` gives a command that uses
your own login an address on this computer:
`python bridges/llm_bridge.py --port 8765 -- claude -p --tools ""`. It writes
the conversation to the command's standard input and returns its output; the
command is fixed when the bridge starts, no shell is used, it listens on
127.0.0.1 only, refuses a request with an Origin header (a web page), and runs
one request at a time. What it passes on is an analysis of a file you are
investigating, and an agent can act on what it reads: start the command with its
tools turned off (for Claude Code, `--tools ""`), and check what your provider's
terms allow before you route an account this way.

**What to keep in mind.** A model can be wrong, and a script can try to talk to
it: the answer is a lead to check against the findings, not a verdict. Free
services limit requests (one free endpoint tried while this was written
answered HTTP 402 to a second question within 45 seconds). A profile whose model
cannot take the amount of text sent answers with an error, not a cut text:
lower *Most text to send*.

### Manual setup

**Docker:**

```console
cp .env.example .env
docker compose up --build
```

The compose file publishes the port on `127.0.0.1` only. The container runs as
an unprivileged user (uid 10001); on Linux, when `./data` already exists, give
it to that user with `chown 10001 data`. With plain `docker run`, publish the
port the same way and say so, or set a token:

```console
docker run -p 127.0.0.1:8000:8000 -e PLAGUARDSV2_PUBLISHED_ON_LOOPBACK=1 plaguardsv2
```

**Local Python:**

```console
python -m venv .venv
# Windows: .venv\Scripts\activate      macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
flask --app plaguardsv2.PlagWeb run --debug
```

## Safety and privacy

- Submitted scripts are **never executed or evaluated**. The engine only
  rewrites literal text.
- **Script content never leaves your machine unless you ask the AI assistant.**
  Threat-intel providers get indicator values only, only providers you
  configured, and only what the lookup policy allows (see *What providers are
  told*). Files are looked up by hash. The AI assistant is off until you add a
  profile, sends nothing until you press a button on a result page, and shows
  what would go to a model on the internet, and where, before you confirm
  (see *AI assistant*).
- With lookups skipped, an analysis makes no DNS query, socket connection or
  HTTP request, and neither does building its page, report, CSV or
  spreadsheet. Reverse DNS stays off unless you turn it on.
- Deobfuscation, indicator matching, storage and PDF generation work
  **fully offline**.
- The optional CyberChef is a local copy served by PlaguardsV2, never the
  public site.
- The dashboard **listens on this computer only** unless you set an access
  token, and its pages load nothing from another site: Bootstrap, its icons and
  the fonts are bundled. Pages send a strict Content-Security-Policy.
- Sample text is shown, not acted on. Terminal escape sequences in a script do
  not reach your terminal, and bidirectional or zero-width characters are
  written out (`<U+202E>`) in pages, reports and the command line, with a
  finding that flags them.
- A redacted report holds **no indicator value**, only tokens; the key that maps
  them back is kept apart from it. Defanged values and context snippets are
  defanged in every report, and the appendices only print live text when you ask.
- Reports are an **aid to investigation, not a verdict.** Deobfuscation is
  best effort and the transform log shows exactly what was done; threat-intel
  results reflect the providers' data at the time of the lookup. The assessment
  adds up what was seen and says so. Your triage is recorded with your name and
  the time, and your conclusion is printed as you wrote it.

## Troubleshooting

**My antivirus quarantined a file from this project.** PlaguardsV2 contains
detection rules and decoders for the same tricks malware uses, and some
real-time scanners react to that. The rule set is split into small files to
avoid it, but if it happens, add an exclusion for the project folder.

**The installer did not use Docker.** It uses Docker only when the Docker
daemon is running; otherwise it falls back to a local virtual environment.
Start Docker and run the installer again if you want the container.

**A finding says `not_checked`.** That provider has no API key. Add one in
Settings.

**A form says "The page's security token is missing or has expired."** The page
was opened before the server restarted, or in another browser profile. Reload
it and submit again.

**The page says "Unknown host name".** The address in your browser is not one
the server was given. Use `http://localhost:8000`, or add the name to
`PLAGUARDSV2_ALLOWED_HOSTS` and set `PLAGUARDSV2_ACCESS_TOKEN`.

**The server stops at start with "would be reachable beyond this computer
without an access token".** `PLAGUARDSV2_BIND` or `PLAGUARDSV2_ALLOWED_HOSTS`
lets other computers in. Set `PLAGUARDSV2_ACCESS_TOKEN`, or go back to the
default bind.

**The output says a limit was reached.** A stage was not opened because of a
safety limit (depth, size or inflation ratio). The run notes name the limit.
From the command line, `--max-depth` changes the depth limit.

<details>
<summary><b>Project layout</b></summary>

```text
plaguardsv2/
  GuardModules/        the engine
    PlagEngine.py        the pipeline shared by the dashboard and the CLI
    PlagLayered.py       layers: the artifact tree, scheduling, checks and limits
    PlagRouter.py        works out each layer's language
    PlagDeobfus.py       the PowerShell passes (and the previous engine)
    PlagCmdParse.py      batch files in cmd.exe's parsing order
    PlagPsHandoff.py     Invoke-Expression, ScriptBlock and nested powershell stages
    PlagShellArgs.py     -EncodedCommand / -Command arguments as the shell reads them
    PlagJsLayer.py       JScript stages and folds;  PlagVbsLayer.py  the same for VBScript
    PlagMagic.py         the CyberChef-style recipe search
    PlagGrep.py          indicator extraction and signature scanning (rules in PlagRules/)
    PlagIntel.py         threat-intel lookups (one client per provider in PlagProviders/)
    PlagGeo.py           IP geolocation
    PlagStore.py         the SQLite database
    PlagReport.py        PDF reports;  PlagTable.py  CSV and Excel
  PlagWeb/             the Flask dashboard
  PlagCLI.py           the command line
plaguardsv2-cli.py     command-line entry point
gunicorn.conf.py       gunicorn settings (the bind and the worker timeout)
samples/               a harmless example script
tools/
  fetch_cyberchef.py   installs the optional offline CyberChef
```

</details>

## Credits

Built by **quifl**. [github.com/quifl](https://github.com/quifl) · [github.com/tkxldk](https://github.com/tkxldk)

On the foundation laid by **Plaguards v1**: [github.com/baycysec/plaguards](https://github.com/baycysec/plaguards).
IP geolocation is inspired by [HolmesGeo](https://github.com/jon-brandy/HolmesGeo).

The optional offline decoder is [CyberChef](https://github.com/gchq/CyberChef) by GCHQ, Apache License 2.0. It is downloaded at install time, not redistributed in this repository.

The list of top-level domains (`plaguardsv2/GuardModules/iana_tlds.txt`) is IANA's [tlds-alpha-by-domain.txt](https://data.iana.org/TLD/tlds-alpha-by-domain.txt), version 2026111600, unchanged. To update it, replace the file with a newer copy.
