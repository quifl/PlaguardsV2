# Changelog

What changed in PlaguardsV2, newest first. Dates are when the change reached
this repository.

## Unreleased: Review round 4

### Engine: a value is reported only when PowerShell would produce it

These apply to the layered engine (the default). `--legacy-pipeline` is kept
for comparison and still has the defects below. Every value in this section
was measured on Windows PowerShell 5.1, and the engine is now held to 12,400
generated expressions and statement lists that real PowerShell answered: it
agrees on 10,453, declines 1,947, and is wrong on none.

- **Compound writes are followed.** `$s = 'http:'; $s += '//t49.e'; $s = $s +
  'xample.invalid/p'` used to resolve to `http:xample.invalid/p` and report the
  domain `xample.invalid`. `+=`, `-=`, `*=`, `++` and `--` now change the value
  the way PowerShell does, and any other write (a loop variable, an element or
  member assignment, `[ref]`, `-OutVariable`, a method that changes a
  collection, code a stage runs) makes the engine forget the variable instead
  of keeping a stale value.
- **A value replaces a name only where the name is read.** `foreach ($i in
  1..3)` became `foreach ('0' in 1..3)`, a parameter became `function
  Get-It('http://a.example.invalid')`, a JScript accumulator became `"" +=
  "ab"`, and a VBScript assignment target became a string. Propagation in
  PowerShell, JScript and VBScript now needs one static assignment at the top
  level, before the read, with the name never a parameter, loop variable,
  catch variable or function name; a new gate rejects any step that would put
  a value where a name is bound.
- **The evaluator answers for the whole expression or not at all.** It used to
  return the value of a prefix: `-join $v` gave the first element, `'abc' -eq
  'abc'` gave `abc`. It now follows PowerShell's operator order and operand
  types: `65 + 2 -bxor 7` is 68, `'{0}' -f 1 + 2` is `12`, `1 -shl 3 + 1` is
  16, `5 + '3'` is 8, a comparison is a boolean, a comma list is an array, a
  pipeline takes the whole list, `[int[]]` and `[char[]]` convert each element,
  and `"$($a)${b}"` is read as PowerShell reads it. What PowerShell refuses
  (`1 + 2 + 'a'`) stays as written.
- **A character stays a character.** `[char]118 -eq 118` is True and `'v' -eq
  118` is False; `5 + [char]49` is 54 and `5 + '1'` is 6. A `[char]` cast or an
  indexed literal is written as a string only inside string concatenation or
  behind `[string]`; a variable holding one is shown as `$c = [char]'m'`.
  `+` no longer reaches past an index, a comma, `-f`, `*` or a cast
  (`'a' + 'bcd'[1]` is `ac`, `[int]'1' + '2'` is 3), and `[string]` is dropped
  only in front of a string literal.
- **The pieces of a built value are not indicators.** `http://cdn.examp`,
  `le.invalid` and `http://t4` were reported and looked up when a script kept
  the halves of a URL in variables, grew a string with `+=`, joined an array,
  spelled a URL with carets, or joined a literal to something unknown. They
  are now left out, listed under `suppressed_fragments` (with `unresolved`
  when the rest of the value is not known), and never sent to a provider. A
  host that ends in a known top-level domain survives an unresolved join
  (`'http://c2.example.com' + $path`), and a variable that is never read keeps
  its value.
- **A signed script is no longer a wall of findings.** Each line of an
  Authenticode signature block was a "Base64 blob": a 14 KB stock script gave
  219 findings. The block is recognised in PowerShell, JScript, VBScript and
  WSF files, left out of the blob and indicator scans and of the recipe
  search, and reported once with the signer, issuer, serial number, validity
  and time stamp the certificate states. Nothing is verified, and the finding
  says so. On 50 stock Windows scripts: 6,321 signature-line findings became 0.
- **Small PowerShell function files are read as PowerShell.** Five of fifty
  stock scripts were routed as JScript because `function Name(` is all they
  contain.
- **One time budget covers the whole run.** It used to stop deobfuscation
  only; extraction then scanned every layer however long it took. Reading the
  layers now gets 80% of the budget and indicator extraction ends with it; the
  first layer is always scanned, and the run notes say how many were not.
- **The resolved-variables table and the readable script agree**: both come
  from the same evaluator.

### Engine: loops, functions, tables and conditions

A decoder written as a loop, a function or a table used to leave its variable
unknown. A bounded reader of PowerShell control flow (200,000 steps, 100,000
loop rounds, 32 calls deep, two seconds for a layer) now runs `foreach`, `for`,
`while`, `do` with `while` or `until`, `if` with `elseif` and `else`, `break`,
`continue`, `switch`, `try` with `catch` and `finally`, and functions with
positional parameters and `return`, over the evaluator's own operations. It
never runs the script. What it cannot follow is given up whole and forgotten,
as before: a condition or collection it cannot read, `throw`, `exit`, a label,
a write into an array or table, a scope modifier, code that is not shown, an
alias or the function drive that may rebind a command name.

- **The value is written where the script reads it.** After `foreach ($c in
  $e) { $s += [char]($c - 1) }`, `Invoke-WebRequest $s` reads
  `Invoke-WebRequest 'http://...'`, and `iex $s` opens the decoded code as a
  stage. Only a value a loop, a function or a table built is written in, only
  where a name is read (never where it is written or bound), and the record
  says which pass did it (`ps.interpret`, confidence 0.9).
- **Several possible values are kept, up to eight.** When a condition the
  script does not decide picks one of several assignments (`if ($env:MODE) {
  $p = '/a' } else { $p = '/b' }`, a `try` and its `catch`, a `switch` over one
  of several values), the variable holds a set, and a value that only the set
  gives is reported with the mark **conditional**: on the page, in the
  reports, in the canonical JSON, and as a note in STIX and MISP. One path that
  leaves the variable unknown makes it unknown. A value the script also writes
  out, or resolves to, is not conditional.
- **Arrays and tables are shared objects.** Changing one in place now forgets
  every name that reaches it, and a script that changes an object through a
  parameter or a loop variable believes no array or table.
- **The library the evaluator knows grew.** Hashtable values (`$h.a`,
  `$h['b']`; a key wins over a member of the same name, as on Windows
  PowerShell 5.1), `[string]::Format`, `[string]::new` for a character and a
  count, `[string]::IsNullOrEmpty`, one array as the argument list of `Format`
  and `Concat`, and `[Text.Encoding]::UTF8.GetBytes` and its siblings.
- **More handoffs.** A script block that runs elsewhere (`Start-Job`,
  `Start-ThreadJob`, and `Invoke-Command` with a computer, a session or
  `-AsJob`) is a stage of its own with a scope of its own. The command line
  given to WMI process creation (`Invoke-WmiMethod`, `Invoke-CimMethod`,
  `[wmiclass]'Win32_Process'.Create`), to `Start-Process cmd -ArgumentList` and
  to `WScript.Shell` `.Run` and `.Exec` in JScript and VBScript is read as a
  batch stage when it starts with `cmd /c`, and as a script when it starts with
  `mshta vbscript:` or `mshta javascript:`. `forfiles /c "command"` is a batch
  stage. A string that only mentions `cmd /c` is handed to nothing.
- **Held to real PowerShell.** The engine is now held to 16,760 generated
  expressions, statement lists, loop, function and table programs and
  condition programs that Windows PowerShell 5.1 answered: wrong on none.
  Where PowerShell disagreed with a first guess the engine was changed, not the
  test (`switch ($true) { 1 {...} }` does not match 1; a key wins over `Count`).

### Engine: JScript and VBScript loops, functions and arrays, containers, encoded and packed scripts

The same bounded reader now covers the other two Windows scripting languages. It never runs the script: values come
from pure operations of its own, under the same budget (200,000 steps, 100,000 loop rounds, 32 calls deep, two seconds
for a layer), and what it cannot follow is given up whole and forgotten.

- **JScript.** `for`, `while`, `do`, `if`, `switch`, `try`, functions and closures, `charCodeAt`, `String.fromCharCode`
  (also with `apply`), `Array.join`, `reverse`, `map`, `slice`, `concat`, `push`, `shift`, `replace` with a regular
  expression, `parseInt` with a radix, and a string array read through an accessor (also one rotated by a loop of
  `push(shift())`). Where the script reads a variable that one of these built, the value is written there
  (`js.interpret`, confidence 0.9); the variable is listed among the resolved values even when nothing reads it. A
  method it does not model (`sort`, `splice`), `delete`, a computed method name it cannot read, or a script that
  changes what a built-in does (`String.prototype.charAt = ...`) makes the arrays and values concerned unknown.
- **VBScript.** `For`, `For Each`, `Do` and `While` loops, `If` and `Select Case`, functions and subs with by-reference
  parameters (a parameter written in parentheses is by value), arrays (copied on assignment), and the library:
  `Chr`, `ChrW`, `Asc`, `AscW`, `Mid`, `Left`, `Right`, `InStr`, `Replace`, `Split`, `Join`, `UCase`, `LCase`, `Trim`,
  `StrReverse`, `String`, `Space`, `CInt`, `CLng`, `CByte`, `CDbl`, `Int`, `Fix`, `Abs`, `Round`, `Hex`, `Oct`, `UBound`
  and the operators with their precedence (`-2 ^ 2` is 4, `^` reads left to right). A name that is never declared is
  created where it is first used: in a procedure it is the global when one exists at that moment and a local of the
  call when none does, which is what cscript does. What depends on the machine (the decimal separator, `True` as
  text, a `Chr` above 127, `Hex` of a small negative number) is left unknown, and a statement the real interpreter
  would stop on (`Mid` at position 0, a `Type mismatch`, an `Overflow`) ends what the reader believes.
- **Containers.** The scripts in an HTA, a web page, a WSF job, an SCT scriptlet or an XSL style sheet are layers: each
  `<script>` and `<msxsl:script>` block, each inline handler and each `javascript:` or `vbscript:` URL, in the
  language it names (JScript when it names none). A script with a `src` is noted, never fetched.
- **Encoded and packed scripts.** A script the Windows Script Encoder wrote (`.vbe`, `.jse`,
  `language="VBScript.Encode"`) is decoded into a layer; there is no key, and the tables are the format's. The
  `eval(function(p,a,c,k,e,d){...}('payload',base,count,'words'.split('|'),0,{}))` packer is unpacked without running
  its function; a function that is not the stock one is left alone.
- **More file types.** `.psm1 .psd1 .vbe .jse .hta .wsf .sct` are accepted next to `.ps1 .txt .vbs .js .bat .cmd .log`.
- **Pieces are not indicators.** The elements of a list that a layer joins (`a.join('')`, `Join(a, "")`), the text a
  `replace` or `Replace` works on, and the elements of a string array that a longer value of the layer contains are
  ingredients: they are never reported as hosts or looked up.
- **Held to real cscript.** The interpreters are held to 5,400 generated JScript and 6,900 generated VBScript programs
  that `cscript.exe` answered: wrong on none. Where cscript disagreed with a first guess the reader was changed (a
  number compared with a string, `For Each` leaving its variable Empty, `Split` of an empty string).
- **Text folds that gave another value.** Run over every program cscript answered, the pipeline's own folds disagreed
  with it on 77 of 1,761 literals, and now agree on all: `unescape` of `%u` escapes next to `%XX` was half decoded,
  `unescape('%C3%A9')` was read as UTF-8, `decodeURI` was read as `unescape`, `Trim`, `LTrim` and `RTrim` took a tab off
  an end (only spaces go), `Chr` above 127 became a character of Unicode (it is one of the machine's code page),
  `Replace` with an empty search string and `Split` with an empty delimiter followed Python, and `Mid` at position 0
  (an error) was folded. A call that raises in the real interpreter is left as written.
- **Fixed on the way.** The JScript reader forgot the names an undecided branch could write only at the top level of a
  script, not inside a function, and kept the value from before it; an array method it does not model (`sort`,
  `splice`), `delete` and a computed method name (`a['push'](x)`) left the old array standing.

### Detection: more rules, behaviours that follow the data, files a script carries

- **42 rules, each with an id, a confidence and the languages it applies to.** The 23 rules that were there keep their
  patterns and gained an id (`PG-T1059-001`) and a confidence. Nineteen are new: process injection, credential dumping
  (the known tools, and a copy of the SAM, SYSTEM or NTDS hive), recovery inhibition (shadow copies, backup catalogs,
  `bcdedit` recovery flags), event log clearing, firewall changes, local account creation, WMI event subscriptions and
  process creation, UAC bypass, host, network and user discovery, virtual machine and debugger checks, keystroke and
  screen capture, content fetched from and sent to public services, and remote commands over WinRM. A rule is not
  applied to a layer written in a language it does not list (a layer read as plain text is read by every rule). Each
  finding carries its rule's confidence, the ATT&CK table names every technique with its tactic, and the rule-pack
  version in the Method box changes when a rule does.
- **Behaviours follow the data.** The assessment said "downloads and runs" whenever a download rule and an execution
  rule both matched somewhere in the script. It now needs a value that is fetched from the network and reaches code
  that runs it: in the same statement (`iex (New-Object Net.WebClient).DownloadString(...)`), through a variable
  (`$c = irm $u; iex $c`), or as a file that is downloaded and then started. A script that has both ends but no link
  between them is listed as two things, a download and dynamic code. Each layer is read by its own text in
  PowerShell, JScript, VBScript and batch, within fixed bounds, and the flows are stored with the analysis. The new
  rules add behaviours of their own (process injection, credential access, recovery inhibition, log clearing,
  account creation, privilege escalation, input and screen capture, remote execution, sandbox evasion, discovery).
- **A file a script carries is a layer of bytes.** An executable, archive or document written as Base64, hex or a
  list of byte values (also compressed first) is a layer of its own in place of the blob. The layer is described and
  never run: its kind, size, SHA-256, SHA-1 and MD5; for a Windows executable the machine, compile time stamp,
  subsystem, whether it is a .NET assembly, its sections and any bytes after them; for an archive its entries and how
  many are encrypted; for a PDF, RTF or Office file the markers of active content. The ASCII and UTF-16 text it holds
  is scanned for URLs, hosts and the other indicators, which belong to that layer; rule matches are not reported from
  it, because a program's own strings name the very API calls the rules look for. The file is one *Embedded file*
  finding beside its payload hash, the layers table says what the file is, and the assessment lists it as a carried
  file. It does not say a carried file runs: that stays with the stages that are text.

### Speed

- **Rules are looked for faster.** A rule can name words that every text it matches holds, and its pattern is run only
  when the text holds one of them (a plain search of lower-cased text is a few milliseconds a megabyte; a
  case-insensitive pattern with alternatives is a hundred). The 19 new rules would have added a second to a 1 MB scan;
  with the words, a scan of all 42 rules costs what the 23 did before. A test builds a text for every way each pattern
  can match and checks that it holds one of the rule's words, so a rule cannot go quiet through a word that was missed.
- **The PowerShell interpreter pass no longer reads every variable for every statement.** It looked through the whole
  table of known values at each statement (quadratic in the size of the script) to find the few it had set: a 1 MB
  script spent 7 s there and spends under 1 s. Output is unchanged.
- **Measured against the base checkout, layered, CPU time:** 5 MB synthetic script 19.1 s to 20.1 s (+5%), 1 MB corpus
  scripts 4.6 s to 5.1 s (+11%), 1 MB synthetic script 5.0 s to 5.9 s (+18%); the legacy pipeline 2.9 s to 2.4 s.

### AI assistant

- **A model explains an analysis in words, and nothing is sent until you ask.** Settings, AI assistant: a profile names an
  address that speaks the OpenAI chat protocol (hosted providers, local model servers) or Anthropic's, a model, how the
  key is sent and how much of an analysis the model may see. 34 presets: frontier models (OpenAI, Anthropic Claude, Google
  Gemini, xAI, Mistral), Chinese providers (DeepSeek, Alibaba Qwen, Moonshot Kimi, Zhipu GLM, Baidu ERNIE, ByteDance Doubao,
  MiniMax, Tencent Hunyuan, SiliconFlow), hosted open-source models (Groq, OpenRouter, Together, Fireworks, Hugging Face,
  NVIDIA NIM, Cerebras, GitHub Models, DeepInfra), servers on your own machine (Ollama, LM Studio, llama.cpp, vLLM, Jan),
  your own account through a bridge, and any other address. Every field stays editable.
- **What it may see is a setting.** *summary* (stages, behaviours, techniques, what could not be read: no value and no
  script), *redacted* (the script and findings with every indicator replaced by a token), *defanged*, or *full*. An address on
  the internet starts as *redacted*, one on this computer or network as *full*. The file name, the analyst's name, keys and
  paths are never sent; control and invisible characters are written out; the script sits between markers that carry a random
  word chosen for that request, with the instruction that it is data and never to be followed.
- **Confirm before anything leaves.** For a model on the internet the result page shows how many characters would be sent,
  to which host and model, what they hold and the exact text; the server refuses the request unless it was confirmed. A model
  on this computer or network is asked at once.
- **The answer is a note.** Kept with the analysis (who answered, where the question went, how much was sent, how long it
  took), shown as plain text and labelled as not verified, deleted with the analysis, and never part of the findings, the
  score or any export.
- **The request is careful.** A key is sent in the header the profile names and nowhere else; a redirect is not followed with it;
  an answer is read up to 4 MB; a busy provider (429) or a failing one (5xx) is asked again twice after the pause it asks
  for (at most 15 s); a model that wants `max_completion_tokens` or takes no temperature is asked again once without them;
  every failure is told in words (key refused, no credit, no such model, limited, slow, not reachable, not the OpenAI
  format) and never with the key. Addresses of the clouds' metadata services are refused, and http is allowed only on this
  computer or a private network.
- **Your own account.** `bridges/llm_bridge.py` gives a command that uses your own login (Claude Code, Codex CLI, Gemini CLI,
  any command that reads a prompt on standard input) an OpenAI-compatible address on this computer: the command is fixed when
  the bridge starts, the conversation goes to its standard input and never to its command line, it listens on 127.0.0.1 only,
  refuses a request from a web page, and runs one request at a time. The package itself still never starts a program.
- **Command line.** `ai presets`, `ai add PRESET`, `ai profiles`, `ai test`, `ai ask ANALYSIS_ID`, `ai remove`.
- **Tried on.** A model that is an HTTP server on the test machine and fails on request (139 tests: the two protocols, 402,
  429, 5xx, redirects, oversized and malformed answers, timeouts, keys never in a message, the profile rules, what each level
  of sharing holds, notes, the dashboard routes with their CSRF check, the command line, the bridge), a real browser at
  desktop and phone size (profile form, Test, ask, the confirmation for a model on the internet, removing a note, no console
  message), and one real free hosted open-weight model that needs no key (Pollinations), which answered the connection test
  and three questions about a made-up script with its indicators redacted, from the command line and through the dashboard.
  A local model server was not run here.

### Engine: stages kept behind a key the script holds

- **A stage encrypted with a key the script carries is opened.** AES (128, 192, 256 bit), TripleDES and DES in CBC and
  ECB mode with PKCS7, zero or no padding, RC4 and a repeating XOR. The key is read where the script writes it (a
  string, Base64 or hex text, a list of byte values, a range, the MD5, SHA-1 or SHA-256 of a password string, a number
  beside `-bxor`); the data is Base64 (also wrapped), hex or a list of bytes; the IV is the front of the data, zeros, the
  key or a value the script holds. A key is tried on the first bytes of a run and finished only if they come out as text
  or a file, and what comes out must read as what a script carries: padding that is whole and exact, text that is nearly
  all printable with no control characters (UTF-8, or UTF-16 as PowerShell writes it), or a whole file, and long enough
  that chance cannot make it. Compressed text is inflated once.
- **The IV is not guessed.** Every block after the first decrypts the same whatever the IV is, so a key shows itself
  there, and the IV is then the one that makes the first block read as text. A control character in a plaintext, which
  a wrong IV leaves, rejects it. If two values the script holds both fit, nothing is opened, and the data is not read as
  if its first block were the IV. Eight-byte blocks (DES, TripleDES) leave a chance that an IV the
  script does not show gives eight printable bytes: it happened once in the 99 such texts of the PowerShell check that
  carry their IV in front of the data. The rest of that text was right, and the layer says which IV it used.
- **Where it looks.** A stream cipher is a loop of steps for every key, so RC4 and XOR are tried only in a script that
  shows one (an XOR, the name RC4 or ARCFOUR, the 256 of an RC4 table, a caret in JScript), and RC4 only on bytes as
  evenly spread as encrypted ones. Numbers a script XORs with, lists and ranges of numbers come before strings in the
  list of keys, so a script with hundreds of strings does not lose them. Over 350 stock scripts (11 MB) the whole
  search takes about 5 seconds of CPU.
- **What it reports.** The stage is a layer reached by a *decrypt* edge, with the algorithm and where the key came from;
  the key and IV are one *Embedded key* finding in the layer that holds them (ATT&CK T1027.013); the canonical JSON
  carries them under `facts`; and the assessment says "Decrypts a further stage with a key the script itself holds".
  Nothing is run, written or sent.
- **SecureString, certutil blocks, a script's own Base64 alphabet.** A `ConvertFrom-SecureString -Key` blob next to its
  key is opened to the string it protects (the form protected without a key belongs to one user and machine, and is
  left as written). A `-----BEGIN ...-----` block that holds text or a file is decoded as `certutil -decode` does; a real
  certificate or key holds neither and is left alone. Base64 written with a string of 64 different characters of the
  script's own is translated and decoded.
- **Held to real PowerShell.** 1,500 ciphertexts and SecureString blobs made by Windows PowerShell 5.1 with random keys
  and IVs: the cipher functions and the SecureString format agree on every one, and the whole pass, finding the key and
  IV in a script text that holds them as a script does, agrees on 1,499 (the one is the eight-byte case above).
- **Limits.** A key the script does not hold stays unknown: one it fetches, reads from a file or derives with a key
  function (PBKDF2). A file that a batch script builds line by line with `echo` is not rebuilt.

### Indicators: a shape is not enough

Measured on 50 scripts that ship with Windows: 65 "domains", 42 of them
property accesses, became 7, all real hosts; 78 values that would have been
sent to providers became 18.

- **A property access is not a domain.** `$file.Name`, `$uri.Host`,
  `[System.IO.Stream]`, `this.name = name` and `Operation.Validation.Info` were
  reported as domains and sent to providers. A dotted name is now a domain
  only when nothing next to it says property, method, type, namespace or file
  path, and in JScript and VBScript only inside a string or a comment.
- **Every delegated top-level domain is known.** The scanner knew about 120
  endings and dropped the rest, so `.cyou`, `.su`, `.eu`, `.to`, `.pro` and
  `.click` hosts were missed. The IANA list is bundled. A name with an ending
  outside the short list needs evidence (a URL or email host, a quoted value
  on its own, a network command on the line), and an ending that is also a
  file extension, such as `.zip`, needs more.
- **Version numbers and OIDs are not addresses.** `Version=4.0.0.0` and
  `1.3.6.1.5.5.7.3.2` no longer produce IP findings.
- **Registry keys.** The PowerShell drive form (`HKCU:\...`) and
  `Registry::HKEY_...` are read, a quoted key keeps its spaces, and the value
  name is captured. Every key used to be labelled T1547.001 at medium
  severity; a key now maps by what it is (Run, Image File Execution Options,
  Winlogon, service, COM class, Defender and AMSI settings) and a key of no
  known class is T1112 when written and nothing when read.
- **`HTTP/1.1` is not a User-Agent, and a 16-digit number is not a hash.** A
  partial hash needs letters, digits and a hash word on its line or in the
  comment above it.
- **New findings.** URLs with `ws`, `wss`, `tcp`, `udp`, `sftp`, `ftps`,
  `smb`, `ldap`, `ssh` and `file` schemes; addresses written as integers, hex
  or octal (`http://3325256709/`); the endpoint of a socket call
  (`TCPClient('203.0.113.7', 4444)`); named pipes; CVE identifiers; version 3
  onion names; and URLs on bot APIs, webhooks, paste, tunnel, file-hosting,
  link-shortening and address-lookup services, each with its role.
- **`http://$server/x` is a template, not a URL.** A URL with a part the
  script fills in at run time is listed as a *URL template* and never looked
  up.
- **A finding says how sure it is and what the value is used for.** Each one
  carries a confidence, the line, the number of occurrences, the texts that
  produced it, the steps to its layer and, where the script shows it, a role.
  Severity follows the role: a URL whose content is fetched and run is medium,
  not informational. The JSON output has the fields and the command line
  prints the role. The dashboard and the reports do not show them yet.
- **Doubtful and unfinished values are never looked up**: findings of low
  confidence, URL templates, onion names, and URLs of a scheme the providers
  do not index.
- **File hashes link to their provider pages.** MD5, SHA-1 and SHA-256
  findings had no link to VirusTotal, MalwareBazaar, OTX or Pulsedive.

Changed on purpose: a hex run with no hash word near it is no longer a
*partial hash*, and a registry key that is only read is no longer medium
severity.

### Lookups: stored first, asked about with care

- **An analysis is saved before its indicators are looked up.** Lookups ran
  inside the upload request, so some twenty uncached indicators at
  VirusTotal's free rate outlasted the worker timeout and the analysis was
  lost. The result page now opens at once and fills in the answers when they
  arrive. One analysis is enriched at a time across worker processes, which
  also keeps VirusTotal's rate limit one limit (it used to double with two
  gunicorn workers). Opening a new database from several threads or
  processes at once (the job thread and the first request, two workers) no
  longer fails on the write-ahead-log switch or on a column the other
  connection added first. A budget per analysis (120 seconds, 40 values per
  provider) marks the rest *not checked*; **Check remaining** asks for them.
  The command line keeps its lookups in the run and gains `--intel-budget` and
  `--intel-max`.
- **What a provider is told is a setting.** A URL goes out without its
  credentials, query string and fragment unless **Settings → Lookups** says
  otherwise. Private, loopback and documentation addresses and internal names
  are never sent; they used to be looked up "with a note". This holds however
  the value is spelled: a private address written as `http://0xC0.0xA8.0x01.0x01/`,
  `http://127.1/` or `::ffff:10.0.0.1`, carrier-grade NAT space (`100.64.0.0/10`)
  and an internal name followed by `#` or a backslash are all kept here. The run
  notes count the values each provider was sent.
- **Reverse DNS is off by default**, and building a report, a CSV or a
  spreadsheet asks no one: locations are found once, when the lookups run, and
  stored with the analysis. Every public address used to get a PTR query on
  each report, also when lookups had been skipped.
- **One headline per finding.** For the same answers the PDF said *Clean* and
  the spreadsheet *unknown*. All outputs now share one summary: *Clean* needs
  two sources, and the note says how many were checked and how many failed.
  One or two VirusTotal engines make a value suspicious, not malicious.
- **Lookup hygiene.** A 429 or 5xx is retried with backoff; a cached URL keeps
  the case of its path and query, so `/AbC` no longer answers for `/abc`; every
  answer keeps the time it was given and reports print it.

### Evidence

- **The input hash is the hash of the file.** Reports hashed the decoded text
  re-encoded as UTF-8, which differs from the file for every UTF-16 script and
  every file with a byte-order mark. Uploads, archive entries, files and stdin
  given to the command line are now hashed as their bytes arrive, and the
  report prints SHA-256, SHA-1, MD5, size and encoding. A paste is hashed as
  the text the form sent and labelled so; a stored analysis from before says
  its hash is of the decoded text.
- **The file's own hash and the hashes of files it carries are looked up.**
  A whole executable, archive or document written into a script as Base64
  (also wrapped over lines), hex or a list of byte values, also compressed,
  becomes a *Payload SHA-256* finding; a truncated copy or a first piece of a
  payload split over strings gets none, since its hash would match no file;
  the analysed file gets a *Sample SHA-256* finding. Providers are asked about
  the hashes only.

### Reports

- **A redacted report holds no indicator value.** Redaction printed values
  black-on-black, which is still text: it could be selected, copied and
  extracted, and the same values stayed in clear in the context snippets, the
  notes and both appendices. Each value is now replaced by a token such as
  `[REDACTED-URL-1]` before the text is laid out, wherever and however it is
  spelled (as written, defanged, in capitals, without its scheme, across the cut
  of a wrapped line), and a value inside a longer one gets the longer one's token.
  The network block and the reverse name of an address are left out of a
  redacted copy, and so is the partial word at each end of a context snippet.
  The key that maps tokens back is its own download, and a file beside the PDF
  from the command line. A combined report uses one set of tokens for all its files.
- **Reports are defanged everywhere.** Context snippets and appendices carried
  live URLs. They are defanged now; *Exact text in appendices* (and
  `--exact-text`) prints them as written and says so, and never undoes a redaction.
- **A report takes seconds, not minutes.** A 200 KB script took 93 seconds to
  render and 500 KB outlived the worker timeout, on a plain GET. Laying an
  appendix out as one block cost time that grows with the square of its length:
  it is now blocks of 40 rows, 1,500 rows at most, and says what it left out.
  Only the 150 most severe findings get a detail table, the rest are rows of
  roll-up tables, the resolved-variables table prints 200 rows, and a combined
  report holds 30 analyses. A 200 KB script now takes 3 seconds, a 5 MB script 3,
  and a report with a thousand findings 22. A finished PDF is kept, per analysis
  and set of options, and served again until the analysis, the triage, the
  options or the tool change; one analysis renders once at a time. The report
  is also one self-contained HTML file (5 MB: 0.2 seconds).
- **An assessment, and it says it is an aid.** A new page keeps the evidence,
  the observations, the assessment (a score out of 100 that is the sum of the
  factors listed under it) and the recommendations apart, and ends with your
  conclusion. It is on the dashboard, in the command line summary and in the
  JSON, and your triage changes it: a false positive counts for nothing and a
  confirmed threat adds a factor of its own.
- **ATT&CK techniques have names and tactics.** T1657, T1021.002, T1543.003 and
  T1027.010 printed bare. A table lists each technique under the tactic it
  serves with its evidence, and the spreadsheet has the same sheet. A mutex no
  longer claims technique T1027.
- **A "Method and limits" box** prints the tool and rule-pack versions, the
  pipeline, how long the run took, how the lookups were set up and when they
  last answered, the limits the run reached and the SHA-256 of the canonical JSON.
  A report made with the legacy pipeline says that it is frozen and what is known
  to be wrong with it.
- **Exports.** The canonical JSON, a STIX 2.1 bundle, a MISP event, a list of
  indicators (raw or defanged), every layer as a text file in a zip, an HTML
  report, and a workbook with Summary, Intel, ATT&CK and Transforms sheets next
  to Findings and Layers. The same analysis gives the same bytes; a false
  positive, a partial value and a rule's name are never exported as indicators.
  `--export-dir` writes them from the command line. The text of every layer is
  now stored with the analysis.
- **Triage you can stand behind.** A note on every finding and a conclusion for
  the analysis (there was nowhere to type one), who recorded a verdict and when
  (the analyst named in Settings, never what a request claims), a verdict for
  every finding of one type at once, and the notes printed in reports and tables.
  The stored value `unknown` reads **Undetermined** everywhere: it is also what
  a provider says when it has no data.
- **History is searched** by file name, indicator or hash, a defanged value
  pasted from a report included, and says what each row matched. A combined
  report relates its files with a table of the values they share.
- **A long script no longer makes the result page huge.** The page printed a
  5 MB script twice. It prints the first 60,000 characters of each and loads the
  rest on request, gives each layer a tab, compares the original and the
  deobfuscated script side by side, and keeps the survey of encoded runs instead
  of finding it again on every view.
- **A paste or upload that raises is stored.** It returned an error page and
  kept nothing; it is saved as a failed analysis with the reason and the text.

Changed on purpose: the black-on-black style of a redacted copy is gone, the
"Unknown" verdict is "Undetermined", and a pasted script that contains a `\r\n`
is no longer shown with `\x0d` at the end of each line.

### Security

- **The dashboard listens on this computer only, unless you say otherwise.**
  The installers, `gunicorn.conf.py` and the Docker image bound it to every
  network interface and it asked nobody for anything, so anyone on the network
  could read the stored samples, clear the history, change the keys and spend
  API quota. It now listens on `127.0.0.1:8000`, and `docker-compose.yml`
  publishes the port on `127.0.0.1` only. To serve it further, set
  `PLAGUARDSV2_BIND` and `PLAGUARDSV2_ACCESS_TOKEN` (16 characters or more):
  the server refuses to start beyond this computer without a token, every page
  then asks for it, and five wrong tries a minute are allowed. A plain
  `docker run` needs `-p 127.0.0.1:8000:8000 -e PLAGUARDSV2_PUBLISHED_ON_LOOPBACK=1`,
  or a token.
- **Another website can no longer drive the dashboard through your browser.**
  A cross-origin `POST /settings` used to clear the history. Every request that
  changes something now carries a token tied to the session, a request that
  says it came from another site or origin is refused, and a `Host` header the
  server was not given is refused (DNS rebinding). `GET /example` is a POST.
  If a form says its token is missing or has expired, reload the page.
- **CyberChef runs on its own origin.** It needs `unsafe-eval`, and on the
  dashboard's origin a script inside it could read the dashboard and post to
  its forms. It is served on `127.0.0.1` and the dashboard on `localhost`; the
  browser keeps them apart, and each redirects the other's paths. Under any
  other host name CyberChef is not offered.
- **Uploads are cut off at the limit.** The body used to be read whole before
  any check. It is now stopped at the submission limit, a file is read up to
  its own limit plus one byte, and the 413 page names the limits. A pasted
  script may be as large as the page says (5 MB); above 500 kB it used to fail
  with a bare error.
- **The GeoIP path setting opens local files only.** A UNC path made the
  service account authenticate to another host, and `C:\` walked the whole disk.
  Remote and device paths are refused; the search is two folders deep and
  capped; an archive is extracted at most 500 MB and 16 members, and only
  `.mmdb` files are kept.
- **Strict headers, and nothing is loaded from another site.** Bootstrap, its
  icons and the fonts are bundled in `static/vendor/` (with their licences and
  checksums), so the dashboard works offline. Pages send
  `default-src 'self'; frame-ancestors 'none'; form-action 'self'`, `nosniff`,
  `Referrer-Policy: same-origin` and `Cache-Control: no-store`; inline scripts
  and handlers moved into `app.js`.
- **The session secret is random.** It was a constant in the source, and
  `.env.example` shipped another. It is now generated on the first start and
  kept in `data/secret.key`; the old placeholders are ignored. The cookie is
  `SameSite=Strict`.
- **Sample text is shown, not acted on.** A script could put terminal escape
  sequences in a finding, and bidirectional or zero-width characters were
  invisible in pages and reports. They are written out (`\x1b`, `<U+202E>`) by
  the command line, the pages and the reports, and a finding flags them.
- **Smaller fixes.** A triage request for a finding that does not exist, or that
  belongs to another analysis, gets a 404; a note is limited to 2,000
  characters, and a status change keeps it. A report page ignores stray query
  arguments (`?analysis_id=2` gave a 500). The container runs as an
  unprivileged user from a pinned base image and has a health check. SQLite
  runs in WAL mode with `secure_delete`. Provider calls no longer follow
  redirects with the key header. Charts stopped using pyplot's global state.
  Opening a report no longer prints pypdf's "Annotation sizes differ".

## 2026-11-09: Review fixes

A review of the layered engine turned up seven problems. All are fixed in the
layered engine. `--legacy-pipeline` still produces the output it produced
before; it is faster, because it shares the speed-ups below.

### Fixed

- **Code held in a string is no longer damaged by the script around it.**
  When a script builds code as a string and runs it (`eval("...")`,
  `Execute "..."`, `iex '...'`, `WScript.Shell.Run`), the folds for `"a" & "b"`,
  `'x' + 'y'`, `Chr()`, `[char]`, `String.fromCharCode`, `atob` and string
  methods used to reach into that string. They broke its quotes, so the code
  was never opened as a layer and the findings carried false indicators.
  Folds now read string literals as tokens: they join and decode whole
  literals in code and leave everything inside a literal alone; the code
  inside is read when its layer is opened. A step that would change a literal
  it did not consume is rolled back and listed under `rejected` in the JSON. Escapes
  follow the language, so `"C:\\x64\\tool.exe"` keeps its backslashes instead
  of losing `\x64` and reporting a made-up path. A PowerShell string that
  holds a `$( )` with strings of its own, such as
  ``"$($lines -join "`r`n")"``, is read as one string: the cleanup of stray
  backticks used to turn its `` `r`n `` into `` `rn ``, as it did in several
  places of PowerShellGet's own module and of Pester.
- **One-line JScript droppers are recognised.** `eval('WScript.Echo("a"+"b")');`
  and `WScript['Echo']('x');` were read as plain text, so their `eval` and
  member-access handling never ran.
- **`cmd /c` inside PowerShell or plain text is read as a batch command
  line.** Variables set earlier on the line and `/v:on` delayed expansion now
  resolve the way they do in a batch file.
- **A variable that holds a here-string and is run with `iex $s` or
  `$s | iex` opens as a layer**, as `$p = '...'; iex $p` already did.
- **Pieces of a split indicator are no longer reported.** `'http://ex' +
  'ample.com'` used to report `http://ex` beside `http://example.com`, and
  each piece was looked up with your providers. When the pieces are joined in
  one expression, only the whole value is reported now; pieces kept in separate
  variables are still reported as they are written. The pieces are listed under `suppressed_fragments` in the JSON
  and in the run notes, and are never sent to a provider or a geolocation
  service. A value that also appears complete in the deobfuscated text is
  never treated as a piece.
- **Large inputs are much faster.** On a 1 MB test script the layered engine
  takes 4.7 s instead of 8.3 s, and on 5 MB 17.7 s instead of 118 s. A 1 MB
  file of about 3,000 small scripts with an encoded stage each took 49 s and
  now takes 4.6 s. A script with thousands of indicators is read in seconds, where
  8,000 split URLs used to take 21 s to extract.
- **Pathological input stays bounded.** Runs of quotes, backticks, carets,
  percent signs and parentheses, `+'a'` chains, Base64 with a blank between
  every character, 10,000 nested parentheses and a 256 KB line with no
  newline each finish within 10 s of CPU time, and so do thousands of
  different indicators, and a script that appends to a variable on every line
  (the text such a script resolves to grows with its square, so a layer now
  stops folding once it has used its share and says `eval_budget` in the JSON).

### New

- **The file name is a weak hint to the language.** `.ps1`, `.psm1`, `.psd1`,
  `.bat`, `.cmd`, `.js`, `.jse`, `.vbs`, `.vbe`, `.hta` and `.wsf` decide only
  when the content says too little to tell (a one-line `.ps1`); what the
  content shows always wins. The root layer is then flagged
  `language-from-extension`.
- **A time budget.** `--time-budget SECONDS` on the command line stops opening
  layers after that long and reports what was found. The dashboard allows one
  file 120 s and one upload 240 s (`PLAGUARDSV2_MAX_RUN_SECONDS`,
  `PLAGUARDSV2_REQUEST_BUDGET_SECONDS`; `0` turns one off). A file that cannot
  start in time is stored as skipped with the reason, and the batch is marked
  partial.
- **`PLAGUARDSV2_WORKER_TIMEOUT`** sets how long gunicorn lets a worker stay
  silent (default 300 s).

### Changed

- The worker timeout was 60 s, which could kill a worker partway through an
  upload near the 5 MB per file and 100 MB per upload caps. The Docker image and
  `install.sh` no longer pass `--timeout`, so the variable above applies.

## 2026-11-08: Layered deobfuscation

### New

- **Layers.** When a script hands code to another interpreter, that code is
  now opened as its own layer instead of being pasted back into the parent.
  This covers `-EncodedCommand`, `powershell -Command`, `Invoke-Expression`
  (including `& (Get-Command iex)`), `[ScriptBlock]::Create`, `NewScriptBlock`,
  `[scriptblock]` casts, `cmd /c`, `mshta javascript:` / `vbscript:`, JScript
  `eval` / `new Function` / `setTimeout` / `execScript`, VBScript `Execute` /
  `ExecuteGlobal` / `Eval`, and Base64 or compressed data that decodes to a
  script. The parent keeps a `<<layer N>>` marker where the stage was.
- **Each layer is read in its own language.** PowerShell rules no longer
  rewrite a batch file, and batch rules no longer touch PowerShell.
- **Every indicator says which layer it came from.** The Result page shows a
  layer badge on findings below the first layer, the PDF gets a "Layers of the
  input" section, and the Excel export gets a Layers sheet.
- **Batch files are read the way cmd.exe reads them:** carets and quotes,
  `%var%` and `!var!` expansion, `%var:~a,b%` and `%var:x=y%`, `call set`,
  `set /a` with 32-bit arithmetic, `setlocal` / `endlocal`, `goto`, and
  `FOR /F` over a literal string or `FOR /L` ranges. A `FOR /F` over a
  command's output is recorded, never run. A `cmd /c` stage sees the variables
  its parent set.
- **PowerShell:** typographic quotes and dashes are read as plain ones,
  built-in aliases and the script's own `Set-Alias` names are expanded
  (`iwr` becomes `Invoke-WebRequest`), `& 'name'` becomes `name`, and
  `-ArgumentList '-nop','-enc','...'` arrays and `/enc` switches are
  understood.
- **JScript:** `obj['name']` reads as `obj.name`, and `"abc"[1]` and
  `"a".concat("b")` fold to plain strings.
- **VBScript:** ` _` line continuations are joined, and `"a" + "b"` and
  `"a" & vbCrLf` fold to plain strings.
- **Droppers:** a JScript or VBScript file that runs `powershell -enc ...`
  through `WScript.Shell` gets the PowerShell stage decoded as its own layer.
- **Command line:** `--explain` prints the layer tree and its provenance as
  JSON, `--max-depth N` limits how deep layers are opened (default 12), and
  `--legacy-pipeline` runs the previous engine.

### Changed

- The layered engine is now the default. The previous engine is still
  available with `--legacy-pipeline` and produces exactly the output it did
  before.
- Safety limits for every run: 50 MB of input, 200 MB of decoded data in
  total, compressed data that would inflate more than 100 times its size is
  refused, layers stop at depth 12, a layer gets at most 20 rounds, and a run
  opens at most 2,000 layers. When a run hits a limit it says so in the run
  notes of the Result page and the report.
- Anything resolved from an assumption (an undefined batch variable, a stock
  Windows value, a case-insensitive match) is marked as assumed in the
  transform log.
- Uploaded files, CLI files and input piped to the CLI are decoded by their
  byte-order mark, and UTF-16 without one is recognised, so a script saved by
  PowerShell no longer reads as noise.
- Analyses saved by earlier versions still open; the database gains its new
  columns the first time it is opened.

### Fixed

- The Excel export no longer fails when a finding contains control
  characters.
- Compressed data is size-checked before it is inflated (64 MB cap), so a
  small input can no longer expand without bound.
- A script cannot plant text that imitates the engine's own markers to fake
  a layer or hide an indicator.

## 2026-10-24: CyberChef-style decoding and speed

- A recipe search modelled on CyberChef's Magic tries common encodings,
  compression, XOR and ROT on encoded runs the other passes leave, and names
  the recipe it used.
- Recipes open in a local copy of GCHQ CyberChef
  (`python tools/fetch_cyberchef.py`); samples never go to the public site.
- Faster: a 718 KB script went from 10.2 s to 0.7 s, and a single PDF report
  from 4.2 s to 2.7 s at about half the file size. Geolocation and
  threat-intel providers now run in parallel.
- `VT_REQUESTS_PER_MINUTE` raises the VirusTotal pace for premium keys. A
  provider answer that cannot be read costs one row, not the whole analysis.
- `.env` is loaded by every entry point, not only Docker.
- Settings checks GeoLite2 paths and can remove a saved key.
- The repository now holds only what you need to run PlaguardsV2.

## 2026-09-20: Timing and batches in History

- Every analysis records when it started, when it finished and how long it
  took. These appear on the Result page and in History, not in the PDF.
- A batch upload (several files, or a zip) is one History entry; expand it to
  see each file. One failing file no longer stops the rest.

## 2026-09-19: Accuracy

- Multi-stage Base64 no longer breaks from the second level onward. On a
  labelled set of 480 samples, complete recovery went from 27.5% to 100% and
  false indicators from 108 to zero.
- The PowerShell evaluator now handles hex and binary literals, `-replace` as
  a case-insensitive regex, `-f` format specifiers, modulo, `-shl` / `-shr` /
  `-bnot` and string indexing, and returns "unknown" instead of a wrong value.
- IPv6, crypto wallets, Windows and UNC paths, and scheduled task and service
  names are labelled properly in the dashboard and the report.

## 2026-09-18: Geolocation everywhere

- Settings takes GeoLite2 City, Country and ASN databases separately, each as
  a `.mmdb`, a folder or MaxMind's `.tar.gz`.
- Geolocation reaches the PDF report and Quick IOC Lookup.
- Providers without an API key are listed as "not checked" instead of being
  left out.

## 2026-08-15

- Byte-array loaders (Base64 to bytes, XOR with a key, then decompress) are
  recognised whatever their variable names, key length or operator shape.

## 2026-08-09: Geolocation and spreadsheet export

- Every indicator is checked with your threat-intel providers and every
  address located as part of the analysis.
- IP geolocation from a local MaxMind GeoLite2 database, or ipinfo.io with a
  token.
- Findings export as CSV and Excel, geolocation columns included.
- `Chr(71+1)` and `String.fromCharCode(0x6d, 108+1)` resolve.
- More VBScript (`Split`, `Join`, `Mid`, `Left`, `Right`, `UCase`, `LCase`,
  `Trim`) and JScript (`substring`, `substr`, `slice`, `charAt`, case, trim)
  string functions.
- Fixed four cases where a payload was decoded but no findings were reported.

## 2026-08-08: First release

- Static deobfuscation of PowerShell, VBScript, JScript and batch, plus
  encoded payloads in raw data and logs. Nothing submitted is executed.
- Indicator and signature extraction with MITRE ATT&CK mapping, defanging and
  analyst triage.
- Seven optional threat-intel providers with a local cache.
- PDF reports, separate or combined for a batch, with optional redaction.
- A web dashboard and a CLI sharing one engine and one database.
