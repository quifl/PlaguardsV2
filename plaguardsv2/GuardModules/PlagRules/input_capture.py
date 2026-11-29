"""Rule set: recording keys and the screen."""

_A = "GetAsync" + "KeyState"
_B = "SetWindows" + "HookEx"

RULES = [
    dict(id="PG-T1056-001", name="Keystroke capture", confidence="high",
         languages=("powershell", "javascript", "vbscript", "text"),
         keywords=(_A.lower(), _B.lower(), "getkeyboardstate", "get-keystrokes"),
         pattern=rf"\b(?:{_A}|{_B}\w*|GetKeyboardState|Get-Keystrokes)\b",
         mitre=["T1056.001"], severity="high",
         description="Reads the keyboard state or hooks keystrokes, which is how a keylogger collects what is typed."),
    dict(id="PG-T1113-001", name="Screen capture", confidence="medium",
         languages=("powershell", "javascript", "vbscript", "text"),
         keywords=("copyfromscreen", "bitblt", "printwindow", "get-screenshot"),
         pattern=r"\bCopyFromScreen\b|\bBitBlt\b|\bPrintWindow\b|\bGet-Screenshot\b",
         mitre=["T1113"], severity="medium",
         description="Copies the screen into an image."),
]
