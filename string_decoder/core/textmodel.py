"""Character language model of decoded strings (standard library only).

A smoothed character bigram model is trained, when the module is imported,
on :data:`CORPUS`: a few kilobytes of the kinds of text that encrypted
strings in programs decode to - English messages (:data:`PROSE`), Windows
API, DLL, path, registry, URL, HTTP and command-line strings.  The text was
written for this module, apart from the public-domain lines named at
:data:`PROSE` and the program, module and API names themselves; no external
word list or frequency table is used.  Letters are case-folded
(a separate model of upper/lower-case transitions handles case), every digit
is one symbol, common punctuation characters are symbols of their own and
any other printable ASCII character shares one symbol.

:func:`known_word_share` adds word knowledge: the share of the letters of a
text that belong to words of :data:`VOCABULARY` (the words of the corpus and
of :data:`COMMON_WORDS`), with ``CamelCase`` identifiers split into their
words.  Near misses of wrong keys (``SePebusPribilese``) have good character
transitions but no known words.

:func:`language_score` rates how typical the character transitions of a
text are, from 0 (as surprising as random printable characters) to 1 (as
typical as the training text).  Unlike letter-frequency statistics it cannot
be fooled by text made of the most common letters in random order - the
"letter salad" that wrong repeating XOR keys produce.

:data:`BYTE_LOGPROB` and :data:`PAIR_LOGPROB` give the same model per byte
value and per byte pair (index ``first << 8 | second``, case included) as
natural logarithms; they drive the repeating-key XOR solver.
"""

from __future__ import annotations

import math
import re
from typing import List, Optional, Sequence, Tuple

__all__ = (
    "PROSE",
    "CORPUS",
    "SYMBOL_COUNT",
    "BYTE_LOGPROB",
    "PAIR_LOGPROB",
    "symbol_of",
    "transition_logprob",
    "mean_logprob",
    "language_score",
    "pair_total",
    "COMMON_WORDS",
    "VOCABULARY",
    "words_of",
    "word_letters",
    "known_word_share",
)

#: English sentences of the kind encrypted strings decode to (errors, prompts, notes), written for this
#: corpus, plus two traditional pangrams and the opening of Charles Dickens's "A Tale of Two Cities" (1859,
#: public domain).  :mod:`.scoring` derives its English letter and letter-pair statistics from this text.
PROSE = r"""
The file could not be found at the given path. You do not have permission to open this folder.
One of the parameters is not valid. The operation finished without any errors.
Failed to connect to the server. Please check your network connection and try again later.
Something went wrong while handling your request. The settings file could not be read.
Unable to open the configuration file for reading. Invalid user name or password.
The service did not answer the start request in time and was stopped.
Could not allocate memory for the buffer. The file is locked because another process is still using
it. Save the changes to the document before closing it? Insert the disk, then press a key to go on.
Downloading update, please wait. Installation finished. Restart required.
Your files have been encrypted. To restore them, follow the instructions in the text file on your desktop.
Connection timed out. Host not found. The server answered with an error: 404 Not Found.
Debugger detected, exiting. Running inside a virtual machine. Sandbox environment found.
The quick brown fox jumps over the lazy dog while the five boxing wizards jump quickly.
Choose the folder for the program files and click Next to continue the setup.
This program needs a newer version of Windows. Check for updates automatically every day.
Enter the license key that came with the product. The trial period has expired.
Settings were saved. Loading modules and initializing the engine. Session closed by the peer.
It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of
foolishness, it was the epoch of belief, it was the epoch of incredulity, it was the season of light.
"""

#: Training text: :data:`PROSE` and the other typical plaintexts of encrypted strings (case is kept for the
#: case model).  Module, API, registry and file names are the identifiers programs use; the paths, URLs,
#: commands and protocol lines are made-up examples.
CORPUS = PROSE + r"""
kernel32.dll ntdll.dll user32.dll advapi32.dll ws2_32.dll wininet.dll winhttp.dll shell32.dll ole32.dll
oleaut32.dll crypt32.dll msvcrt.dll urlmon.dll iphlpapi.dll psapi.dll shlwapi.dll gdi32.dll rpcrt4.dll
secur32.dll netapi32.dll dnsapi.dll bcrypt.dll userenv.dll version.dll dbghelp.dll mscoree.dll amsi.dll
VirtualAlloc VirtualAllocEx VirtualProtect VirtualFree WriteProcessMemory ReadProcessMemory OpenProcess
CreateRemoteThread CreateProcessA CreateProcessW CreateFileA CreateFileW ReadFile WriteFile CloseHandle
GetProcAddress LoadLibraryA LoadLibraryW GetModuleHandleA GetModuleFileNameW GetTempPathW GetSystemDirectoryA
RegOpenKeyExA RegSetValueExW RegQueryValueExA RegCloseKey RegCreateKeyExW RegDeleteValueA RegEnumKeyExW
InternetOpenA InternetConnectW InternetReadFile HttpOpenRequestA HttpSendRequestW InternetCloseHandle
WinHttpOpen WinHttpConnect WinHttpSendRequest WinHttpReceiveResponse URLDownloadToFileW ShellExecuteExW
NtQueryInformationProcess NtUnmapViewOfSection RtlDecompressBuffer LdrLoadDll ZwAllocateVirtualMemory
IsDebuggerPresent CheckRemoteDebuggerPresent OutputDebugStringA GetTickCount QueryPerformanceCounter
CreateToolhelp32Snapshot Process32First Process32Next Module32First Thread32Next OpenThread ResumeThread
SuspendThread SetThreadContext GetThreadContext WaitForSingleObject Sleep ExitProcess TerminateProcess
CryptAcquireContextA CryptCreateHash CryptHashData CryptDeriveKey CryptDecrypt CryptEncrypt BCryptOpenAlgorithmProvider
WSAStartup socket connect send recv closesocket gethostbyname inet_addr getaddrinfo htons select
FindFirstFileW FindNextFileW DeleteFileW MoveFileExW CopyFileA SetFileAttributesW GetFileSize
AdjustTokenPrivileges LookupPrivilegeValueA OpenProcessToken SeDebugPrivilege SeShutdownPrivilege
CreateMutexA OpenMutexW CreateEventW SetEvent CreateServiceW StartServiceA OpenSCManagerW ControlService
GetComputerNameW GetUserNameA GetVersionExW GetNativeSystemInfo GlobalMemoryStatusEx GetDiskFreeSpaceExW
SOFTWARE\Microsoft\Windows\CurrentVersion\Run
Software\Microsoft\Windows\CurrentVersion\RunOnce
Software\Microsoft\Windows NT\CurrentVersion\Winlogon
SYSTEM\CurrentControlSet\Services\Tcpip\Parameters
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender
HKEY_CURRENT_USER\Software\Classes\mscfile\shell\open\command
C:\Windows\System32\cmd.exe C:\Windows\SysWOW64\rundll32.exe C:\Windows\explorer.exe
C:\Program Files\Common Files\System\update.exe C:\ProgramData\Microsoft\svchost.exe
C:\ProgramData\Shared\Documents\config.dat %USERPROFILE%\AppData\Local\Temp\install.log
%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\loader.lnk %TEMP%\payload.tmp
%SystemRoot%\system32\drivers\etc\hosts \\.\PhysicalDrive0 \\.\pipe\msagent_12 Global\MutexName
cmd.exe /c del /f /q %s cmd.exe /c ping 127.0.0.1 -n 3 > nul & del "%s"
powershell.exe -nop -w hidden -enc schtasks /create /tn Updater /tr "%s" /sc onlogon /f
vssadmin.exe delete shadows /all /quiet bcdedit /set {default} recoveryenabled no
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Updater /t REG_SZ /d "%s" /f
net user administrator /active:yes whoami /all ipconfig /all systeminfo tasklist /v netstat -ano
http://www.example.com/index.html https://update.example.org/api/v2/check?id=%s&os=%d
http://185.12.34.56/gate.php https://cdn.example.net/files/setup.exe http://10.0.0.1:8080/upload
https://login.example.com/oauth2/token ftp://files.example.com/pub/readme.txt
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36
Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)
User-Agent: %s Content-Type: application/x-www-form-urlencoded Content-Length: %d
Accept: text/html,application/xhtml+xml Accept-Language: en-US,en;q=0.9 Connection: keep-alive
Cookie: session=%s; path=/ Host: %s Cache-Control: no-cache Authorization: Bearer %s
POST /submit.php HTTP/1.1 GET /config.bin HTTP/1.0 200 OK 302 Found 500 Internal Server Error
{"id":"%s","os":"%s","user":"%s","version":"%d.%d"} <html><body>%s</body></html>
<?xml version="1.0" encoding="utf-8"?> <config><server>%s</server><port>%d</port></config>
SELECT * FROM users WHERE name = '%s' AND password = '%s'; INSERT INTO logs VALUES (%d, '%s')
Error: %s (code %d) Warning: %s at line %d [%02d:%02d:%02d] %s - %s %08X %p %llu %ws %ls %I64d
username password hostname domain workgroup computer machine address port proxy server client
encrypt decrypt encode decode compress decompress download upload install uninstall execute inject
keylogger screenshot clipboard browser history credentials wallet bitcoin token cookies passwords
inject.dll loader.exe payload.bin config.ini settings.json report.txt backup.zip readme.html
Global\{3F2504E0-4F89-11D3-9A0C-0305E82C3301} Local\SessionMutex
Microsoft Corporation Windows Update Service Host Process for Windows Services Security Center
Google Chrome Mozilla Firefox Microsoft Edge Internet Explorer Outlook Thunderbird Telegram Discord
Login Data Web Data Local State Cookies History Bookmarks Profiles Default Network
about after all also and any are back because been but can come could day even file first for from give
good have how information into its just know like look make more most network new not now one only other
our over people process program see service some system take than that the their them then there these
think this time two use want was way well when which who will with work would year your
"""

#: More frequent English and programming words for :data:`VOCABULARY`.
COMMON_WORDS = """
about above accept access account action active adapter add added address admin after again agent all allow
already also always amount analysis and another answer any api app append application apply archive are area
argument array ask attach attribute audio auth author auto available back backup bad base basic batch because
been before begin being below best between binary bind bit block blue body boot bot both bottom box break
browser buffer bug build bus button but buy by byte cache call can cancel cannot capture card case cert
certificate change channel char character chat check child choose class clean clear click client clipboard
close cloud code color column command comment common company compare complete computer config configuration
confirm connect connection console contact container content context continue control copy core correct could
count country crash create created credential crypt current cursor custom data database date day debug
decrypt default define delete desktop detect device dialog did different directory disable disk display dll
document does domain done down download drive driver drop dump each edit editor else email empty enable
encode encrypt end engine enter entry environment error event every exception exec execute exists exit expand
expected export extension extract fail failed false fast feature fetch field file filter find finish first
flag folder font for force form format found frame free from full function game general get given global go
good graphics group guest handle handler has hash have header help here hidden hide high history home hook
host how http https icon image import index info information init initialize inject input insert install
instance integer interface internal internet invalid item job join just keep kernel key keyboard kill know
language last later launch layer left length level library license line link list listen load loader local
locale location lock log login logon long lookup machine main make manager map mark mask match max media
memory menu message method micro might min mode model module monitor more mount mouse move much must mutex
name native need net network new next no node none not note notify now null number object of off offset
office ok on once one online only open operation option or order other out output over owner package page
panel parameter parent parse part pass password paste patch path pause payload peer pending people performance
permission pick pipe pixel platform play player please plugin point policy pool port post power present press
preview print priority private privilege proc procedure process product profile program project protect
protocol provider proxy public query queue quit random range raw read ready receive record recover recovery
reference refresh register registry release remote remove rename render replace reply report request require
reset resource response restart restore result resume return right root route row rule run running runtime
safe same sample save scan screen script search second section secure security select send sequence serial
server service session set setting settings setup share shell short should show shutdown sign signal simple
since site size skip sleep small snapshot socket software some sort source space spec special stack start
startup state status step stop storage store stream string struct style submit success support suspend switch
sync system tab table target task temp template terminal test text than that the their them then there these
they thing this thread through time timeout timer title token tool top total trace track transfer tree trial
true try type under undo unicode uninstall unit unknown unlock until update upload url usage use user using
utility valid value variable version video view virtual visible volume wait want warning was watch web what
when where which while who will win window windows with without word work worker would write wrong year yes
you your zip
"""

_LETTERS = "abcdefghijklmnopqrstuvwxyz"
_PUNCTUATION = "./\\:_-%,()=;&?@'\"[]{}#!+*<>$"
_SPACE = len(_LETTERS)
_DIGIT = _SPACE + 1
_FIRST_PUNCTUATION = _DIGIT + 1
_OTHER = _FIRST_PUNCTUATION + len(_PUNCTUATION)
_START = _OTHER + 1
#: Symbols of the model: 26 letters, space, digit, the punctuation characters, other printable ASCII, start.
SYMBOL_COUNT = _START + 1
# smoothing: weight of the unigram distribution in every transition distribution, and the pseudo-count of every symbol
_BACKOFF = 3.0
_UNIGRAM_PRIOR = 0.5
# bytes that are not printable text, per byte (NUL, tab/CR/LF, other control and 8-bit bytes)
_LOG_NUL = math.log(1e-3)
_LOG_WHITESPACE = math.log(2e-3)
_LOG_UNPRINTABLE = math.log(2e-6)


def _symbol(code: int) -> Optional[int]:
    if 0x61 <= code <= 0x7A:
        return code - 0x61
    if 0x41 <= code <= 0x5A:
        return code - 0x41
    if 0x30 <= code <= 0x39:
        return _DIGIT
    if code in (0x20, 0x09, 0x0A, 0x0D):
        return _SPACE
    if 0x21 <= code <= 0x7E:
        index = _PUNCTUATION.find(chr(code))
        return _FIRST_PUNCTUATION + index if index >= 0 else _OTHER
    return None


_SYMBOLS = tuple(_symbol(code) for code in range(128))


def symbol_of(char: str) -> Optional[int]:
    """Model symbol of an ASCII character (None for other characters and control characters)."""
    code = ord(char)
    return _SYMBOLS[code] if code < 128 else None


def _case_class(code: int) -> int:
    """0 lower-case letter, 1 upper-case letter, 2 anything else."""
    if 0x61 <= code <= 0x7A:
        return 0
    if 0x41 <= code <= 0x5A:
        return 1
    return 2


def _train() -> Tuple[Tuple[float, ...], Tuple[float, ...], Tuple[float, ...]]:
    """``(unigram log-probabilities, transition log-probabilities, case log-probabilities)`` from :data:`CORPUS`."""
    counts = [0.0] * (SYMBOL_COUNT * SYMBOL_COUNT)
    totals = [0.0] * SYMBOL_COUNT
    singles = [_UNIGRAM_PRIOR] * SYMBOL_COUNT
    singles[_START] = 0.0
    # case transitions: previous case class -> is the next letter upper-case
    case_counts = [[1.0, 1.0] for _ in range(3)]
    for line in CORPUS.split("\n"):
        line = line.strip()
        if not line:
            continue
        previous = _START
        previous_case = 2
        for char in line:
            symbol = _SYMBOLS[ord(char)]
            if symbol is None:  # pragma: no cover - the corpus is printable ASCII
                continue
            counts[previous * SYMBOL_COUNT + symbol] += 1
            totals[previous] += 1
            singles[symbol] += 1
            case = _case_class(ord(char))
            if case != 2:
                case_counts[previous_case][case] += 1
            previous, previous_case = symbol, case
    total = sum(singles)
    unigram = tuple(math.log(value / total) if value else -math.inf for value in singles)
    transitions = []
    for first in range(SYMBOL_COUNT):
        for second in range(SYMBOL_COUNT):
            if second == _START:
                transitions.append(-math.inf)
                continue
            probability = (counts[first * SYMBOL_COUNT + second] + _BACKOFF * singles[second] / total) / (
                totals[first] + _BACKOFF)
            transitions.append(math.log(probability))
    case_logs = tuple(math.log(row[index] / (row[0] + row[1])) for row in case_counts for index in (0, 1))
    return unigram, tuple(transitions), case_logs


_UNIGRAM, _TRANSITIONS, _CASE = _train()


def transition_logprob(first: int, second: int) -> float:
    """Natural log of P(``second`` | ``first``) for model symbols (``first`` may be the start symbol)."""
    return _TRANSITIONS[first * SYMBOL_COUNT + second]


def _transitions_of(text: str) -> Tuple[float, int]:
    """Sum of the transition log-probabilities over the runs of ASCII text in ``text``, and their number."""
    total = 0.0
    count = 0
    previous = _START
    for char in text:
        code = ord(char)
        symbol = _SYMBOLS[code] if code < 128 else None
        if symbol is None:
            previous = _START
            continue
        total += _TRANSITIONS[previous * SYMBOL_COUNT + symbol]
        count += 1
        previous = symbol
    return total, count


def mean_logprob(text: str) -> Optional[float]:
    """Mean transition log-probability of the ASCII characters of ``text`` (None without any)."""
    total, count = _transitions_of(text)
    return total / count if count else None


def _reference() -> Tuple[float, float]:
    """``(mean log-probability of the corpus, of uniformly random printable ASCII)``."""
    lines = [line.strip() for line in CORPUS.split("\n") if line.strip()]
    total = 0.0
    count = 0
    for line in lines:
        value, number = _transitions_of(line)
        total += value
        count += number
    printable = [_SYMBOLS[code] for code in range(0x20, 0x7F)]
    weights = [1.0 / len(printable)] * len(printable)
    random_mean = sum(
        first_weight * second_weight * _TRANSITIONS[first * SYMBOL_COUNT + second]
        for first, first_weight in zip(printable, weights)
        for second, second_weight in zip(printable, weights)
    )
    return total / count, random_mean


_CORPUS_MEAN, _RANDOM_MEAN = _reference()


def language_score(text: str) -> float:
    """How typical the character transitions of ``text`` are: 0 like random printable ASCII, 1 like the corpus.

    Only ASCII characters are rated (a run of other characters starts a new
    run); text without any ASCII character scores 0.  The value is clamped
    to 0..1.
    """
    if not isinstance(text, str):
        return 0.0
    mean = mean_logprob(text)
    if mean is None:
        return 0.0
    return min(1.0, max(0.0, (mean - _RANDOM_MEAN) / (_CORPUS_MEAN - _RANDOM_MEAN)))


# words: a capital followed by lower-case letters, lower-case letters, or capitals not followed by lower case
# ("HTTPServer" -> "HTTP", "Server")
_WORD_PIECES = re.compile(r"[A-Z][a-z]+|[a-z]+|[A-Z]+(?![a-z])")
_LETTER_RUNS = re.compile(r"[A-Za-z]+")
# words shorter than this say little (short letter runs are words by chance)
_MIN_WORD = 3
_MAX_SEGMENTED = 40


def words_of(text: str) -> List[str]:
    """The words of ``text``, lower-cased: runs of ASCII letters with ``CamelCase`` split.

    ``GetProcAddress`` gives ``get``, ``proc``, ``address``; ``HTTPServer``
    gives ``http``, ``server``.
    """
    if not isinstance(text, str):
        return []
    return [piece.lower() for run in _LETTER_RUNS.findall(text) for piece in _WORD_PIECES.findall(run)]


def _vocabulary() -> frozenset:
    words = set(COMMON_WORDS.split())
    words.update(word for word in words_of(CORPUS) if len(word) >= _MIN_WORD)
    return frozenset(words)


#: Known words: :data:`COMMON_WORDS` and the words of :data:`CORPUS` (lower case, three letters or more).
VOCABULARY = _vocabulary()


def _segments(word: str) -> bool:
    """True when ``word`` is a concatenation of known words of three letters or more (``getprocaddress``)."""
    if len(word) > _MAX_SEGMENTED:
        return False
    reachable = [True] + [False] * len(word)
    for end in range(_MIN_WORD, len(word) + 1):
        reachable[end] = any(reachable[start] and word[start:end] in VOCABULARY
                             for start in range(0, end - _MIN_WORD + 1))
    return reachable[-1]


def word_letters(text: str) -> Tuple[int, int]:
    """``(letters in known words, letters in words)`` over the words of three letters or more of ``text``.

    A word is known when it is in :data:`VOCABULARY` or is a concatenation of
    such words (lower-case identifiers like ``createremotethread``).
    """
    letters = known = 0
    for word in words_of(text):
        if len(word) < _MIN_WORD:
            continue
        letters += len(word)
        if word in VOCABULARY or _segments(word):
            known += len(word)
    return known, letters


def known_word_share(text: str) -> float:
    """Share of the letters in words of three letters or more of ``text`` that belong to known words.

    See :func:`word_letters`; 0.0 when there are no such words.
    """
    known, letters = word_letters(text)
    return known / letters if letters else 0.0


def _byte_logprob() -> Tuple[float, ...]:
    values = []
    for code in range(256):
        symbol = _SYMBOLS[code] if code < 128 else None
        if code == 0:
            values.append(_LOG_NUL)
        elif code in (0x09, 0x0A, 0x0D):
            values.append(_LOG_WHITESPACE)
        elif symbol is None:
            values.append(_LOG_UNPRINTABLE)
        else:
            value = _UNIGRAM[symbol]
            case = _case_class(code)
            if case != 2:
                # the share of upper-case letters after a non-letter
                value += _CASE[2 * 2 + case]
            values.append(value)
    return tuple(values)


#: Log-probability of every byte value as a character of text (case included).
BYTE_LOGPROB = _byte_logprob()


def _pair_logprob() -> Tuple[float, ...]:
    values = []
    for first in range(256):
        first_symbol = _SYMBOLS[first] if first < 128 and first not in (0x09, 0x0A, 0x0D) else None
        first_case = _case_class(first)
        for second in range(256):
            second_symbol = _SYMBOLS[second] if second < 128 and second not in (0x09, 0x0A, 0x0D) else None
            if first_symbol is None or second_symbol is None:
                # after a byte that is not text the next byte starts afresh; a byte that is not text costs alone
                values.append(BYTE_LOGPROB[second])
                continue
            value = _TRANSITIONS[first_symbol * SYMBOL_COUNT + second_symbol]
            second_case = _case_class(second)
            if second_case != 2:
                value += _CASE[first_case * 2 + second_case]
            values.append(value)
    return tuple(values)


#: Log-probability of byte ``second`` following byte ``first`` in text, at index ``first << 8 | second``.
PAIR_LOGPROB = _pair_logprob()


def pair_total(first: Sequence[int], second: Sequence[int]) -> float:
    """Sum of :data:`PAIR_LOGPROB` over the byte pairs ``zip(first, second)``."""
    table = PAIR_LOGPROB
    return sum(table[(a << 8) | b] for a, b in zip(first, second))
