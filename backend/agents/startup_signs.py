"""What a start-up file does, in words the AI panel can judge (2027-01-02).

A finding used to say only "Start-up file changed: /etc/cron.d/x". The panel cannot open files, so it had nothing to judge and a
cron job that downloads and runs a program looked the same as a backup job. HostHealthAgent now reads the new or changed file and
adds what it found: the SIGNS below (each raises the finding to high) and plain NOTES (context only).

The file's own text is never returned, only these fixed phrases, a count, or the path of the program a service starts: start-up
files can hold passwords, and a finding may be shown to a cloud model. Finding nothing does not prove a file is safe, and the
text says so. Nothing here runs or changes anything.
"""
import os
import re
import stat

MAX_BYTES = 256 * 1024
_SHELL = r'(?:\S*/)?(?:ba|z|da|k)?sh\b'
_TEMP = r'(?:/tmp|/var/tmp|/dev/shm)/[\w.]'
# what comes before a command: a cron schedule (with or without a user), or a unit's Exec line
_CRON = re.compile(r'^\s*(?:@\w+|(?:[\d*/,\-A-Za-z]+\s+){4}[\d*/,\-A-Za-z]+)\s+(?:(?!/)[\w-]+\s+(?=/|\S+\s))?')
_EXEC = re.compile(r'^\s*Exec\w*\s*=\s*[-+!@:|]*\s*')

_DOWNLOAD_RUN = re.compile(r'\b(?:curl|wget|fetch)\b[^\n]*\|\s*(?:sudo\s+)?' + _SHELL
                           + r'|' + _SHELL + r'[^\n|]*(?:<\(|\$\(|`)\s*(?:curl|wget)\b'
                           + r'|\beval\b[^\n]*\b(?:curl|wget)\b')
_DECODE_RUN = re.compile(r'\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*(?:sudo\s+)?' + _SHELL
                         + r'|\beval\b[^\n]*\bbase64\b|' + _SHELL + r'[^\n|]*(?:<\(|\$\(|`)[^\n]*\bbase64\s+(?:-d|-D|--decode)\b')
_FROM_TEMP = re.compile(r'(?:^|[;&|]\s*|(?:^|[\s/;&|])(?:(?:ba|z|da|k)?sh|python[\d.]*|perl|source|nohup|exec|sudo|setsid)\s+(?:-\w+\s+)*'
                        r'["\']?|(?:^|\s)\.\s+)' + _TEMP)
_SOCKET_SHELL = re.compile(r'/dev/(?:tcp|udp)/')

DOWNLOAD_RUN = 'downloads something and runs it at once'
DECODE_RUN = 'decodes hidden (base64) text and runs it'
FROM_TEMP = 'runs a program from a temporary folder'
NET_SHELL = 'gives a network address a command shell, or runs a known attack tool'
PRELOAD = 'loads a library into every program on the machine'


def read(path):
    """The start of a regular file as text, or None. Never waits: a link to a pipe or a device is not read."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, MAX_BYTES)
    except OSError:
        return None
    finally:
        os.close(fd)
    return None if b'\0' in data else data.decode('utf-8', 'replace')


def inspect(path, text, classify=lambda command: None):
    """(signs, notes) for one file's text. `classify` names an attack tool in a command line (ProcessMonitorAgent.classify)."""
    signs, notes = [], []

    def add(where, phrase):
        if phrase not in where:
            where.append(phrase)

    name = os.path.basename(path)
    lines = [ln.strip() for ln in text.replace('\\\n', ' ').splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith('#')]
    if name.startswith('authorized_keys'):
        notes.append(f'it now holds {len(lines)} login key{"" if len(lines) == 1 else "s"}')
        return signs, notes
    if name == 'ld.so.preload' and lines:
        signs.append(PRELOAD)
    for line in lines:
        command = _EXEC.sub('', line)
        if command == line:
            command = _CRON.sub('', line)
        elif command:
            program = command.split()[0]
            if program.startswith('/'):
                add(notes, f'it starts {program[:120]}')
        if _DOWNLOAD_RUN.search(command):
            add(signs, DOWNLOAD_RUN)
        if _DECODE_RUN.search(command):
            add(signs, DECODE_RUN)
        if _FROM_TEMP.search(command):
            add(signs, FROM_TEMP)
        if _SOCKET_SHELL.search(command) or classify(command):
            add(signs, NET_SHELL)
        if re.search(r'\bLD_PRELOAD\s*=\s*\S', line):
            add(notes, 'it sets LD_PRELOAD (loads a library into other programs)')
        if 'NOPASSWD' in line:
            add(notes, 'it lets someone use sudo without a password')
        if re.search(r'\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null', line):
            add(notes, 'it turns off the command history')
    return signs, notes[:5]


def describe(path, classify=lambda command: None):
    """(has a sign, text to add to the finding) for a new or changed start-up file."""
    text = read(path)
    if text is None:
        return False, ' Its contents could not be read as text.'
    signs, notes = inspect(path, text, classify)
    if signs:
        out = ' DANGER SIGN: it ' + '; it '.join(signs) + '.'
    else:
        out = ' No known attack pattern was found in it (that does not prove it is safe).'
    if notes:
        out += ' Also: ' + '; '.join(notes) + '.'
    return bool(signs), out
