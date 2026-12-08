import re
from collections import Counter, defaultdict
from datetime import datetime

RE_SSHD = re.compile(
    r'^(?P<date>\w{3}\s+\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+sshd\(pam_unix\)\[(?P<pid>\d+)\]:\s+(?P<message>.*)$'
)
RE_RHOST = re.compile(r'rhost=(?P<rhost>\S+)')
RE_USER  = re.compile(r'user=(?P<user>\S+)')

attempts = defaultdict(dict)     # pid -> {date, time, rhost, user, unknown}
for line in open('Linux_2k.log'):
    m = RE_SSHD.match(line)
    if not m:
        continue
    pid  = m['pid']
    message  = m['message']
    rec  = attempts[pid]
    rec['date'], rec['time'] = m['date'], m['time']
    if 'check pass; user unknown' in message:
        rec['unknown_user'] = True
    rm = RE_RHOST.search(message)
    if rm:
        rec['rhost'] = rm['rhost']
    um = RE_USER.search(message)
    if um:
        rec['user'] = um['user']

for pid, rec in attempts.items():
    print(pid, rec)