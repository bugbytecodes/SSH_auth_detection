import re
import argparse
from collections import defaultdict, Counter
from datetime import datetime, timedelta

# -------------- PARSER -------------#

# define regex pattern
line_RE = re.compile(    r'^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'   # Jun 14 15:16:01
    r'\S+\s+sshd\(pam_unix\)\[\d+\]:\s+'                  
    r'(?P<msg>.*)$'     )
ipaddr_RE = re.compile(r'rhost=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})')
user_RE = re.compile(r'(?:ruser|user)=(?P<user>\S+)')
success_RE = re.compile(r'session opened for user (?P<user>\S+)')


def parse(path):
    recs = []
    with open(path, errors='replace') as f:
        for line in f:
            m = line_RE.match(line)
            if not m:
                continue
            msg = m.group('msg')
            ip_m   = ipaddr_RE.search(msg)
            user_m = user_RE.search(msg)
            rec = {
                'ts':    m.group('ts'),
                'ip':    ip_m.group('ip') if ip_m else None,
                'user':  user_m.group('user') if user_m else None,
                'event': None,
            }
            if 'authentication failure' in msg:
                rec['event'] = 'fail'
            elif 'user unknown' in msg:
                rec['event'] = 'unknown_user'
            elif 'session opened for user' in msg:
                rec['event'] = 'success'
                su = success_RE.search(msg)
                rec['user'] = su.group('user') if su else None
            else:
                continue
            recs.append(rec)
    return recs



# Detection
# 1 Brute force detection: flag IP with >=5 failed logins in 5 minutes
# 2 Compromise detection: flag IP's with >=3 failed logins followed by successful login
# 3 Enumeration detection: flag IPs attempting >=5 distinct usernames 

