#!/usr/bin/python3

import sys
import getopt
import getpass
import requests
import json
import time
import os
import stat
import csv
import platform
from datetime import datetime
from dateutil import tz
import urllib3
urllib3.disable_warnings()
import re
import pprint
pp = pprint.PrettyPrinter(indent=4)
CREDS_FILE = os.path.expanduser("~/.config/q_snap_size/credentials.json")
OLDEST_STEPS = [10, 25, 50, 75]
SCRIPT_VERSION = "2026-12-15"
DEBUG_FILE = 'debug.out'
POST_RETRIES = 3
API_DIRECT_PORT = 8000
REPLICATION_NAME = re.compile('[0-9]+_replication_(from|to)_')
RETRYABLE_STATUS = (429, 502, 503, 504)
SECRET_PATTERNS = [
    (re.compile(r'(Bearer\s+)[^\s\'",}]+', re.I), r'\1<redacted>'),
    (re.compile(r'(["\']?(?:bearer_token|password|token)["\']?\s*[:=]\s*["\']?)[^\s\'",}]+', re.I), r'\1<redacted>'),
    (re.compile(r'\b(?:session|access)-v\d+:[A-Za-z0-9+/=_.-]+'), '<redacted>'),
]

def usage():
    sys.stderr.write("Usage: q_snap_size.py [-hDvrGLW] [-c user[:password]] [-t token] [-f token_file] [-s size] [-u unit] [-o file] qumulo [path] ... [path]\n")
    sys.stderr.write("-h | --help : Prints Usage\n")
    sys.stderr.write("-D | --DEBUG : Generated info for debugging\n")
    sys.stderr.write("-v | --verbose : Provides more details in the report\n")
    sys.stderr.write("-r | --exclude-replication : Exclude snapshots created by replication (named *_replication_from_* or *_replication_to_*)\n")
    sys.stderr.write("-L | --include-locked : Count locked snapshots in the reclaimable figures, i.e. as if their locks were removed\n")
    sys.stderr.write("-G | --no-group-report : Skip the group and oldest-first sections (the per-snapshot list and summary are still printed)\n")
    sys.stderr.write("-c | --creds : Specify credentials format is user[:password]\n")
    sys.stderr.write("-t | --token : Specify an access token\n")
    sys.stderr.write("-f | --token-file : Specify is token file [def: .qfds_cred]\n")
    sys.stderr.write("-s | --size : Exclude snapshots under a given size from the per-snapshot list\n")
    sys.stderr.write('-u | --unit : Specify a unit of size in the report [def: bytes]\n')
    sys.stderr.write("-o | --output-file : Specify an output file for the report [def: stdout]\n")
    sys.stderr.write("-W | --web-server : Connect through the web server on port 443 instead of straight to the API server on port 8000\n")
    sys.stderr.write("qumulo : Name or IP of a Qumulo node\n")
    sys.stderr.write("path ... path : One or more path patterns to include (regex supported), space separated\n")
    exit(0)

def api_url(addr, api):
    # By default talk to the API server directly on port 8000, without the /api prefix.  The web server on
    # 443 forwards /api/... to the API server but gives up on slow requests (e.g. calculate-used-capacity)
    # after about 20 seconds; -W uses it anyway, for when port 8000 can't be reached.
    if WEB_SERVER:
        return('https://' + addr + '/api' + api)
    return('https://' + addr + ':' + str(API_DIRECT_PORT) + api)

def connect_hint():
    if WEB_SERVER:
        return("")
    return(" If port " + str(API_DIRECT_PORT) + " is blocked from this machine, use -W to connect on port 443.")

def redact(message):
    # Never let tokens or passwords reach debug.out.
    for pattern, repl in SECRET_PATTERNS:
        message = pattern.sub(repl, message)
    return(message)

def dtrunc(content, limit=4000):
    text = content.decode('utf-8', 'replace') if isinstance(content, bytes) else str(content)
    if len(text) > limit:
        return(text[:limit] + "... [truncated, " + str(len(text)) + " chars total]")
    return(text)

def dprint(message):
    if DEBUG:
        with open(DEBUG_FILE, 'a') as dfh:
            dfh.write(datetime.now().strftime('%Y-%m-%d %H:%M:%S') + " " + redact(message) + "\n")

def dresponse(prefix, res, elapsed):
    headers = {k: v for k, v in res.headers.items() if k.lower() not in ('set-cookie', 'authorization')}
    dprint(prefix + " STATUS: " + str(res.status_code) + " " + str(res.reason) + " ELAPSED: " + "%.1fs" % elapsed +
           " RESPONSE_BYTES: " + str(len(res.content)) + " HEADERS: " + str(headers))

def debug_environment():
    if not DEBUG:
        return
    dprint("=" * 30 + " q_snap_size " + SCRIPT_VERSION + " debug run " + "=" * 30)
    dprint("PYTHON: " + sys.version.replace("\n", " ") + " PLATFORM: " + platform.platform() +
           " REQUESTS: " + requests.__version__ + " SCRIPT: " + os.path.abspath(sys.argv[0]))
    dprint("OPTIONS: " + str([(o, '<redacted>' if o in ('-t', '--token') else
                               (a.split(':', 1)[0] + ':<redacted>' if o in ('-c', '--creds') and ':' in a else a))
                              for o, a in optlist]) + " ARGS: " + str([qumulo] + paths))
    dprint("SETTINGS: base_url=" + api_url(qumulo, '') + " timeout=" + str(timeout) + "s calc_timeout=" + str(calc_timeout) + "s post_retries=" +
           str(POST_RETRIES) + " group_report=" + str(GROUP_REPORT) + " unit=" + str(rep_unit or 'bytes'))

def debug_cluster_version():
    if not DEBUG:
        return
    try:
        start = time.time()
        res = requests.get(api_url(qumulo, '/v1/version'), headers=auth, verify=False, timeout=timeout)
        dresponse("CLUSTER_VERSION:", res, time.time() - start)
        dprint("CLUSTER_VERSION: " + dtrunc(res.content))
    except requests.exceptions.RequestException as e:
        dprint("CLUSTER_VERSION: request failed: " + repr(e))

def save_password(password):
    os.makedirs(os.path.dirname(CREDS_FILE), exist_ok=True)
    with open(CREDS_FILE, 'w') as f:
        json.dump({"password": password}, f)
    os.chmod(CREDS_FILE, stat.S_IRUSR | stat.S_IWUSR)  # chmod 600

def load_password():
    if not os.path.exists(CREDS_FILE):
        return None
    with open(CREDS_FILE, 'r') as f:
        creds = json.load(f)
    return creds.get("password")

def api_login(qumulo, user, password, token):
    in_creds_file = True
    headers = {'Content-Type': 'application/json'}
    if not token:
        if not user:
            user = input("User: ")
        if not password:
            password = load_password()
        if not password:
            in_creds_file = False
            password = getpass.getpass("Password: ")
        payload = {'username': user, 'password': password}
        payload = json.dumps(payload)
        try:
            autht = requests.post(api_url(qumulo, '/v1/session/login'), headers=headers, data=payload,
                                  verify=False, timeout=timeout)
        except requests.exceptions.RequestException as e:
            dprint("LOGIN: request failed: " + repr(e))
            sys.stderr.write("ERROR: could not connect to " + api_url(qumulo, '') + "." + connect_hint() + "\n")
            exit(2)
        dprint("LOGIN: user=" + user + " STATUS: " + str(autht.status_code) + " " + str(autht.reason))
        auth = json.loads(autht.content.decode('utf-8'))
        if autht.ok:
            auth_headers = {'accept': 'application/json', 'Content-type': 'application/json', 'Authorization': 'Bearer ' + auth['bearer_token']}
            if not in_creds_file:
                save_creds = input("Save password to credentials file? [y/n]: ")
                if save_creds.startswith('y') or save_creds.startswith('Y'):
                    save_password(password)
        else:
            sys.stderr.write("ERROR: " + auth['description'] + '\n')
            exit(2)
    else:
        auth_headers = {'accept': 'application/json', 'Content-type': 'application/json', 'Authorization': 'Bearer ' + token}
    dprint("AUTH: " + ("token supplied" if token else "logged in with user/password"))
    return(auth_headers)

def qumulo_get(addr, api):
    dprint("API_GET: " + api)
    good = False
    while not good:
        good = True
        start = time.time()
        try:
            res = requests.get(api_url(addr, api), headers=auth, verify=False, timeout=timeout)
        except requests.exceptions.ConnectionError as e:
            dprint("API_GET: connection error: " + repr(e))
            sys.stderr.write("Connection Error: Retrying.." + connect_hint() + "\n")
            time.sleep(5)
            good = False
            continue
        dresponse("API_GET_RESPONSE: " + api, res, time.time() - start)
        if res.content == b'':
            sys.stderr.write("NULL RESULT[GET]: retrying..\n")
            good = False
            time.sleep(5)
    if res.status_code == 200:
        results = json.loads(res.content.decode('utf-8'))
        if isinstance(results, dict):
            dprint("RESULT_KEYS: " + str(list(results.keys())) +
                   (" ENTRIES: " + str(len(results['entries'])) if 'entries' in results else "") +
                   (" PAGING: " + str(results['paging']) if 'paging' in results else ""))
        dprint("RESULTS: " + dtrunc(res.content))
        return(results)
    elif res.status_code == 404:
        return("404")
    else:
        sys.stderr.write("API ERROR: " + str(res.status_code) + "\n")
        sys.stderr.write(str(res.content) + "\n")
        exit(3)

def qumulo_post(addr, api, body, label=""):
    data = json.dumps(body)
    desc = api + (" [" + label + "]" if label else "")
    res = None
    for attempt in range(1, POST_RETRIES + 1):
        dprint("API_POST: " + desc + " ATTEMPT: " + str(attempt) + "/" + str(POST_RETRIES) + " ITEMS: " +
               str(len(body)) + " REQUEST_BYTES: " + str(len(data)) + " BODY: " + dtrunc(data, 1000))
        start = time.time()
        try:
            res = requests.post(api_url(addr, api), headers=auth, data=data,
                                verify=False, timeout=calc_timeout)
        except requests.exceptions.Timeout:
            dprint("API_POST: timeout after " + "%.1fs" % (time.time() - start))
            sys.stderr.write("\nAPI TIMEOUT: " + desc + " took longer than " + str(calc_timeout) + " seconds.\n")
            sys.stderr.write("Use -G to skip the group calculations.\n")
            exit(3)
        except requests.exceptions.ConnectionError as e:
            dprint("API_POST: connection error after " + "%.1fs: " % (time.time() - start) + repr(e))
            sys.stderr.write("\nConnection Error[POST] " + desc + ": retrying (attempt " + str(attempt) + " of " +
                             str(POST_RETRIES) + ")..\n")
            time.sleep(5 * attempt)
            continue
        dresponse("API_POST_RESPONSE:", res, time.time() - start)
        if res.status_code == 200 and res.content:
            dprint("RESULTS: " + dtrunc(res.content))
            try:
                return(json.loads(res.content.decode('utf-8')))
            except ValueError:
                break
        if res.status_code != 200 and res.status_code not in RETRYABLE_STATUS:
            break
        sys.stderr.write("\n" + ("NULL RESULT" if res.status_code == 200 else "HTTP ERROR") + "[POST] " + desc +
                         ": HTTP " + str(res.status_code) + " " + str(res.reason) + ", retrying (attempt " +
                         str(attempt) + " of " + str(POST_RETRIES) + ")..\n")
        time.sleep(5 * attempt)
    sys.stderr.write("\nAPI ERROR[POST] " + desc + " with " + str(len(body)) + " snapshot IDs: ")
    if res is None:
        sys.stderr.write("could not connect.\n")
    else:
        sys.stderr.write("HTTP " + str(res.status_code) + " " + str(res.reason) + "\n")
        sys.stderr.write((dtrunc(res.content, 1000) if res.content else "(empty response body)") + "\n")
        if res.status_code == 401:
            sys.stderr.write("The session may have expired, or the user lacks SNAPSHOT_READ.\n")
    sys.stderr.write("Re-run with -D for details, or use -G to skip the group calculations.\n")
    exit(3)

def reclaimable_bytes(ids, label=""):
    # Space freed if all of these snapshots were deleted together, including blocks shared
    # between them (which capacity-used-per-snapshot attributes to none of them).
    if not ids:
        return(0)
    key = frozenset(ids)
    if key not in reclaim_cache:
        res = qumulo_post(qumulo, '/v1/snapshots/calculate-used-capacity', sorted(ids), label)
        if not isinstance(res, dict) or 'bytes' not in res:
            sys.stderr.write("\nUnexpected response from calculate-used-capacity [" + label + "]: " + dtrunc(str(res), 1000) + "\n")
            exit(3)
        reclaim_cache[key] = int(res['bytes'])
        if sys.stderr.isatty():
            sys.stderr.write("\rCalculating reclaimable space: " + str(len(reclaim_cache)) + " calculations done")
            sys.stderr.flush()
    return(reclaim_cache[key])

def get_token_from_file(file):
    with open(file, 'r') as fp:
        tf = fp.read().strip()
    fp.close()
    t_data = json.loads(tf)
    dprint("TOKEN_FILE: read token from " + file)
    return(t_data['bearer_token'])

def snap_match(path, plist):
    for p in plist:
        if re.search(p, path):
            return(True)
    return(False)

def convert_to_bytes(size, unit):
    if unit[0] in ['k', 'K']:
        return(size*1000)
    if unit[0] in ['m', 'M']:
        return (size*1000*1000)
    if unit[0] in ['g', 'G']:
        return(size*1000*1000*1000)
    if unit[0] in ['t', 'T']:
        return(size*1000*1000*1000*1000)
    if unit[0] in ['p', 'P']:
        return(size*1000*1000*1000*1000*1000)
    sys.stderr.write("Unsupported unit: " + unit + ".  Supported: kb, mb, gb,tb, pb\n")
    exit(1)

def convert_from_bytes(bytes, unit):
    if unit == 'k':
        return(int(bytes/1000))
    if unit == 'm':
        return(int(bytes/1000/1000))
    if unit == 'g':
        return(int(bytes/1000/1000/1000))
    if unit == 't':
        return(int(bytes/1000/1000/1000/1000))
    if unit == 'p':
        return(int(bytes/1000/1000/1000/1000/1000))
    sys.stderr.write("Unsupported unit: " + unit + ".  Supported: kb, mb, gb, tb, pb\n")
    exit(2)

def fmt_size(bytes):
    if rep_unit:
        return(convert_from_bytes(bytes, rep_unit))
    return(bytes)

def convert_to_localtime(time_s):
    c_time = time_s.split('.')
    cts = datetime.strptime(c_time[0].rstrip('Z'), "%Y-%m-%dT%H:%M:%S")
    cts = cts.replace(tzinfo=utc_tz)
    cts_local = cts.astimezone(local_tz)
    return(datetime.strftime(cts_local, '%Y-%m-%d %H:%M:%S'))

def owner_names(owners):
    # The owners of a snapshot (normally replication relationships that still need it), as text.
    names = []
    for o in owners:
        if isinstance(o, dict):
            names.append("/".join(str(o[k]) for k in ('type', 'id', 'name') if o.get(k) is not None) or json.dumps(o))
        else:
            names.append(str(o))
    return(" ".join(names))

def deletable_status(snap):
    reasons = []
    if snap['locked']:
        reasons.append("locked")
    if snap['held']:
        reasons.append("held by replication")
    elif snap['replication']:
        reasons.append("replication")
    if reasons:
        return("no (" + ", ".join(reasons) + ")")
    return("yes")

def counted(snap):
    # Whether a snapshot is included in the reclaimable figures.  Snapshots that replication created or still
    # holds are never counted; locked snapshots only with -L.
    if snap['held'] or snap['replication']:
        return(False)
    return(INCLUDE_LOCKED or not snap['locked'])

def group_snaps(snaps, key):
    groups = {}
    for snap in snaps:
        groups.setdefault(snap[key], []).append(snap)
    return(groups)

def write_group_section(writer, title, label, groups):
    rows = []
    for name, members in groups.items():
        del_ids = [m['id'] for m in members if counted(m)]
        rows.append([name, len(members), len(del_ids), sum(m['size_bytes'] for m in members),
                     reclaimable_bytes(del_ids, label + ": " + str(name))])
    rows.sort(key=lambda r: r[4], reverse=True)
    writer.writerow([])
    writer.writerow([title])
    writer.writerow([label + ":", "Snapshots:", "Snapshots Counted:", "Sum of Per-Snapshot Sizes:",
                     "Reclaimable if All Counted Deleted:"])
    for r in rows:
        writer.writerow([r[0], r[1], r[2], fmt_size(r[3]), fmt_size(r[4])])
    return(rows)

def locked_note():
    return(" - locked snapshots included" if INCLUDE_LOCKED else "")

def write_oldest_section(writer, policy_groups, policy_order):
    writer.writerow([])
    writer.writerow(["Reclaimable Space if the Oldest Snapshots in Each Policy are Deleted" + locked_note()])
    writer.writerow(["Policy:", "Delete Oldest:", "Snapshots Deleted:", "Newest Snapshot Deleted:", "Reclaimable:"])
    for policy in policy_order:
        deletable = sorted([m for m in policy_groups[policy] if counted(m)], key=lambda m: int(m['id']))
        n = len(deletable)
        if n < 2:
            continue
        done = set()
        steps = [(str(p) + "%", max(1, round(n * p / 100))) for p in OLDEST_STEPS] + [("All", n)]
        for step_label, k in steps:
            if k in done or (k == n and step_label != "All"):
                continue
            done.add(k)
            oldest = deletable[:k]
            writer.writerow([policy, step_label, k, oldest[-1]['timestamp'],
                             fmt_size(reclaimable_bytes([m['id'] for m in oldest], "Policy: " + policy + ", oldest " + step_label))])

if __name__ == "__main__":
    DEBUG = False
    VERBOSE = False
    GROUP_REPORT = True
    default_token_file = ".qfsd_cred"
    timeout = 30
    calc_timeout = 600
    token_file = ""
    WEB_SERVER = False
    token = ""
    user = ""
    password = ""
    qumulo = ""
    outfile = ""
    paths = []
    REPLICATION_SNAPS = True
    INCLUDE_LOCKED = False
    snaps = []
    snap_size = {}
    reclaim_cache = {}
    size = 0
    unit = ''
    rep_unit = ''
    local_tz = tz.tzlocal()
    utc_tz = tz.tzutc()

    optlist, args = getopt.getopt(sys.argv[1:], 'hDt:f:c:o:rs:vu:GWL', ['help', 'DEBUG', 'token=', 'creds=', 'token-file=',
                                                                   'output-file=', 'exclude-replication',
                                                                    'size=', 'verbose', 'unit=', 'no-group-report', 'web-server', 'include-locked'])
    for opt, a in optlist:
        if opt in ['-h', '--help']:
            usage()
        if opt in ('-D', '--DEBUG'):
            DEBUG = True
        if opt in ('-t', '--token'):
            token = a
        if opt in ('-c', '--creds'):
            if ':' in a:
                (user, password) = a.split(':', 1)
            else:
                user = a
        if opt in ('-f', '--token-file'):
            token_file = a
        if opt in ('-o', '--output-file'):
            outfile = a
        if opt in ('-r', '--exclude-replication'):
            REPLICATION_SNAPS = False
        if opt in ('-L', '--include-locked'):
            INCLUDE_LOCKED = True
        if opt in ('-G', '--no-group-report'):
            GROUP_REPORT = False
        if opt in ('-s', '--size'):
            up = re.search('[a-z]+', a.lower())
            try:
                upn = int(up.span()[0])
                size = int(a[:upn])
                unit = a[upn:].lower()
                size = convert_to_bytes(size, unit)
                dprint("SIZE: " + str(size))
            except:
                size = int(a)
        if opt in ('-v', '--verbose'):
            VERBOSE = True
        if opt in ('-W', '--web-server'):
            WEB_SERVER = True
        if opt in ('-u', '--unit'):
            rep_unit = a[0].lower()

    try:
        qumulo = args.pop(0)
    except:
        usage()
    paths = args
    unit_label = rep_unit + "b" if rep_unit else "bytes"
    if not user and not token:
        if not token_file:
            token_file = default_token_file
        if os.path.isfile(token_file):
            token = get_token_from_file(token_file)
    debug_environment()
    auth = api_login(qumulo, user, password, token)
    debug_cluster_version()
    snap_sizes = qumulo_get(qumulo, '/v1/snapshots/capacity-used-per-snapshot/')
    for ssize in snap_sizes['entries']:
        snap_size[ssize['id']] = int(ssize['capacity_used_bytes'])
    snap_list = qumulo_get(qumulo, '/v4/snapshots/status/')
    in_delete_count = 0
    for s in snap_list['entries']:
        if s['in_delete']:
            in_delete_count += 1
            continue
        is_replication = bool(REPLICATION_NAME.search(s['name']))
        if not REPLICATION_SNAPS and is_replication:
            continue
        if len(paths) > 0:
            if not snap_match(s['source_file_path'], paths):
                continue
        expiration_time = ""
        if s['expiration']:
            expiration_time = convert_to_localtime(s['expiration'])
        snap = {'id': s['id'], 'name': s['name'], 'path': s['source_file_path'],
                'timestamp': convert_to_localtime(s['timestamp']), 'expiration': expiration_time,
                'size_bytes': snap_size.get(s['id'], 0), 'locked': s['lock_key'] is not None,
                'replication': is_replication, 'owners': s.get('owners') or [],
                'policy': s['policy_name'] or "N/A"}
        snap['held'] = len(snap['owners']) > 0
        snaps.append(snap)
    held_samples = sorted(set(owner_names(snap['owners']) for snap in snaps if snap['held']))
    dprint("SNAPSHOTS: from_api=" + str(len(snap_list['entries'])) + " sizes_from_api=" + str(len(snap_size)) +
           " in_delete=" + str(in_delete_count) + " in_report=" + str(len(snaps)) +
           " counted=" + str(sum(1 for snap in snaps if counted(snap))) +
           " locked=" + str(sum(1 for snap in snaps if snap['locked'])) +
           " held_by_owners=" + str(sum(1 for snap in snaps if snap['held'])) +
           " replication_by_name=" + str(sum(1 for snap in snaps if snap['replication'])) +
           " include_locked=" + str(INCLUDE_LOCKED) +
           " missing_size=" + str(sum(1 for snap in snaps if snap['id'] not in snap_size)) +
           " policies=" + str(len(set(snap['policy'] for snap in snaps))) +
           " paths=" + str(len(set(snap['path'] for snap in snaps))))
    dprint("OWNERS: " + str(len(held_samples)) + " distinct, first 20: " + str(held_samples[:20]))

    ofp = open(outfile, "w", newline='') if outfile else sys.stdout
    writer = csv.writer(ofp, lineterminator='\n')

    # Section 1: per-snapshot list.  Size is the space freed by deleting ONLY that snapshot.
    if VERBOSE:
        writer.writerow(["Path:", "Name:", "Size:", "Policy:", "Created:", "Expiration:", "Locked:", "Owners:", "Deletable:"])
    else:
        writer.writerow(["Path:", "Name:", "Size:", "Deletable:"])
    for snap in snaps:
        if size > 0 and snap['size_bytes'] < size:
            continue
        if VERBOSE:
            writer.writerow([snap['path'], snap['name'], fmt_size(snap['size_bytes']), snap['policy'], snap['timestamp'],
                             snap['expiration'], snap['locked'], owner_names(snap['owners']), deletable_status(snap)])
        else:
            writer.writerow([snap['path'], snap['name'], fmt_size(snap['size_bytes']), deletable_status(snap)])

    if GROUP_REPORT:
        # Sections 2 & 3: what deleting a whole policy's / path's deletable snapshots would free.
        policy_groups = group_snaps(snaps, 'policy')
        policy_rows = write_group_section(writer, "Reclaimable Space by Policy (" + unit_label + ")" + locked_note(),
                                          "Policy", policy_groups)
        write_group_section(writer, "Reclaimable Space by Path (" + unit_label + ")" + locked_note(), "Path",
                            group_snaps(snaps, 'path'))

        # Section 4: oldest-first deletion within each policy, largest policies first.
        write_oldest_section(writer, policy_groups, [r[0] for r in policy_rows])

    # Section 5: summary and cross-checks.  Printed with -G too; only the reclaimable line needs the group API.
    total = qumulo_get(qumulo, '/v1/snapshots/total-used-capacity')
    total_bytes = "N/A" if total == "404" else fmt_size(int(total['bytes']))
    if GROUP_REPORT:
        all_counted = [snap['id'] for snap in snaps if counted(snap)]
        reclaim_all = fmt_size(reclaimable_bytes(all_counted, "all counted snapshots"))
        if sys.stderr.isatty():
            sys.stderr.write("\n")
    writer.writerow([])
    writer.writerow(["Summary (" + unit_label + ")"])
    writer.writerow(["Total snapshot capacity on the cluster (all snapshots; should match the UI):", total_bytes])
    if GROUP_REPORT:
        writer.writerow(["Reclaimable if every counted snapshot in this report were deleted" +
                         (" (locked snapshots included):" if INCLUDE_LOCKED else " (locked snapshots left out; use -L to include them):"),
                         reclaim_all])
    writer.writerow(["Sum of per-snapshot sizes (space unique to a single snapshot):",
                     fmt_size(sum(snap['size_bytes'] for snap in snaps))])
    writer.writerow(["Snapshots in report:", len(snaps)])
    if size > 0:
        writer.writerow(["Snapshots listed above (at or above the -s size; the sum above includes all snapshots in the report):",
                         sum(1 for snap in snaps if snap['size_bytes'] >= size)])
    locked_snaps = [snap for snap in snaps if snap['locked']]
    held_snaps = [snap for snap in snaps if snap['held']]
    writer.writerow(["Locked snapshots" + (" (counted with -L; their locks must be removed before they can be deleted):"
                                           if INCLUDE_LOCKED else " (not counted; use -L to include them):"),
                     len(locked_snaps)])
    writer.writerow(["Sum of per-snapshot sizes of locked snapshots:", fmt_size(sum(snap['size_bytes'] for snap in locked_snaps))])
    writer.writerow(["Snapshots held by replication relationships (not counted):", len(held_snaps)])
    writer.writerow(["Sum of per-snapshot sizes of snapshots held by replication:",
                     fmt_size(sum(snap['size_bytes'] for snap in held_snaps))])
    writer.writerow(["Snapshots created by replication and not held (not counted):",
                     sum(1 for snap in snaps if snap['replication'] and not snap['held'])])
    writer.writerow(["Snapshots already being deleted (not in report; space not yet freed):", in_delete_count])
    if GROUP_REPORT:
        writer.writerow(["Note: per-snapshot sizes only count data held by that one snapshot. Group figures include data "
                         "shared within the group but not data shared with snapshots outside it. Neither adds up to the total."])
    else:
        writer.writerow(["Note: per-snapshot sizes only count data held by that one snapshot. Data shared by two or more "
                         "snapshots is not counted against any of them, so the sum is normally well below the total. "
                         "Run without -G to see how much deleting groups of snapshots would free."])
    if outfile:
        ofp.close()
