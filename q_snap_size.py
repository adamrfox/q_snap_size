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
from datetime import datetime
from dateutil import tz
import urllib3
urllib3.disable_warnings()
import re
import pprint
pp = pprint.PrettyPrinter(indent=4)
CREDS_FILE = os.path.expanduser("~/.config/q_snap_size/credentials.json")
OLDEST_STEPS = [10, 25, 50, 75]

def usage():
    sys.stderr.write("Usage: q_snap_size.py [-hDvrG] [-c user[:password]] [-t token] [-f token_file] [-s size] [-u unit] [-o file] qumulo [path] ... [path]\n")
    sys.stderr.write("-h | --help : Prints Usage\n")
    sys.stderr.write("-D | --DEBUG : Generated info for debugging\n")
    sys.stderr.write("-v | --verbose : Provides more details in the report\n")
    sys.stderr.write("-r | --exclude-replication : Exclude replication-based snapshots\n")
    sys.stderr.write("-G | --no-group-report : Only list individual snapshots (skip the group, oldest-first and summary sections)\n")
    sys.stderr.write("-c | --creds : Specify credentials format is user[:password]\n")
    sys.stderr.write("-t | --token : Specify an access token\n")
    sys.stderr.write("-f | --token-file : Specify is token file [def: .qfds_cred]\n")
    sys.stderr.write("-s | --size : Exclude snapshots under a given size from the per-snapshot list\n")
    sys.stderr.write('-u | --unit : Specify a unit of size in the report [def: bytes]\n')
    sys.stderr.write("-o | --output-file : Specify an output file for the report [def: stdout]\n")
    sys.stderr.write("qumulo : Name or IP of a Qumulo node\n")
    sys.stderr.write("path ... path : One or more path patterns to include (regex supported), space separated\n")
    exit(0)

def dprint(message):
    if DEBUG:
        dfh = open('debug.out', 'a')
        dfh.write(message + "\n")
        dfh.close()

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
        autht = requests.post('https://' + qumulo + '/api/v1/session/login', headers=headers, data=payload,
                              verify=False, timeout=timeout)
        dprint(str(autht.ok))
        auth = json.loads(autht.content.decode('utf-8'))
        dprint(str(auth))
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
    dprint("AUTH_HEADERS: " + str(auth_headers))
    return(auth_headers)

def qumulo_get(addr, api):
    dprint("API_GET: " + api)
    good = False
    while not good:
        good = True
        try:
            res = requests.get('https://' + addr + '/api' + api, headers=auth, verify=False, timeout=timeout)
        except requests.exceptions.ConnectionError:
            sys.stderr.write("Connection Error: Retrying..\n")
            time.sleep(5)
            good = False
            continue
        if res.content == b'':
            sys.stderr.write("NULL RESULT[GET]: retrying..\n")
            good = False
            time.sleep(5)
    if res.status_code == 200:
        dprint("RESULTS: " + str(res.content))
        results = json.loads(res.content.decode('utf-8'))
        return(results)
    elif res.status_code == 404:
        return("404")
    else:
        sys.stderr.write("API ERROR: " + str(res.status_code) + "\n")
        sys.stderr.write(str(res.content) + "\n")
        exit(3)

def qumulo_post(addr, api, body):
    dprint("API_POST: " + api + " BODY: " + json.dumps(body))
    while True:
        try:
            res = requests.post('https://' + addr + '/api' + api, headers=auth, data=json.dumps(body),
                                verify=False, timeout=calc_timeout)
        except requests.exceptions.Timeout:
            sys.stderr.write("\nAPI TIMEOUT: " + api + " took longer than " + str(calc_timeout) + " seconds.\n")
            sys.stderr.write("Use -G to skip the group calculations.\n")
            exit(3)
        except requests.exceptions.ConnectionError:
            sys.stderr.write("Connection Error: Retrying..\n")
            time.sleep(5)
            continue
        if res.content == b'':
            sys.stderr.write("NULL RESULT[POST]: retrying..\n")
            time.sleep(5)
            continue
        break
    if res.status_code == 200:
        dprint("RESULTS: " + str(res.content))
        return(json.loads(res.content.decode('utf-8')))
    sys.stderr.write("\nAPI ERROR: " + str(res.status_code) + "\n")
    sys.stderr.write(str(res.content) + "\n")
    exit(3)

def reclaimable_bytes(ids):
    # Space freed if all of these snapshots were deleted together, including blocks shared
    # between them (which capacity-used-per-snapshot attributes to none of them).
    if not ids:
        return(0)
    key = frozenset(ids)
    if key not in reclaim_cache:
        res = qumulo_post(qumulo, '/v1/snapshots/calculate-used-capacity', sorted(ids))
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
    dprint(t_data['bearer_token'])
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

def deletable_status(snap):
    if snap['locked']:
        return("no (locked)")
    if snap['replication']:
        return("no (replication)")
    return("yes")

def group_snaps(snaps, key):
    groups = {}
    for snap in snaps:
        groups.setdefault(snap[key], []).append(snap)
    return(groups)

def write_group_section(writer, title, label, groups):
    rows = []
    for name, members in groups.items():
        del_ids = [m['id'] for m in members if m['deletable']]
        rows.append([name, len(members), len(del_ids), sum(m['size_bytes'] for m in members),
                     reclaimable_bytes(del_ids)])
    rows.sort(key=lambda r: r[4], reverse=True)
    writer.writerow([])
    writer.writerow([title])
    writer.writerow([label + ":", "Snapshots:", "Deletable Snapshots:", "Sum of Per-Snapshot Sizes:",
                     "Reclaimable if All Deletable Deleted:"])
    for r in rows:
        writer.writerow([r[0], r[1], r[2], fmt_size(r[3]), fmt_size(r[4])])
    return(rows)

def write_oldest_section(writer, policy_groups, policy_order):
    writer.writerow([])
    writer.writerow(["Reclaimable Space if the Oldest Snapshots in Each Policy are Deleted"])
    writer.writerow(["Policy:", "Delete Oldest:", "Snapshots Deleted:", "Newest Snapshot Deleted:", "Reclaimable:"])
    for policy in policy_order:
        deletable = sorted([m for m in policy_groups[policy] if m['deletable']], key=lambda m: int(m['id']))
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
                             fmt_size(reclaimable_bytes([m['id'] for m in oldest]))])

if __name__ == "__main__":
    DEBUG = False
    VERBOSE = False
    GROUP_REPORT = True
    default_token_file = ".qfsd_cred"
    timeout = 30
    calc_timeout = 600
    token_file = ""
    token = ""
    user = ""
    password = ""
    qumulo = ""
    outfile = ""
    paths = []
    REPLICATION_SNAPS = True
    snaps = []
    snap_size = {}
    reclaim_cache = {}
    size = 0
    unit = ''
    rep_unit = ''
    local_tz = tz.tzlocal()
    utc_tz = tz.tzutc()

    optlist, args = getopt.getopt(sys.argv[1:], 'hDt:f:c:o:rs:vu:G', ['help', 'DEBUG', 'token=', 'creds=', 'token-file=',
                                                                   'output-file=', 'exclude-replication',
                                                                    'size=', 'verbose', 'unit=', 'no-group-report'])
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
    auth = api_login(qumulo, user, password, token)
    dprint(str(auth))
    snap_sizes = qumulo_get(qumulo, '/v1/snapshots/capacity-used-per-snapshot/')
    for ssize in snap_sizes['entries']:
        snap_size[ssize['id']] = int(ssize['capacity_used_bytes'])
    snap_list = qumulo_get(qumulo, '/v4/snapshots/status/')
    in_delete_count = 0
    for s in snap_list['entries']:
        if s['in_delete']:
            in_delete_count += 1
            continue
        is_replication = bool(re.search('[0-9]+_replication_from_', s['name']))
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
                'replication': is_replication, 'policy': s['policy_name'] or "N/A"}
        snap['deletable'] = not snap['locked'] and not snap['replication']
        snaps.append(snap)

    ofp = open(outfile, "w", newline='') if outfile else sys.stdout
    writer = csv.writer(ofp, lineterminator='\n')

    # Section 1: per-snapshot list.  Size is the space freed by deleting ONLY that snapshot.
    if VERBOSE:
        writer.writerow(["Path:", "Name:", "Size:", "Policy:", "Created:", "Expiration:", "Locked:", "Deletable:"])
    else:
        writer.writerow(["Path:", "Name:", "Size:", "Deletable:"])
    for snap in snaps:
        if size > 0 and snap['size_bytes'] < size:
            continue
        if VERBOSE:
            writer.writerow([snap['path'], snap['name'], fmt_size(snap['size_bytes']), snap['policy'], snap['timestamp'],
                             snap['expiration'], snap['locked'], deletable_status(snap)])
        else:
            writer.writerow([snap['path'], snap['name'], fmt_size(snap['size_bytes']), deletable_status(snap)])

    if GROUP_REPORT:
        # Sections 2 & 3: what deleting a whole policy's / path's deletable snapshots would free.
        policy_groups = group_snaps(snaps, 'policy')
        policy_rows = write_group_section(writer, "Reclaimable Space by Policy (" + unit_label + ")", "Policy", policy_groups)
        write_group_section(writer, "Reclaimable Space by Path (" + unit_label + ")", "Path", group_snaps(snaps, 'path'))

        # Section 4: oldest-first deletion within each policy, largest policies first.
        write_oldest_section(writer, policy_groups, [r[0] for r in policy_rows])

        # Section 5: summary and cross-checks.
        all_deletable = [snap['id'] for snap in snaps if snap['deletable']]
        total = qumulo_get(qumulo, '/v1/snapshots/total-used-capacity')
        total_bytes = "N/A" if total == "404" else fmt_size(int(total['bytes']))
        if sys.stderr.isatty():
            sys.stderr.write("\n")
        writer.writerow([])
        writer.writerow(["Summary (" + unit_label + ")"])
        writer.writerow(["Total snapshot capacity on the cluster (all snapshots; should match the UI):", total_bytes])
        writer.writerow(["Reclaimable if every deletable snapshot in this report were deleted:",
                         fmt_size(reclaimable_bytes(all_deletable))])
        writer.writerow(["Sum of per-snapshot sizes (space unique to a single snapshot):",
                         fmt_size(sum(snap['size_bytes'] for snap in snaps))])
        writer.writerow(["Snapshots in report:", len(snaps)])
        writer.writerow(["Locked snapshots (not deletable):", sum(1 for snap in snaps if snap['locked'])])
        writer.writerow(["Replication snapshots (not counted as deletable):",
                         sum(1 for snap in snaps if snap['replication'] and not snap['locked'])])
        writer.writerow(["Snapshots already being deleted (not in report; space not yet freed):", in_delete_count])
        writer.writerow(["Note: per-snapshot sizes only count data held by that one snapshot. Group figures include data "
                         "shared within the group but not data shared with snapshots outside it. Neither adds up to the total."])
    if outfile:
        ofp.close()
