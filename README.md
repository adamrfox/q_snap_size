# q_snap_size
A project to report on the sizes of snapshots on a Qumulo cluster.

Customers like Qumulo for the analytics they provide about the data stored.  But one gap in the current UI is getting a granular view of the space consumed by an individual snapshot.  Fortunately, the API endpoints exist to get this information and that's what this project used to help customers see which snapshots are consuming space and how much.

The script simply requires Pyhon 3.9 or later. While I think most of the modules are standard, there is a .pyz version that should contain all the required modules just in case. It generates a file in csv format so that it can be imported into a spreadsheet which can then be used to generate reports in many formats.

The script is run as follows:
<pre>
Usage: q_snap_size.py [-hDvrGLW] [-c user[:password]] [-t token] [-f token_file] [-s size] [-u unit] [-o outfile] qumulo [path] ... [path]
-h | --help : Prints Usage
-D | --DEBUG : Generated info for debugging
-v | --verbose : Provides more details in the report
-r | --exclude-replication : Exclude snapshots created by replication (named *_replication_from_* or *_replication_to_*)
-L | --include-locked : Count locked snapshots in the reclaimable figures, i.e. as if their locks were removed
-G | --no-group-report : Skip the group and oldest-first sections (the per-snapshot list and summary are still printed)
-c | --creds : Specify credentials format is user[:password]
-t | --token : Specify an access token
-f | --token-file : Specify is token file [def: .qfds_cred]
-s | --size : Exclude snapshots under a given size from the per-snapshot list
-u | --unit : Specify a unit of size in the report [def: bytes]
-o | --output-file : Specify an output file for the report [def: stdout]
-W | --web-server : Connect through the web server on port 443 instead of straight to the API server on port 8000
qumulo : Name or IP of a Qumulo node
path ... path : One or more path patterns to include (regex supported), space separated
</pre>

## Reading the Report

The report is a CSV file with several sections separated by blank lines:

1. **Per-snapshot list.**  The size of each snapshot is the space that would be freed by deleting *only that snapshot*.  Data that is held by two or more snapshots is not counted against any of them, so on systems with frequent or overlapping snapshot policies most snapshots show a small size (often 0) and the column adds up to far less than the snapshot total shown in the Qumulo UI.  The Deletable column says why a snapshot can't simply be deleted: it is locked, held by a replication relationship (it has owners), or was created by replication.  With -v the Owners column lists what holds it.
2. **Reclaimable space by policy** and 3. **by path.**  The space that would be freed by deleting every counted snapshot in that policy or path together, including data shared among them.  Sorted largest first: this is usually the best place to start when looking for cleanup candidates.
4. **Oldest-first deletion.**  For each policy, the space freed by deleting its oldest 10%, 25%, 50%, 75% and all counted snapshots, with the creation time of the newest snapshot deleted at each step.  Use this to judge how much shortening a policy's retention would save.
5. **Summary.**  The cluster's total snapshot capacity (which should match the UI), the space freed by deleting every counted snapshot in the report, and the number and per-snapshot total of locked snapshots and of snapshots held by replication, plus counts of replication snapshots and snapshots already being deleted.

Group figures overlap: data shared between two policies (e.g. a minutes policy and a monthly policy on the same path) is not counted in either policy's figure.  So neither the per-snapshot sizes nor the group figures add up to the cluster total.

Snapshots that replication created or still holds are never counted in the reclaimable figures, since deleting them could break replication.  Locked snapshots are left out too, unless -L is given; with -L the figures show what removing the locks and deleting the snapshots would free.  A paused or stalled replication relationship can hold ordinary policy snapshots; the summary's count of snapshots held by replication shows whether that is happening.  The path and -r options apply to every section; -s only filters the per-snapshot list.  Sections 2-4 make one API call per group (a few hundred on a large system); use -G to skip them.  With -G the summary is still printed, without the reclaimable figure.

## Connecting to the Cluster

By default the script connects straight to the cluster's API server on port 8000, the same port `qq` uses, at `https://<node>:8000/v1/...`.  Port 8000 must be reachable from the machine running the script.

If it isn't, use `-W` (`--web-server`) to connect through the cluster's web server on port 443, at `https://<node>/api/v1/...`.  The web server forwards requests to the API server, but gives up on slow requests after about 20 seconds and returns an empty response.  On a cluster with many snapshots the group calculations can take that long, so they may fail with `-W`; use `-G` to skip them in that case.

## Authentication

Qumulo API calls must be authenticated and the script provides multuiple ways to do so:

1. Specify the credentials on the command line with the -c flag.  The format is user[:password].  If the password is not specified the script will check the keyring, and if still not found will prompt the user.
2. Specify an access token.  It is possible to generate an access token on the Qumulo cluster and specify it on the command line with the -t flag.
3. Specify an access token file.  The -f flag will read a specified file that will read the access token from that file.  By default it looks for .qfsd_cred as that is the default location for many qumulo CLI commands.
4. Credentials file.  If a user and password are manually entered, the option will be given to put those credentials into a credentials file (/home/.config/q_snap_size/credentials.json)  Once that is done, only the user needs to be specified either via the -c flag or manually via a user prompt.
5. If all else fails, the script will simply prompt the user for credentials.  It will then offer to store the in the keyring for future use.

## Units

By default, all space units are specified in bytes.  Units can be used with the -s flag and in the report itself with the -u flag.  In both cases the default unit can be over-ridden with the standard abbreviations [kb, mb, gb, tb, pb].  They are case insenstive and the final 'b' is optional. 

## Minimum Privilege

The script can be run using the admin user, of course.  But for those who wish to run it as a user with minimal priveleges, the following are all that is needed:

<pre>
SNAPSHOT_READ
</pre>
