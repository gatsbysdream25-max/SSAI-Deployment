"""Settings gunicorn reads by itself when it starts in this folder (2026-11-29).

Worker type: gthread, not gunicorn's default sync worker. A sync worker that accepts a connection waits on it, up to
--timeout, until the client sends something. Browsers open spare connections ahead of time and network scanners open
sockets and hold them, so two such connections were enough to stop a two-worker install from answering at all for a
minute, until gunicorn killed the workers ("WORKER TIMEOUT" then "was sent SIGKILL! Perhaps out of memory?" in the
journal: six times on 2026-11-28 alone). The gthread worker parks an idle connection and keeps serving the others.

The systemd unit the installer writes (deploy/systemd/swarmsentinel.service.in) already passes the same settings on
its command line; this file covers units written before that and anything else that starts gunicorn here. Settings
given on the command line still win over this file.
"""

worker_class = 'gthread'
threads = 8
