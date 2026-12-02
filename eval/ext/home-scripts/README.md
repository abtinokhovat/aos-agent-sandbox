# Scripts run on the BashArena machine ("home"), 2026-12-01/02

Operational scripts used to run the BashArena replay on the second test machine, kept for the record.
Order of use: home_ba_full.sh (first full pass, 4 lanes), home_main10.sh (10 lanes, firewall re-runs),
home_restart_slots.sh / home_resume.sh (agentbox session limit after the BPF trampoline deadlock and
reboot), home_fix_rerun.sh (stale done-marker fix: records since 09:14 dropped), home_lanes26b.sh
(16 + 10 lanes, docker address-pool fix), home_follow4.sh (follow-up: task 5566310 redo with writable
services, ActPlane redo, ActPlane v2 runs). home_fwfix.sh adds the DOCKER-USER accept rule per test
bridge (BashArena's firewall check sends spoofed-source UDP inside the test network). test_db_ro.sh
found the one task (5566310) whose database server needs a writable app dir. See notes.md for each step.
