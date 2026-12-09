#!/bin/sh
# Minimal startup workload to isolate pure sandbox boot + execve latency.
printf '{"ok":true,"pid":%d}\n' "$$"
