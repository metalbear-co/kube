@echo off
rem A fake exec credential plugin that counts its runs.
rem
rem Usage: count_exec_runs.cmd <runs file> <ExecCredential file>
rem Appends one line to the runs file, then prints the ExecCredential.
echo run>>"%~1"
type "%~2"
