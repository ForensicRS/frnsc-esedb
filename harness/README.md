# esegen

Creates ESE databases through Windows' own engine (`esent.dll`) and leaves them as a crash or a
copy of a running system would. Windows only.

    esegen <scenario> <directory> --end crash|hold

`crash` ends the process without closing the engine. `hold` flushes the log, prints `ready` and
waits for a line on standard input, so that a snapshot can be taken.

Nothing it creates goes into git: the files carry the name of the machine that made them.
