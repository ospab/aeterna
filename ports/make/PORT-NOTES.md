# GNU Make for AETERNA

The initial test target is serial compilation. The recipe uses upstream
posix_spawn support, not a Linux binary or a substitute Make implementation.
Recursive jobserver coordination, dynamic load directives and Guile are disabled.
Parallel recipe execution is unverified.

1. With the target C SDK built, cross-compile the process probe:
   `bash scripts/oos-cc -D__ospab__ -DREQUIRE_AETERNA ports/make/spawn-probe.c -o /tmp/make-spawn-probe`.
2. Run that binary in a guest with the kernel corresponding to the SDK.
   The probe must report synchronous ENOENT, shell exit status, PATH lookup
   and redirected output. Grant run permission to the guest shell where
   requested. A host run does not satisfy this prerequisite.
3. Only after step 2 passes, set `OOS_MAKE_SPAWN_PROVED=yes` and run
   `bash ports/port.sh build make`. Install the resulting package in the guest
   through Tomato. The recipe checks that the generated config selected
   posix_spawn before compiling.
4. Copy `tests/dev-cycle` to a guest scratch directory, then run
   `make -C /tmp/dev-cycle -j1 CC=tcc CPPFLAGS='-I /tmp/dev-cycle -DREQUIRE_AETERNA' test`.
   Both Make and the compiler are given the same explicit project directory;
   this grants no access to unrelated paths. Confirm that all
   four C units compile separately, both executables link, the tests pass,
   and the application prints `sum=15`. Run `make -q all` unchanged; it must
   succeed. Change the output prefix in main.c; repeat the tests and verify
   that only main.o is recompiled before relinking the application.
5. Run `make -j1 CC=tcc test-failure` and confirm Make returns a nonzero
   exit status for the failing recipe.

Do not treat configure, cross-compilation, installation or any individual
probe as a pass for the entire build cycle.
