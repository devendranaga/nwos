# Review skills

## How to build

```bash
cmake .. -DCOMPILER_GCC=on -DDEBUG=on -DSTATIC_BUILD=on -DWITH_WOLFSSL=on
cmake .. -DCOMPILER_CLANG=on -DDEBUG=on -DWITH_WOLFSSL=on
cmake .. -DCOMPILER_ARM=on -DDEBUG=on
```

## Diff review

Below are the list of requirements that you must consider as an AI reviewer during code changes.

Use `git diff` or `git show` commands with upto 4 depth from the HEAD.

1. Validate the bounds checks.
2. Review the functionality from architecture point.
3. Review the security gaps.
4. Look if there are memory leaks.
5. Explicit or implicit key leaks.
6. Missing cleanup paths.
7. Missing hooks into the main code if its not built as a library.

## Full repo review

1. Do this only when asked explicitly.
2. Use agents for each software component, protocols/ rust/ config/ core/ events/ egress and so on.
3. Review architectural requirements and reference counting.
4. Review clean C coding guidelines use of const, volatile, allocation and free up. C style across the project is same.
5. Review comment density and missing comments.
6. Inconsistencies across protocol files.

