asmjit (https://github.com/asmjit/asmjit), zlib license (LICENSE.md), commit c87860217e43e2a06060fcaae5b468f6a55b9963
(2025-12-13): core/, x86/, support/, arm/*.h (headers core/codewriter.cpp includes) and the top-level headers only (no AArch64, no compiler, no JIT runtime). Pinned to
the version asmtk (third_party/asmtk) builds against; asmjit after this renamed APIs asmtk still uses. Used by the live
server's assembler (src/live/Asm.cpp). Built with ASMJIT_STATIC ASMJIT_NO_AARCH64 ASMJIT_NO_COMPILER ASMJIT_NO_JIT
ASMJIT_NO_UJIT.
