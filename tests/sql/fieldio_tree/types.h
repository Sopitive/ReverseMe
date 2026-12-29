// types.h fixture for `db --fieldio` (the layout `types <m> header` writes)
#pragma once
typedef struct s_demo s_demo;
typedef struct s_inner s_inner;
struct s_inner {
  _DWORD count; // +0x0 r1 w1
  _QWORD cells[4]; // +0x8 r1 w0
};
struct s_demo {
  _DWORD id; // +0x0 r2 w1
  float scale; // +0x4 r1 w0
  s_inner * inner; // +0x8 r3 w1
  _BYTE flags; // +0x10 r1 w1
};
