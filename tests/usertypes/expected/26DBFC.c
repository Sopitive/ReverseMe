__int64 __fastcall sub_18026DBFC(_DWORD *a1)
{
  int v1;
  char v2;
  int v3;
  int v4;
  int v5;
  int v6;
  int v7;
  float v8;
  float v9;
  __int64 v10;
  struct { _QWORD m0; _QWORD m8; } v11;

  v1 = 0;
  if ( byte_184E38C71 == (unsigned __int8)v1 )
    v2 = byte_184E388C2;
  else
  {
    v2 = 1;
    byte_184E388C2 = v2;
    byte_184E388C0 = v2;
  }
  if ( v2 != 0 && byte_180B43DD0 != (unsigned __int8)v1 )
  {
    sub_18014ED10();
    sub_180119008(a1[231], 2);
    if ( byte_184E388C0 != (unsigned __int8)v1 )
    {
      v3 = unk_180C9FAE0.window_bounds.y0;
      *(_WORD *)&v10 = v3 - (v3 >> 0x1F) >> 1;
      v4 = unk_180C9FAE0.window_bounds.x0;
      *(_WORD *)((char *)&v10 + 2) = v4 - (v4 >> 0x1F) >> 1;
      v5 = unk_180C9FAE0.window_bounds.y1;
      *(_WORD *)((char *)&v10 + 4) = v5 - (v5 >> 0x1F) >> 1;
      v6 = unk_180C9FAE0.window_bounds.x1;
      *(_WORD *)((char *)&v10 + 6) = v6 - (v6 >> 0x1F) >> 1;
      sub_180261920(3, 0x12);
      v7 = sub_1800C30D0();
      if ( v7 != 1 )
        sub_18025287C(2);
      sub_180274524(v7 != 1 ? v1 : 0xA, 0x31, 0);
      v11.m0 = 0x3F0000003F000000;
      v11.m8 = 0x3F0000003F000000;
      sub_180274A54(1, &v11.m0);
      sub_180253054(&v10, 0.0, 1.0);
      sub_180252C2C(&v10);
      sub_180252794(0);
      sub_18026DD90();
    }
    sub_18014EF38();
  }
  if ( byte_184E388C0 != (unsigned __int8)v1 || byte_184E09FF4 != (unsigned __int8)v1 || dword_184E09FFC != (unsigned int)v1 )
    v1 = v1 & -256 | 1;
  v8 = *(float *)&a1[5];
  v9 = *(float *)&a1[4];
  byte_184E388C1 = v1;
  sub_180252E90(v9, v8);
  return sub_18025287C(0);
}
