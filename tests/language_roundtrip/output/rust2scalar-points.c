int __fastcall points(int a1)
{
  int v1;
  int v2;
  int v3;
  int v4;
  int v5;

  if ( a1 > 0 )
  {
    v1 = a1 & 3;
    v2 = 0;
    v3 = 0;
    if ( (unsigned int)a1 >= 4 )
    {
      v4 = a1 & 0x7FFFFFFC;
      v5 = (unsigned int)(v4 - 4) >> 2;
      v2 = (v5 + v5 * 4) * 2 + 0xA;
      v3 = 0;
      do
      {
        v3 += 4;
      }
      while ( v4 != v3 );
      if ( v1 == 0 )
        return v2;
    }
    do
    {
      v2 = v2 + (v3 & 3) + 1;
      ++v3;
      --v1;
    }
    while ( v1 != 0 );
    return v2;
  }
  return 0;
}
