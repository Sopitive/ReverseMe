int __fastcall points(int a1)
{
  int v1;
  int v2;
  __m128i v3;
  __m128i v4;
  __m128i v5;
  __m128i v6;
  int v7;
  __m128i v8;
  __m128i v9;
  __m128i v10;
  int v11;

  v1 = 0;
  if ( a1 > 0 )
  {
    v2 = 0;
    if ( (unsigned int)a1 >= 8 )
    {
      v2 = a1 & 0x7FFFFFF8;
      v3 = *(__m128i *)&xmmword_300CB2000;
      v4 = _mm_setzero_si128();
      v5 = _mm_cmpeq_epi32(_mm_setzero_si128(), _mm_setzero_si128());
      v6 = _mm_setzero_si128();
      v7 = v2;
      do
      {
        v8 = _mm_and_si128(v3, *(__m128i *)&xmmword_300CB2010);
        v6 = _mm_sub_epi32(_mm_add_epi32(v6, v8), v5);
        v4 = _mm_sub_epi32(_mm_add_epi32(v4, v8), v5);
        v3 = _mm_add_epi32(v3, *(__m128i *)&xmmword_300CB2020);
        v7 -= 8;
      }
      while ( v7 != 0 );
      v9 = _mm_add_epi32(v4, v6);
      v10 = _mm_add_epi32(_mm_shuffle_epi32(v9, _MM_SHUFFLE(3, 2, 3, 2)), v9);
      v1 = _mm_cvtsi128_si32(_mm_add_epi32(_mm_shuffle_epi32(v10, _MM_SHUFFLE(1, 1, 1, 1)), v10));
      if ( a1 == v2 )
        return v1;
    }
    do
    {
      v1 = v1 + (v2 & 3) + 1;
      v11 = v2 + 1;
      v2 = v11;
    }
    while ( a1 != v11 );
    return v1;
  }
  return 0;
}
